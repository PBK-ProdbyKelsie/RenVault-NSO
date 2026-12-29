package vault

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/jlaffaye/ftp"
)

type RemoteSyncConfig struct {
	Enabled  bool   `cbor:"enabled" json:"enabled"`
	Provider string `cbor:"provider" json:"provider"`
	Server   string `cbor:"server" json:"server"`
	Path     string `cbor:"path" json:"path"`
	Username string `cbor:"username,omitempty" json:"username"`
	Password string `cbor:"password,omitempty" json:"password"`
}

const (
	maxRemoteFileBytes = 16 << 20
	maxRemoteDataBytes = 64 << 20
	maxRemoteFiles     = 128
	remoteDatabaseFile = "database.cbor"
)

type remoteDatabaseManifest struct {
	Version   int    `cbor:"version"`
	ID        string `cbor:"id"`
	Bootstrap []byte `cbor:"bootstrap"`
}

func (c RemoteSyncConfig) sanitized() (RemoteSyncConfig, error) {
	c.Provider = strings.ToLower(strings.TrimSpace(c.Provider))
	c.Server = strings.TrimSpace(c.Server)
	c.Path = strings.TrimSpace(c.Path)
	c.Username = strings.TrimSpace(c.Username)
	switch c.Provider {
	case "webdav", "ftp", "smb":
	default:
		return c, errors.New("vault: choose WebDAV, FTP, or SMB")
	}
	if c.Server == "" {
		return c, errors.New("vault: server address is required")
	}
	if c.Path == "" {
		c.Path = "/RenVault"
	}
	for _, part := range strings.FieldsFunc(c.Path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." {
			return c, errors.New("vault: remote folder path cannot contain dot segments")
		}
	}
	if len(c.Server) > 2048 || len(c.Path) > 2048 || len(c.Username) > 512 || len(c.Password) > 4096 {
		return c, errors.New("vault: remote sync settings are too long")
	}
	if c.Provider == "webdav" {
		u, err := url.Parse(c.Server)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return c, errors.New("vault: WebDAV server must be an HTTP or HTTPS URL without embedded credentials")
		}
		if u.Scheme != "https" && !isLocalHost(u.Hostname()) {
			return c, errors.New("vault: WebDAV requires HTTPS outside the local device")
		}
	}
	if c.Provider == "ftp" {
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return c, errors.New("vault: FTPS server must include a port")
		}
	}
	if c.Provider == "smb" {
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return c, errors.New("vault: SMB server must include a port")
		}
	}
	return c, nil
}

func isLocalHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate()) || strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local")
}

func (v *Vault) RemoteSync() RemoteSyncConfig {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.p == nil {
		return RemoteSyncConfig{}
	}
	return v.p.RemoteSync
}

func (v *Vault) SetRemoteSync(config RemoteSyncConfig) error {
	if config.Enabled {
		var err error
		config, err = config.sanitized()
		if err != nil {
			return err
		}
	}
	err := v.mutate(func(p *payload) error {
		if config.Enabled && (v.sh == nil || p.Local == nil) {
			return errLocalOnly
		}
		if config.Enabled && p.RemoteSync.Enabled && config != p.RemoteSync {
			return errors.New("vault: an active remote database cannot be changed here")
		}
		p.RemoteSync = config
		return nil
	})
	if err != nil {
		return err
	}
	v.mu.Lock()
	if config.Enabled {
		v.stopNetLocked()
	} else {
		v.startNetLocked()
	}
	v.mu.Unlock()
	return nil
}

func (v *Vault) RemoteSyncDevices() ([]DeviceInfo, error) {
	v.mu.Lock()
	if v.sh == nil || v.p == nil || v.p.Local == nil || !v.p.RemoteSync.Enabled {
		v.mu.Unlock()
		return nil, errors.New("vault: remote database sync is not enabled")
	}
	config := v.p.RemoteSync
	key := bytes.Clone(v.p.Local.Key)
	localID := v.sh.Node
	localShare, err := cborEnc.Marshal(v.sh.shareFile)
	v.mu.Unlock()
	if err != nil {
		zero(key)
		return nil, err
	}
	defer zero(key)
	config, err = config.sanitized()
	if err != nil {
		return nil, err
	}
	files, err := remoteFiles(context.Background(), config, remoteDatabaseID(key))
	if err != nil {
		return nil, err
	}
	merged := &share{shareFile: shareFile{Version: shareVersion, Node: localID}}
	if err := cborDec.Unmarshal(localShare, &merged.shareFile); err != nil {
		return nil, err
	}
	activity := map[string]string{localID: fmt.Sprintf("%020d:%010d", merged.Clock.Wall, merged.Clock.Count)}
	for name, data := range files {
		if !strings.HasSuffix(name, ".cbor") || name == localID+".cbor" {
			continue
		}
		var remote shareFile
		if err := cborDec.Unmarshal(data, &remote); err == nil && remote.Version == shareVersion && name == remote.Node+".cbor" {
			activity[remote.Node] = fmt.Sprintf("%020d:%010d", remote.Clock.Wall, remote.Clock.Count)
			merged.merge(delta{Devices: remote.Devices})
			if merged.Peers == nil {
				merged.Peers = map[string]peerState{}
			}
			state := merged.Peers[remote.Node]
			state.SyncedAt = time.Now().UTC()
			merged.Peers[remote.Node] = state
		}
	}
	var out []DeviceInfo
	for _, device := range merged.Devices {
		if device.Removed {
			continue
		}
		out = append(out, DeviceInfo{
			ID:       device.ID,
			Name:     cmp.Or(merged.deviceName(key, device), "Device"),
			Self:     device.ID == localID,
			SyncedAt: merged.Peers[device.ID].SyncedAt,
			Activity: activity[device.ID],
		})
	}
	slices.SortStableFunc(out, func(a, b DeviceInfo) int {
		if a.Self != b.Self {
			if a.Self {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

func (v *Vault) syncRemote(ctx context.Context) error {
	v.remoteMu.Lock()
	defer v.remoteMu.Unlock()
	v.mu.Lock()
	if v.sh == nil || v.p == nil || v.p.Local == nil || v.k == nil {
		v.mu.Unlock()
		return nil
	}
	config := v.p.RemoteSync
	key := bytes.Clone(v.p.Local.Key)
	localID := v.sh.Node
	v.sh.tick()
	if err := saveShare(v.base, v.sh); err != nil {
		v.mu.Unlock()
		zero(key)
		return err
	}
	localBytes, err := cborEnc.Marshal(v.sh.shareFile)
	bootstrap, bootstrapErr := cborEnc.Marshal(v.vf)
	v.mu.Unlock()
	if err != nil {
		zero(key)
		return err
	}
	if bootstrapErr != nil {
		zero(key)
		return bootstrapErr
	}
	if !config.Enabled {
		zero(key)
		return nil
	}
	defer zero(key)
	config, err = config.sanitized()
	if err != nil {
		return err
	}
	group := remoteDatabaseID(key)
	dir := group
	root, err := remoteFiles(ctx, config, "")
	if err != nil {
		return err
	}
	if data, ok := root[remoteDatabaseFile]; ok {
		var manifest remoteDatabaseManifest
		if err := cborDec.Unmarshal(data, &manifest); err != nil || manifest.Version != 1 || manifest.ID != group || len(manifest.Bootstrap) == 0 {
			return errors.New("vault: remote folder belongs to a different or invalid database")
		}
	} else {
		data, err := cborEnc.Marshal(remoteDatabaseManifest{Version: 1, ID: group, Bootstrap: bootstrap})
		if err != nil {
			return err
		}
		if err := remoteWrite(ctx, config, "", remoteDatabaseFile, data); err != nil {
			return err
		}
	}
	files, err := remoteFiles(ctx, config, dir)
	if err != nil {
		return err
	}
	remoteChanged := false
	for name, data := range files {
		if !strings.HasSuffix(name, ".cbor") || name == localID+".cbor" {
			continue
		}
		var remote shareFile
		if err := cborDec.Unmarshal(data, &remote); err != nil || remote.Version != shareVersion || remote.Node == "" || name != remote.Node+".cbor" {
			continue
		}
		v.mu.Lock()
		if v.sh == nil || v.sh.Node != localID {
			v.mu.Unlock()
			return errNoShare
		}
		res := v.sh.merge(delta{Records: remote.Records, Devices: remote.Devices, Profile: &remote.Profile, Names: &remote.Names, AppSettings: remote.AppSettings})
		if v.sh.Peers == nil {
			v.sh.Peers = map[string]peerState{}
		}
		peer := v.sh.Peers[remote.Node]
		peer.SyncedAt = time.Now().UTC()
		v.sh.Peers[remote.Node] = peer
		if res.changed {
			v.rebuildShareLocked()
		}
		mergeErr := saveShare(v.base, v.sh)
		localBytes, err = cborEnc.Marshal(v.sh.shareFile)
		onSync, onProfile := v.onSync, v.onProfile
		v.mu.Unlock()
		if mergeErr != nil {
			return mergeErr
		}
		if err != nil {
			return err
		}
		if res.changed {
			remoteChanged = true
			if onSync != nil {
				onSync()
			}
			if res.profile && onProfile != nil {
				onProfile()
			}
		}
	}
	filename := localID + ".cbor"
	if previous, ok := files[filename]; !ok || remoteChanged || !bytes.Equal(previous, localBytes) {
		if err := remoteWrite(ctx, config, dir, filename, localBytes); err != nil {
			return err
		}
	}
	manifestBytes, err := cborEnc.Marshal(remoteDatabaseManifest{Version: 1, ID: group, Bootstrap: bootstrap})
	if err != nil {
		return err
	}
	if previous, ok := root[remoteDatabaseFile]; !ok || !bytes.Equal(previous, manifestBytes) {
		if err := remoteWrite(ctx, config, "", remoteDatabaseFile, manifestBytes); err != nil {
			return err
		}
	}
	return nil
}

func (v *Vault) SyncRemote(ctx context.Context) error {
	return v.syncRemote(ctx)
}

func remoteDatabaseID(key []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(key))[:24]
}

func openRemoteDatabase(ctx context.Context, config RemoteSyncConfig, masterPassword string) ([]byte, []shareFile, error) {
	config, err := config.sanitized()
	if err != nil {
		return nil, nil, err
	}
	root, err := remoteFiles(ctx, config, "")
	if err != nil {
		return nil, nil, err
	}
	data, ok := root[remoteDatabaseFile]
	if !ok {
		return nil, nil, errors.New("vault: no database was found in the selected remote folder")
	}
	var manifest remoteDatabaseManifest
	if err := cborDec.Unmarshal(data, &manifest); err != nil || manifest.Version != 1 || len(manifest.Bootstrap) == 0 {
		return nil, nil, errors.New("vault: the remote database file is invalid")
	}
	var remote vaultFile
	if err := cborDec.Unmarshal(manifest.Bootstrap, &remote); err != nil {
		return nil, nil, errors.New("vault: the remote database file is invalid")
	}
	password := []byte(masterPassword)
	key, payload, err := remote.unlockWithPassword(password)
	zero(password)
	if err != nil {
		return nil, nil, errors.New("vault: could not open the remote database with that master password")
	}
	if payload.Local == nil || len(payload.Local.Key) != 32 || remoteDatabaseID(payload.Local.Key) != manifest.ID {
		zero(key)
		zeroPayloadSecrets(&payload)
		return nil, nil, errors.New("vault: the remote database key is invalid")
	}
	shared := bytes.Clone(payload.Local.Key)
	zeroPayloadSecrets(&payload)
	zero(key)
	files, err := remoteFiles(ctx, config, manifest.ID)
	if err != nil {
		zero(shared)
		return nil, nil, err
	}
	shares := make([]shareFile, 0, len(files))
	for name, data := range files {
		if !strings.HasSuffix(name, ".cbor") {
			continue
		}
		var remoteShare shareFile
		if err := cborDec.Unmarshal(data, &remoteShare); err != nil || remoteShare.Version != shareVersion || remoteShare.Node == "" || name != remoteShare.Node+".cbor" {
			continue
		}
		shares = append(shares, remoteShare)
	}
	return shared, shares, nil
}

func (v *Vault) mergeRemoteShare(remote shareFile) error {
	if remote.Node == "" {
		return nil
	}
	v.mu.Lock()
	if v.sh == nil || v.p == nil {
		v.mu.Unlock()
		return errNoShare
	}
	res := v.sh.merge(delta{Records: remote.Records, Devices: remote.Devices, Profile: &remote.Profile, Names: &remote.Names, AppSettings: remote.AppSettings})
	if res.changed {
		v.rebuildShareLocked()
	}
	err := saveShare(v.base, v.sh)
	onSync, onProfile := v.onSync, v.onProfile
	v.mu.Unlock()
	if err != nil {
		return err
	}
	if res.changed && onSync != nil {
		onSync()
	}
	if res.profile && onProfile != nil {
		onProfile()
	}
	if res.changed {
		go v.checkFresh()
	}
	return nil
}

func remoteFiles(ctx context.Context, config RemoteSyncConfig, dir string) (map[string][]byte, error) {
	switch config.Provider {
	case "webdav":
		return webdavFiles(ctx, config, dir)
	case "ftp":
		return ftpFiles(ctx, config, dir)
	case "smb":
		return smbFiles(ctx, config, dir)
	default:
		return nil, errors.New("vault: unsupported remote sync provider")
	}
}

func remoteWrite(ctx context.Context, config RemoteSyncConfig, dir, name string, data []byte) error {
	switch config.Provider {
	case "webdav":
		return webdavWrite(ctx, config, dir, name, data)
	case "ftp":
		return ftpWrite(ctx, config, dir, name, data)
	case "smb":
		return smbWrite(ctx, config, dir, name, data)
	default:
		return errors.New("vault: unsupported remote sync provider")
	}
}

func webdavURL(config RemoteSyncConfig, parts ...string) (string, error) {
	u, err := url.Parse(config.Server)
	if err != nil {
		return "", err
	}
	segments := append([]string{strings.Trim(u.Path, "/")}, parts...)
	clean := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment != "" {
			clean = append(clean, strings.Trim(segment, "/"))
		}
	}
	u.Path = "/" + path.Join(clean...)
	return u.String(), nil
}

func webdavRequest(ctx context.Context, config RemoteSyncConfig, method, target string, body io.Reader, depth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if depth != "" {
		req.Header.Set("Depth", depth)
		req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	}
	if config.Username != "" {
		req.SetBasicAuth(config.Username, config.Password)
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || via[0].URL.Scheme != req.URL.Scheme || via[0].URL.Host != req.URL.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	return client.Do(req)
}

type davMultistatus struct {
	Responses []struct {
		Href  string `xml:"href"`
		Props struct {
			ResourceType struct {
				Collection *struct{} `xml:"collection"`
			} `xml:"resourcetype"`
		} `xml:"propstat>prop"`
	} `xml:"response"`
}

func webdavFiles(ctx context.Context, config RemoteSyncConfig, dir string) (map[string][]byte, error) {
	target, err := webdavURL(config, config.Path, dir)
	if err != nil {
		return nil, err
	}
	resp, err := webdavRequest(ctx, config, "PROPFIND", target, strings.NewReader("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/></d:prop></d:propfind>"), "1")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return map[string][]byte{}, nil
	}
	if resp.StatusCode != 207 && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault: WebDAV listing failed: %s", resp.Status)
	}
	var listing davMultistatus
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&listing); err != nil {
		return nil, err
	}
	if len(listing.Responses) > maxRemoteFiles+1 {
		return nil, errors.New("vault: remote sync folder has too many snapshots")
	}
	out := make(map[string][]byte)
	total := 0
	for _, item := range listing.Responses {
		if item.Props.ResourceType.Collection != nil {
			continue
		}
		u, err := url.Parse(item.Href)
		if err != nil {
			continue
		}
		name, err := url.PathUnescape(path.Base(u.Path))
		if err != nil || name == "." || name == "/" || name == "" {
			continue
		}
		fileURL, err := webdavURL(config, config.Path, dir, name)
		if err != nil {
			return nil, err
		}
		fileResp, err := webdavRequest(ctx, config, http.MethodGet, fileURL, nil, "")
		if err != nil {
			return nil, err
		}
		if fileResp.StatusCode != http.StatusOK {
			fileResp.Body.Close()
			return nil, fmt.Errorf("vault: WebDAV download failed: %s", fileResp.Status)
		}
		data, err := readRemoteData(fileResp.Body)
		fileResp.Body.Close()
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > maxRemoteDataBytes {
			return nil, errors.New("vault: remote sync data exceeds the size limit")
		}
		out[name] = data
	}
	return out, nil
}

func webdavWrite(ctx context.Context, config RemoteSyncConfig, dir, name string, data []byte) error {
	base, err := webdavURL(config)
	if err != nil {
		return err
	}
	parts := strings.Split(strings.Trim(path.Join(strings.Trim(config.Path, "/"), dir), "/"), "/")
	current := strings.TrimRight(base, "/")
	for _, part := range parts {
		current += "/" + url.PathEscape(part)
		resp, err := webdavRequest(ctx, config, "MKCOL", current, nil, "")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("vault: WebDAV folder creation failed: %s", resp.Status)
		}
	}
	target, err := webdavURL(config, config.Path, dir, name)
	if err != nil {
		return err
	}
	resp, err := webdavRequest(ctx, config, http.MethodPut, target, bytes.NewReader(data), "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("vault: WebDAV upload failed: %s", resp.Status)
	}
	return nil
}

func ftpConnect(config RemoteSyncConfig) (*ftp.ServerConn, error) {
	conn, err := ftp.Dial(config.Server, ftp.DialWithTimeout(20*time.Second), ftp.DialWithExplicitTLS(&tls.Config{MinVersion: tls.VersionTLS12}))
	if err != nil {
		return nil, err
	}
	user, password := config.Username, config.Password
	if user == "" {
		user = "anonymous"
	}
	if err := conn.Login(user, password); err != nil {
		conn.Quit()
		return nil, err
	}
	return conn, nil
}

func ftpFiles(ctx context.Context, config RemoteSyncConfig, dir string) (map[string][]byte, error) {
	conn, err := ftpConnect(config)
	if err != nil {
		return nil, err
	}
	defer conn.Quit()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	remoteDir := "/" + path.Join(strings.Trim(config.Path, "/"), dir)
	entries, err := conn.List(remoteDir)
	if err != nil {
		if changeErr := conn.ChangeDir(remoteDir); changeErr != nil {
			return map[string][]byte{}, nil
		}
		entries, err = conn.List(remoteDir)
		if err != nil {
			return nil, err
		}
	}
	if len(entries) > maxRemoteFiles {
		return nil, errors.New("vault: remote sync folder has too many snapshots")
	}
	out := make(map[string][]byte)
	total := 0
	for _, entry := range entries {
		if entry.Type != ftp.EntryTypeFile || !strings.HasSuffix(entry.Name, ".cbor") {
			continue
		}
		resp, err := conn.Retr(path.Join(remoteDir, entry.Name))
		if err != nil {
			return nil, err
		}
		data, err := readRemoteData(resp)
		resp.Close()
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > maxRemoteDataBytes {
			return nil, errors.New("vault: remote sync data exceeds the size limit")
		}
		out[entry.Name] = data
	}
	return out, nil
}

func ftpWrite(ctx context.Context, config RemoteSyncConfig, dir, name string, data []byte) error {
	conn, err := ftpConnect(config)
	if err != nil {
		return err
	}
	defer conn.Quit()
	if err := ctx.Err(); err != nil {
		return err
	}
	remoteDir := "/" + path.Join(strings.Trim(config.Path, "/"), dir)
	if err := ftpMkdirAll(conn, remoteDir); err != nil {
		return err
	}
	return conn.Stor(path.Join(remoteDir, filepath.Base(name)), bytes.NewReader(data))
}

func ftpMkdirAll(conn *ftp.ServerConn, dir string) error {
	current := "/"
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		current = path.Join(current, part)
		if err := conn.MakeDir(current); err != nil {
			if _, statErr := conn.List(current); statErr != nil {
				return err
			}
		}
	}
	return nil
}

func readRemoteData(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxRemoteFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRemoteFileBytes {
		return nil, errors.New("vault: remote share snapshot is too large")
	}
	return data, nil
}

func smbConnect(config RemoteSyncConfig) (*smb2.Session, *smb2.Share, string, error) {
	conn, err := net.DialTimeout("tcp", config.Server, 20*time.Second)
	if err != nil {
		return nil, nil, "", err
	}
	dialer := smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: config.Username, Password: config.Password}}
	session, err := dialer.Dial(conn)
	if err != nil {
		conn.Close()
		return nil, nil, "", err
	}
	parts := strings.Split(strings.Trim(config.Path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		session.Logoff()
		return nil, nil, "", errors.New("vault: SMB path must start with a share name")
	}
	share, err := session.Mount(parts[0])
	if err != nil {
		session.Logoff()
		return nil, nil, "", err
	}
	return session, share, path.Join(parts[1:]...), nil
}

func smbFiles(ctx context.Context, config RemoteSyncConfig, dir string) (map[string][]byte, error) {
	session, share, root, err := smbConnect(config)
	if err != nil {
		return nil, err
	}
	defer session.Logoff()
	defer share.Umount()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	folder := path.Join(root, dir)
	entries, err := share.ReadDir(folder)
	if errors.Is(err, io.EOF) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		if _, statErr := share.Stat(folder); statErr != nil {
			return map[string][]byte{}, nil
		}
		return nil, err
	}
	if len(entries) > maxRemoteFiles {
		return nil, errors.New("vault: remote sync folder has too many snapshots")
	}
	out := make(map[string][]byte)
	total := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".cbor") {
			continue
		}
		file, err := share.Open(path.Join(folder, entry.Name()))
		if err != nil {
			return nil, err
		}
		data, err := readRemoteData(file)
		file.Close()
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > maxRemoteDataBytes {
			return nil, errors.New("vault: remote sync data exceeds the size limit")
		}
		out[entry.Name()] = data
	}
	return out, nil
}

func smbWrite(ctx context.Context, config RemoteSyncConfig, dir, name string, data []byte) error {
	session, share, root, err := smbConnect(config)
	if err != nil {
		return err
	}
	defer session.Logoff()
	defer share.Umount()
	if err := ctx.Err(); err != nil {
		return err
	}
	folder := path.Join(root, dir)
	if err := share.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	return share.WriteFile(path.Join(folder, filepath.Base(name)), data, 0o600)
}
