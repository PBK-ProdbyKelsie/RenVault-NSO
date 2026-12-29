package vault

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

func TestWebDAVRemoteSyncRequests(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "alice" || password != "secret" {
			t.Errorf("unexpected WebDAV authentication: %q, %v", user, ok)
		}
		switch r.Method {
		case "MKCOL":
			requests = append(requests, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			requests = append(requests, r.Method+" "+r.URL.Path)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if string(body) != "snapshot" {
				t.Errorf("unexpected PUT body: %q", body)
			}
			w.WriteHeader(http.StatusCreated)
		case "PROPFIND":
			if r.Header.Get("Depth") != "1" || r.Header.Get("Content-Type") != "application/xml; charset=utf-8" {
				t.Errorf("invalid PROPFIND headers: %#v", r.Header)
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			if !strings.Contains(string(body), "<d:resourcetype/>") {
				t.Errorf("unexpected PROPFIND body: %q", body)
			}
			requests = append(requests, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusMultiStatus)
			io.WriteString(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/base/group/device.cbor</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus>`)
		case http.MethodGet:
			requests = append(requests, r.Method+" "+r.URL.Path)
			io.WriteString(w, "snapshot")
		default:
			t.Errorf("unexpected WebDAV method %s", r.Method)
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	config := RemoteSyncConfig{Provider: "webdav", Server: server.URL + "/dav", Path: "base", Username: "alice", Password: "secret"}
	if err := remoteWrite(context.Background(), config, "group", "device.cbor", []byte("snapshot")); err != nil {
		t.Fatal(err)
	}
	files, err := remoteFiles(context.Background(), config, "group")
	if err != nil {
		t.Fatal(err)
	}
	if string(files["device.cbor"]) != "snapshot" {
		t.Fatalf("unexpected downloaded snapshot: %q", files["device.cbor"])
	}
	want := []string{
		"MKCOL /dav/base",
		"MKCOL /dav/base/group",
		"PUT /dav/base/group/device.cbor",
		"PROPFIND /dav/base/group",
		"GET /dav/base/group/device.cbor",
	}
	if !reflect.DeepEqual(requests, want) {
		t.Fatalf("unexpected WebDAV request sequence: got %v, want %v", requests, want)
	}
}

func TestRemoteDatabaseJoinAndSharedWrites(t *testing.T) {
	var mu sync.Mutex
	files := map[string][]byte{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := strings.TrimSuffix(r.URL.Path, "/")
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			files[key] = data
			w.WriteHeader(http.StatusCreated)
		case "PROPFIND":
			prefix := key + "/"
			children := make([]string, 0)
			for name := range files {
				if strings.HasPrefix(name, prefix) && !strings.Contains(strings.TrimPrefix(name, prefix), "/") {
					children = append(children, name)
				}
			}
			sort.Strings(children)
			w.WriteHeader(http.StatusMultiStatus)
			io.WriteString(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">`)
			io.WriteString(w, `<d:response><d:href>`+key+`/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>`)
			for _, child := range children {
				io.WriteString(w, `<d:response><d:href>`+child+`</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response>`)
			}
			io.WriteString(w, `</d:multistatus>`)
		case http.MethodGet:
			data, ok := files[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			http.Error(w, fmt.Sprintf("unexpected method %s", r.Method), http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	config := RemoteSyncConfig{Enabled: true, Provider: "webdav", Server: server.URL + "/dav", Path: "shared"}
	first := New(t.TempDir())
	defer first.Lock()
	if err := first.FinishLocalSetup("shared-master-password", "First", "First device", nil); err != nil {
		t.Fatal(err)
	}
	if err := first.SetRemoteSync(config); err != nil {
		t.Fatal(err)
	}
	if err := first.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}

	second := New(t.TempDir())
	defer second.Lock()
	if err := second.JoinRemoteDatabase("shared-master-password", "Second", "Second device", nil, config); err != nil {
		t.Fatal(err)
	}
	if err := first.SetProfile("Updated first", nil, false); err != nil {
		t.Fatalf("remote sync should allow profile edits: %v", err)
	}
	if err := first.AddPassword("First device entry", "first.example.test", "bob", "first-secret", "written by first device"); err != nil {
		t.Fatal(err)
	}
	if err := first.SetAppPreference("update_channel", "beta"); err != nil {
		t.Fatal(err)
	}
	if err := first.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := second.AddPassword("Shared entry", "example.test", "alice", "shared-secret", "written by second device"); err != nil {
		t.Fatal(err)
	}
	if err := second.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := second.Settings().Preferences["update_channel"]; got != "beta" {
		t.Fatalf("second device did not receive synced setting: %q", got)
	}
	if err := second.SetAppPreference("sync_settings", "off"); err != nil {
		t.Fatal(err)
	}
	if err := second.SetAppPreference("autofill_inline", "off"); err != nil {
		t.Fatal(err)
	}
	if err := second.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := first.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := first.Settings().Preferences["autofill_inline"]; got == "off" {
		t.Fatal("settings change was shared while settings sync was disabled")
	}
	if err := second.SetAppPreference("sync_settings", "on"); err != nil {
		t.Fatal(err)
	}
	if err := second.SetAppPreference("autofill_inline", "off"); err != nil {
		t.Fatal(err)
	}
	if err := second.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := first.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := first.Settings().Preferences["autofill_inline"]; got != "off" {
		t.Fatalf("first device did not receive synced setting: %q", got)
	}
	remoteDevices, err := first.RemoteSyncDevices()
	if err != nil {
		t.Fatal(err)
	}
	var secondActivity string
	for _, device := range remoteDevices {
		if device.Name == "Second device" {
			secondActivity = device.Activity
		}
	}
	if secondActivity == "" {
		t.Fatal("remote device activity was not exposed")
	}
	if err := second.SyncRemote(context.Background()); err != nil {
		t.Fatal(err)
	}
	devicesAfterActivity, err := first.RemoteSyncDevices()
	if err != nil {
		t.Fatal(err)
	}
	advanced := false
	for _, device := range devicesAfterActivity {
		if device.Name == "Second device" && device.Activity > secondActivity {
			advanced = true
		}
	}
	if !advanced {
		t.Fatal("remote device activity did not advance after registration")
	}
	entries := first.ListWeb()
	if len(entries) != 2 {
		t.Fatalf("first device did not receive shared entry: %#v", entries)
	}
	var sharedEntry *WebMeta
	for i := range entries {
		if entries[i].Title == "Shared entry" {
			sharedEntry = &entries[i]
		}
	}
	if sharedEntry == nil {
		t.Fatalf("first device did not receive the second device entry: %#v", entries)
	}
	password, err := first.GetPassword(sharedEntry.ID)
	if err != nil || password != "shared-secret" {
		t.Fatalf("first device read shared password %q, err %v", password, err)
	}
	secondEntries := second.ListWeb()
	var firstEntry WebMeta
	for _, entry := range secondEntries {
		if entry.Title == "First device entry" {
			firstEntry = entry
		}
	}
	if firstEntry.ID == "" {
		t.Fatal("second device did not receive the first device entry")
	}
	password, err = second.GetPassword(firstEntry.ID)
	if err != nil || password != "first-secret" {
		t.Fatalf("second device read shared password %q, err %v", password, err)
	}
	devices, err := first.RemoteSyncDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 {
		t.Fatalf("expected both shared database devices, got %#v", devices)
	}
	var otherID string
	for _, device := range devices {
		if device.ID == "" || device.Name == "" {
			t.Fatalf("incomplete shared device information: %#v", devices)
		}
		if !device.Self {
			otherID = device.ID
		}
	}
	if otherID == "" {
		t.Fatal("remote device was not listed")
	}
	if err := first.RemoveDevice(otherID); err == nil {
		t.Fatal("remote database device removal unexpectedly succeeded")
	}
}
