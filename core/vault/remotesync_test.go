package vault

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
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
