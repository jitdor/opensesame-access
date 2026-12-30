package internal

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The server retires the old credential the moment it accepts the public key,
// so the seed must be on disk before the code is redeemed, and must survive a
// failure to write the final file.
func TestEnrolStagesTheSeedBeforeRedeemingTheCode(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "cred")
	var mu sync.Mutex
	expect := credFile // the file whose staging copy the next request must find
	var stagedAtPost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		data, err := os.ReadFile(expect + ".pending")
		if err != nil {
			t.Errorf("the seed must be staged before the code is redeemed: %v", err)
		}
		stagedAtPost = strings.TrimSpace(string(data))
		_, _ = w.Write([]byte(`{"ok":true,"server_key":"ed25519:00"}`))
	}))
	defer srv.Close()

	key, reply, err := Enrol(srv.Client(), srv.URL, "code", credFile, "test", func(reply map[string]any) []string {
		return []string{"server-key " + reply["server_key"].(string)}
	})
	if err != nil {
		t.Fatal(err)
	}
	if stagedAtPost != key.String() {
		t.Fatal("the staged seed is the key that was enrolled")
	}
	if reply["server_key"] != "ed25519:00" {
		t.Fatalf("reply: %v", reply)
	}
	c, extra, err := ReadCredentialFile(credFile)
	if err != nil || c.String() != key.String() || extra["server-key"] != "ed25519:00" {
		t.Fatalf("final file: %v %v %v", c, extra, err)
	}
	if _, err := os.Stat(credFile + ".pending"); !os.IsNotExist(err) {
		t.Fatal("the staging file is removed once the final file is in place")
	}
	if info, _ := os.Stat(credFile); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}

	// A refusal leaves nothing behind.
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid_credentials"}`, 403)
	}))
	defer refusing.Close()
	other := filepath.Join(dir, "other")
	if _, _, err := Enrol(refusing.Client(), refusing.URL, "code", other, "test", nil); err == nil {
		t.Fatal("a refusal is an error")
	}
	if _, err := os.Stat(other + ".pending"); !os.IsNotExist(err) {
		t.Fatal("a refused enrolment removes its staging file")
	}

	// When the final file cannot be written after the server accepted the key,
	// the staged seed stays and the error says where.
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	expect = blocked
	mu.Unlock()
	key2, _, err := Enrol(srv.Client(), srv.URL, "code", blocked, "test", nil)
	if err == nil || !strings.Contains(err.Error(), blocked+".pending") {
		t.Fatalf("expected an error naming the staged key, got %v", err)
	}
	c2, _, err := ReadCredentialFile(blocked + ".pending")
	if err != nil || c2.String() != key2.String() {
		t.Fatalf("the accepted key must survive in the staging file: %v", err)
	}
}

// A reply lost after the server may have accepted the key is not a refusal:
// the seed stays staged, and a second enrolment will not overwrite it.
func TestEnrolKeepsTheSeedWhenTheOutcomeIsUnknown(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"bad gateway": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream timed out", http.StatusBadGateway)
		},
		"cut off": func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(handler)
			defer srv.Close()
			credFile := filepath.Join(t.TempDir(), "cred")
			key, _, err := Enrol(srv.Client(), srv.URL, "code", credFile, "test", nil)
			if err == nil || !strings.Contains(err.Error(), credFile+".pending") {
				t.Fatalf("expected an error naming the staged key, got %v", err)
			}
			c, _, err := ReadCredentialFile(credFile + ".pending")
			if err != nil || c.String() != key.String() {
				t.Fatalf("the key the server may hold must survive: %v", err)
			}
			if _, _, err := Enrol(srv.Client(), srv.URL, "code", credFile, "test", nil); err == nil || !strings.Contains(err.Error(), "outcome is unknown") {
				t.Fatalf("a second enrolment must not overwrite the staged key, got %v", err)
			}
			c2, _, _ := ReadCredentialFile(credFile + ".pending")
			if c2.String() != key.String() {
				t.Fatal("the staged key was overwritten")
			}
		})
	}
}
