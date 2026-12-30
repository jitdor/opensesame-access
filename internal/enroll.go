package internal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Enrol generates a key pair and registers its public half under a one-time
// enrollment code, so no secret ever travels to this machine.
//
// The seed is written to a staging file beside credFile, and synced, before the
// code is redeemed: the server retires the old credential the moment it accepts
// the public key, so a seed that only ever lived in memory would be lost to any
// failure after that point and the machine locked out. On success the final
// file is written (with any extra lines, such as the server key) and the
// staging file removed; if the final write fails, the staging file is left
// where the error says it is. On refusal the staging file is removed. When the
// outcome is unknown — no reply, or a server error that may have come after
// the key was accepted — the staging file is kept, and a later enrolment
// refuses to overwrite it until it is moved into place or deleted.
func Enrol(client *http.Client, endpoint, code, credFile, userAgent string, extra func(reply map[string]any) []string) (Credential, map[string]any, error) {
	staged := credFile + ".pending"
	if _, err := os.Stat(staged); err == nil {
		return Credential{}, nil, fmt.Errorf("%s is left from an enrolment whose outcome is unknown: if the server accepted it, move it to %s; otherwise delete it and enrol again", staged, credFile)
	}
	key, err := GenerateKey()
	if err != nil {
		return key, nil, err
	}
	if err := WriteCredentialFile(staged, key, nil); err != nil {
		return key, nil, fmt.Errorf("stage credential: %w", err)
	}

	body, _ := json.Marshal(map[string]string{"code": strings.TrimSpace(code), "public_key": key.PublicKey()})
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		os.Remove(staged)
		return key, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ProtocolHeader, strconv.Itoa(Protocol))
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return key, nil, fmt.Errorf("%w; the server may have accepted the key, which is kept in %s", err, staged)
	}
	defer resp.Body.Close()
	var reply map[string]any
	decodeErr := json.NewDecoder(resp.Body).Decode(&reply)
	if ok, _ := reply["ok"].(bool); resp.StatusCode != http.StatusOK || !ok {
		err := fmt.Errorf("server returned %s: %v %v", resp.Status, reply["error"], reply["message"])
		// Only an answer the server gave on purpose is a refusal: a 5xx, or
		// a 200 that did not arrive whole, may follow an accepted key.
		if resp.StatusCode >= 500 || (resp.StatusCode == http.StatusOK && decodeErr != nil) {
			return key, reply, fmt.Errorf("%w; the server may have accepted the key, which is kept in %s", err, staged)
		}
		os.Remove(staged)
		return key, reply, err
	}

	// From here the server only knows this key. Keep the staging file until
	// the final one is in place.
	var lines []string
	if extra != nil {
		lines = extra(reply)
	}
	if err := WriteCredentialFile(credFile, key, lines); err != nil {
		return key, reply, fmt.Errorf("enrolled, but could not write %s: %w; the key is in %s — move it into place by hand", credFile, err, staged)
	}
	os.Remove(staged)
	return key, reply, nil
}

// WriteCredentialFile replaces a credential file atomically and durably,
// keeping it private: the credential on the first line, extra lines after it.
func WriteCredentialFile(path string, c Credential, extra []string) error {
	body := c.String() + "\n"
	for _, l := range extra {
		body += l + "\n"
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	// The rename is only durable once the directory holding it is. Best
	// effort: not every platform can sync a directory, and the file itself
	// already is.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}

// ErrNoCredentialFile is returned by ReadCredentialFile for a missing file.
var ErrNoCredentialFile = errors.New("no credential file")

// ReadCredentialFile reads a credential file: the credential on the first
// line and any "key value" lines after it.
func ReadCredentialFile(path string) (Credential, map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Credential{}, nil, ErrNoCredentialFile
		}
		return Credential{}, nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	c, err := ParseCredential(lines[0])
	if err != nil {
		return c, nil, err
	}
	extra := map[string]string{}
	for _, l := range lines[1:] {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			extra[k] = strings.TrimSpace(v)
		}
	}
	return c, extra, nil
}
