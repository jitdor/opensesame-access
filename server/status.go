package main

import (
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"opensesame/internal"
)

// clientStatus is one allowlisted address as reported by /status.
type clientStatus struct {
	IP        string                `json:"ip"`
	Prefix    int                   `json:"prefix,omitempty"`
	Name      string                `json:"name,omitempty"`
	Node      string                `json:"node,omitempty"`
	LastSeen  string                `json:"last_seen"`
	ExpiresIn int                   `json:"expires_in_seconds"`
	Health    *internal.KnockHealth `json:"health,omitempty"`
}

type statusResponse struct {
	Version   string                    `json:"version"`
	Protocol  int                       `json:"protocol"`
	ServerKey string                    `json:"server_key"`
	Expiry    string                    `json:"expiry"`
	Chambers  map[string][]clientStatus `json:"chambers"`
}

// statusHandler serves a read-only view of every chamber's allowlist.
//
// It is disabled unless OPENSESAME_STATUS_TOKEN is set, and requires that token
// as a bearer credential: the listener is reachable through the public tunnel
// hostname, and this response discloses the IP addresses of every client.
func (s *server) statusHandler(w http.ResponseWriter, r *http.Request) {
	if s.statusToken == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	const prefix = "Bearer "
	var token string
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, prefix) {
		token = auth[len(prefix):]
	}
	if token == "" || !hmac.Equal([]byte(token), []byte(s.statusToken)) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Every read of s.chambers happens under the lock — including the sizing
	// hint — since a first knock for a new chamber writes that map concurrently.
	s.mu.Lock()
	chambers := make(map[string]*chamber, len(s.chambers))
	for name, c := range s.chambers {
		chambers[name] = c
	}
	s.mu.Unlock()

	now := time.Now()
	resp := statusResponse{
		Version:   internal.Version,
		Protocol:  internal.Protocol,
		ServerKey: s.publicKey(),
		Expiry:    s.expiry.String(),
		Chambers:  make(map[string][]clientStatus, len(chambers)),
	}
	for name, c := range chambers {
		resp.Chambers[name] = c.snapshot(now)
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)
}
