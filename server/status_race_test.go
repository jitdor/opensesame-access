package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// /status walks the chamber map while first knocks are creating chambers in it.
// Every read of that map, sizing hints included, has to be under the lock — a
// concurrent map access takes the whole hub down. Meaningful under -race.
func TestStatusIsSafeUnderConcurrentChamberCreation(t *testing.T) {
	s := testHub(t)
	s.statusToken = "token"

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		name := fmt.Sprintf("chamber-%d", i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			knock(t, s, name, "203.0.113.5", clientSecret(name, 1))
		}()
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/status", nil)
			req.Header.Set("Authorization", "Bearer token")
			rec := httptest.NewRecorder()
			mux(s).ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("status: got %d", rec.Code)
			}
		}()
	}
	wg.Wait()
}
