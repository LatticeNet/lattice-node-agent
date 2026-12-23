package cpclient

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNoRedirectIsFollowedOrQuoted(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	const marker = "elsewhere"
	for _, status := range []int{300, 301, 302, 303, 304, 307, 308} {
		for _, location := range []string{target.URL + "/" + marker, "http://%zz/" + marker, "/" + marker, ""} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/start" {
					hits.Add(1)
				}
				if location != "" {
					w.Header().Set("Location", location)
				}
				w.WriteHeader(status)
			}))
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				req, err := http.NewRequest(method, server.URL+"/start", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := New(5 * time.Second).Do(req)
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("%s %d %q is not an error", method, status, location)
				}
				var refused *RedirectError
				if !errors.As(err, &refused) || refused.Status != status {
					t.Errorf("%s %d %q: error %v is no RedirectError with the status", method, status, location, err)
				}
				if text := err.Error(); !strings.Contains(text, fmt.Sprint(status)) || !strings.Contains(text, "not followed") || strings.Contains(text, marker) {
					t.Errorf("%s %d %q: text %q", method, status, location, text)
				}
			}
			server.Close()
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d redirects were followed", n)
	}
}

func TestOtherAnswersPass(t *testing.T) {
	for _, status := range []int{200, 206, 404, 500} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		resp, err := New(5 * time.Second).Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("status = %d, want %d", resp.StatusCode, status)
		}
		server.Close()
	}
}
