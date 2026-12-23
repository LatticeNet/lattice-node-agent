// Package cpclient is the HTTP client for requests to the control plane. The
// node token and the reports go to the server the node is set to and nowhere
// else, so a redirect is an error and is never followed.
package cpclient

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// RedirectError is a 3xx answer. Its text leaves out where the answer points.
type RedirectError struct{ Status int }

func (e *RedirectError) Error() string {
	return fmt.Sprintf("the server answered with a redirect (%s), which is not followed", strings.TrimSpace(fmt.Sprintf("%d %s", e.Status, http.StatusText(e.Status))))
}

// Redirect returns a RedirectError for a 3xx status and nil for any other.
func Redirect(status int) error {
	if status >= 300 && status < 400 {
		return &RedirectError{Status: status}
	}
	return nil
}

// New returns a client with its own total timeout, 0 for none.
func New(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: RefuseRedirects(nil)}
}

// RefuseRedirects wraps base, or http.DefaultTransport when it is nil, so
// that a 3xx answer comes back as a RedirectError. It works below
// http.Client, which therefore never sees a Location to follow or to quote.
func RefuseRedirects(base http.RoundTripper) http.RoundTripper {
	return transport{base}
}

type transport struct{ base http.RoundTripper }

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if err := Redirect(resp.StatusCode); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	return resp, nil
}
