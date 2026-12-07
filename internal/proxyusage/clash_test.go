package proxyusage

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoadClashTotalsRefusesABodyWithoutTotals(t *testing.T) {
	// Reporting zero here would make the server count the next true total in
	// full, on top of what it has already counted.
	for _, body := range []string{`{}`, `{"uploadTotal":5}`, `{"uploadTotal":-1,"downloadTotal":5}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		got, err := LoadClashTotals(t.Context(), ClashTotalsSource{APIAddr: strings.TrimPrefix(srv.URL, "http://"), Inbound: "exit"}, "node-a")
		srv.Close()
		if err == nil {
			t.Fatalf("%s accepted as %+v", body, got.InboundTraffic)
		}
	}
}
