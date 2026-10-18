package netsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSSRFSafeClientBlocksLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewSSRFSafeClient(2 * time.Second)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected SSRF client to block loopback request, but it succeeded")
	}
	if !strings.Contains(err.Error(), "blocked ssrf target ip") {
		t.Fatalf("expected blocked ssrf target ip error, got: %v", err)
	}
}

func TestExtractClientIP(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"10.0.0.0/8", "127.0.0.1"})
	if err != nil {
		t.Fatalf("parse trusted proxies: %v", err)
	}

	// Untrusted peer spoofing X-Forwarded-For must be ignored.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.42:1234"
	reqUntrusted.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ExtractClientIP(reqUntrusted, trusted); got != "198.51.100.42" {
		t.Fatalf("expected direct peer IP 198.51.100.42, got %s", got)
	}

	// Trusted proxy forwards real client IP, walking right-to-left past trusted proxies.
	reqTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:4321"
	reqTrusted.Header.Set("X-Forwarded-For", "203.0.113.9, 10.1.2.3")
	if got := ExtractClientIP(reqTrusted, trusted); got != "203.0.113.9" {
		t.Fatalf("expected 203.0.113.9, got %s", got)
	}
}
