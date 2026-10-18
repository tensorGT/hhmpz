package netsec

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ParseTrustedProxies parses a slice of CIDR strings (or bare IPs) into netip.Prefix values.
func ParseTrustedProxies(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy ip %q: %w", s, err)
			}
			out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			continue
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy cidr %q: %w", s, err)
		}
		out = append(out, pfx)
	}
	return out, nil
}

// ExtractClientIP returns the client IP address. X-Forwarded-For is only consulted
// when the direct peer (r.RemoteAddr) belongs to trustedProxies, walking right-to-left.
func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	peerAddr = peerAddr.Unmap()
	if !isTrustedProxy(peerAddr, trustedProxies) {
		return peerAddr.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return peerAddr.String()
	}

	parts := strings.Split(xff, ",")
	var leftmostValid string
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		addr, err := netip.ParseAddr(candidate)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		leftmostValid = addr.String()
		if !isTrustedProxy(addr, trustedProxies) {
			return addr.String()
		}
	}
	if leftmostValid != "" {
		return leftmostValid
	}
	return peerAddr.String()
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, pfx := range trusted {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// NewSSRFSafeClient builds an HTTP client that blocks loopback, private, link-local,
// multicast, and unspecified IPs at socket connect time (preventing DNS rebinding)
// and disables HTTP redirects.
func NewSSRFSafeClient(timeout time.Duration) *http.Client {
	return NewWebhookClient(timeout, false)
}

// NewWebhookClient builds an SSRF-safe HTTP client, optionally permitting loopback IPs
// in local development environments.
func NewWebhookClient(timeout time.Duration, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return errors.New("invalid resolved ip")
			}
			if allowLoopback && ip.IsLoopback() {
				return nil
			}
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				return fmt.Errorf("blocked ssrf target ip: %s", ip.String())
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          20,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
