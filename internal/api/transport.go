package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"exitdial.com/checker/internal/check"
)

func transport(f check.Family) http.RoundTripper {
	network := map[check.Family]string{check.Auto: "tcp", check.IPv4: "tcp4", check.IPv6: "tcp6"}[f]
	d := &net.Dialer{Timeout: 8 * time.Second}
	return &http.Transport{
		Proxy: check.ProxyFunc, // the exit proxy (--proxy) when set: the service must see the exit's address
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		// Go's client default is already TLS 1.2; stated here so it cannot regress.
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, TLSHandshakeTimeout: 8 * time.Second,
	}
}

// noRedirects: the API never redirects, and a followed redirect could carry the agent token elsewhere
// (Go keeps Authorization on same-host and subdomain hops, including https -> http).
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
