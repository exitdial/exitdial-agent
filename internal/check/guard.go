package check

import (
	"errors"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
)

// ErrInternalTarget is returned when a built-in check would connect to, or be redirected to, an address on the
// machine or its local network.
var ErrInternalTarget = errors.New("refused: the address is on this machine or its local network")

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// InternalAddr reports the addresses a built-in check never needs: this machine (loopback, unspecified), the
// link (link-local, which holds cloud metadata services such as 169.254.169.254), private networks and multicast.
// It is narrower than the custom checks' guard on purpose: fake-IP DNS (198.18.0.0/15) and carrier-grade NAT or
// overlay networks (100.64.0.0/10) are how some servers reach the internet, and the built-in hosts are public.
func InternalAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.WithZone("").Unmap()
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		return InternalAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	return a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast()
}

// InternalDialGuard refuses a connection to an InternalAddr at the moment it is made, after DNS, so a public name
// that resolves to an internal address (or a redirect to one) cannot reach it.
func InternalDialGuard(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return ErrInternalTarget
	}
	if InternalAddr(ap.Addr()) {
		return ErrInternalTarget
	}
	return nil
}

// ProxyConfigured reports whether requests go through a proxy (--proxy or the environment). The connection then goes to the
// proxy, which may well sit on the local network, so the dial guard cannot apply; redirect targets are still checked.
func ProxyConfigured() bool {
	if exitProxy != nil {
		return true
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(k) != "" {
			return true
		}
	}
	return false
}

// BuiltinRedirect is the redirect rule of the built-in checks: a redirect is followed only to https and only to a
// host name or a public address. A downgrade to http stops at the redirect, which is then the observed answer; a
// redirect to localhost or an internal address literal is an error.
func BuiltinRedirect(next *http.Request) error {
	if next.URL.Scheme != "https" {
		return http.ErrUseLastResponse
	}
	h := strings.TrimSuffix(strings.ToLower(next.URL.Hostname()), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || !strings.Contains(h, ".") && !strings.Contains(h, ":") {
		return ErrInternalTarget
	}
	if a, err := netip.ParseAddr(h); err == nil && InternalAddr(a) {
		return ErrInternalTarget
	}
	return nil
}
