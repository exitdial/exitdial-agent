package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
)

// refused is a target the safety rules turn down; it ends the check as failed with its message.
type refused struct{ msg string }

func (e *refused) Error() string { return e.msg }

// Not reachable on the public internet, or reserved: a custom check must not reach these, so it cannot be used
// to probe the customer's network (or ours).
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		// IPv4-compatible (deprecated) and IPv4-translated (SIIT) forms wrap an IPv4 address
		"::/96", "::ffff:0:0:0/96",
		// local-use NAT64 (RFC 8215): the translator decides where it leads, so the whole prefix is refused
		"64:ff9b:1::/48",
		// discard-only, IETF protocol assignments (Teredo, benchmarking, ORCHID, ...), documentation, SRv6 SIDs,
		// site-local
		"100::/64", "2001::/23", "2001:db8::/32", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96") // well-known prefix: the IPv4 address is the last 4 bytes
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// Refusal texts are fixed: they end up in the uploaded detail, so they never quote a host or URL (a redirect
// target comes from the answering server).
const (
	refusedPrivate  = "refused: the host resolves to a private or reserved address"
	refusedHTTP     = "refused: a redirect to plain http"
	refusedHostName = "refused: a redirect to a host that is not a public DNS name"
	refusedOrigin   = "refused: a check with secrets redirected to another origin"
)

// Blocked reports addresses a custom check may not connect to: loopback, private, link-local, CGNAT,
// multicast, unspecified, documentation and reserved ranges, and IPv6 forms that wrap a blocked IPv4 address.
func Blocked(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	// a zone never matches a prefix, so it is dropped first
	a = a.WithZone("").Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	if a.Is6() {
		b := a.As16()
		if nat64.Contains(a) {
			return Blocked(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		}
		if sixTo4.Contains(a) {
			return Blocked(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	return false
}

// Resolver looks up a host's addresses.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// checkTarget applies the URL rules and, by resolving the host, the address rules. Every address must pass:
// one private answer is enough to refuse (a name that also resolves internally is not a public target).
// allowPrivate skips the address rule (the agent's --allow-private-targets).
func checkTarget(ctx context.Context, resolve Resolver, u *url.URL, allowPrivate bool) error {
	if u.Scheme != "https" {
		return &refused{refusedHTTP}
	}
	if err := checkHost(u.Hostname()); err != nil {
		return &refused{refusedHostName}
	}
	addrs, err := resolve(ctx, u.Hostname())
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no such host")
	}
	for _, a := range addrs {
		if !allowPrivate && Blocked(a) {
			return &refused{refusedPrivate}
		}
	}
	return nil
}

// dialGuard refuses a connection to a blocked address at the moment it is made, so a DNS answer that changes
// between the check above and the connection (rebinding) cannot reach a private address.
func dialGuard(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &refused{"refused: cannot parse the dialled address"}
	}
	if Blocked(ap.Addr()) {
		return &refused{refusedPrivate}
	}
	return nil
}

// sameOrigin reports whether two https URLs share scheme, host and port.
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	host := func(u *url.URL) string { return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") }
	return a.Scheme == b.Scheme && host(a) == host(b) && port(a) == port(b)
}
