// Package reach measures reachability per country.
//
// Outbound: from this server into each country, against reference targets (RIPE Atlas anchors, targets.json,
// built from the RIPE Atlas anchors API). Each target gets one TCP+TLS handshake on 443 and one small HTTP GET
// on 80, whose answer must name the anchor. Only the embedded targets are ever probed, only on ports 80 and 443.
//
// Inbound: into this server from each country, through Globalping (globalping.go). The target is always this
// server's own address; the cloud re-reads the measurement and accepts it only for the exit that uploads it.
//
// The package observes and reports. It never changes routes or proxies, and it never suggests how to get around
// a block.
package reach

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

//go:embed targets.json
var targetsJSON []byte

// Target is one reference endpoint in a country.
type Target struct {
	CC   string `json:"cc"`
	Host string `json:"host"`
	IP   string `json:"ip"`
	ASN  int    `json:"asn"`
	// IP6 and ASN6 are the anchor's IPv6 address and its network, when it has one (the signed list from the cloud
	// carries them; IPv6 runs probe only targets that have one).
	IP6  string `json:"ip6,omitempty"`
	ASN6 int    `json:"asn6,omitempty"`
}

var (
	ccRe   = regexp.MustCompile(`^[A-Z]{2}$`)
	hostRe = regexp.MustCompile(`^[a-z0-9-]{1,63}\.anchors\.atlas\.ripe\.net$`)
)

// Valid reports why a target may not be probed ("" = fine): a public unicast IPv4 address and an anchor name.
func (t Target) Valid() string {
	if !ccRe.MatchString(t.CC) {
		return "bad country"
	}
	if !hostRe.MatchString(t.Host) {
		return "not an anchor name"
	}
	a, err := netip.ParseAddr(t.IP)
	if err != nil || !a.Is4() {
		return "not an IPv4 address"
	}
	if !PublicAddr(a) {
		return "not a public address"
	}
	if t.IP6 != "" {
		a6, err := netip.ParseAddr(t.IP6)
		if err != nil || !a6.Is6() || a6.Is4In6() || a6.Zone() != "" || !PublicAddr(a6) {
			return "not a public IPv6 address"
		}
	}
	if t.ASN < 0 || t.ASN6 < 0 {
		return "bad network number"
	}
	return ""
}

// addr is the address to dial for network ("tcp6": the IPv6 one, "" when there is none).
func (t Target) addr(network string) string {
	if network == "tcp6" {
		return t.IP6
	}
	return t.IP
}

func (t Target) asn(network string) int {
	if network == "tcp6" && t.ASN6 != 0 {
		return t.ASN6
	}
	return t.ASN
}

// WithIPv6 keeps the targets that have an IPv6 address.
func WithIPv6(all []Target) []Target {
	var out []Target
	for _, t := range all {
		if t.IP6 != "" {
			out = append(out, t)
		}
	}
	return out
}

// PublicAddr is false for loopback, private, link-local, multicast, CGNAT, documentation and reserved ranges.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Targets returns the embedded targets, sorted by country; invalid entries are an error (a broken build).
func Targets() ([]Target, error) {
	return parseTargets(targetsJSON)
}

func parseTargets(b []byte) ([]Target, error) {
	var doc struct {
		Targets []Target `json:"targets"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("reach targets: %w", err)
	}
	for _, t := range doc.Targets {
		if why := t.Valid(); why != "" {
			return nil, fmt.Errorf("reach target %s (%s): %s", t.Host, t.CC, why)
		}
	}
	sort.SliceStable(doc.Targets, func(i, j int) bool { return doc.Targets[i].CC < doc.Targets[j].CC })
	return doc.Targets, nil
}

// Select keeps the targets of the given countries (all if none given), at most perCountry each (0 = all).
func Select(all []Target, countries []string, perCountry int) []Target {
	want := map[string]bool{}
	for _, c := range countries {
		if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
			want[c] = true
		}
	}
	n := map[string]int{}
	var out []Target
	for _, t := range all {
		if len(want) > 0 && !want[t.CC] {
			continue
		}
		if perCountry > 0 && n[t.CC] >= perCountry {
			continue
		}
		n[t.CC]++
		out = append(out, t)
	}
	return out
}

// ControlCountries are probed first: if none of their targets answers, this server's own connectivity is the
// problem and no country verdict is reported.
var ControlCountries = []string{"NL", "DE", "US", "SG"}
