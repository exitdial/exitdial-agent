// Package netinfo finds the ASN and holder of an address without our API and
// without an account, from RIPEstat's public prefix-overview data call
// (https://stat.ripe.net/docs/data-api/). It is the fallback for when whoami
// is unreachable: optional, one request, short timeout.
//
// Privacy: only the covering prefix is sent (IPv4 /24, IPv6 /48), never the
// full address; RIPEstat aligns it to the announced prefix.
package netinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
)

// DefaultBase is RIPEstat's data API.
const DefaultBase = "https://stat.ripe.net"

// Timeout bounds the whole lookup.
const Timeout = 4 * time.Second

// Info is what the lookup found.
type Info struct {
	ASN    int
	Holder string // cleaned organisation name, e.g. "Example Hosting"
	Prefix string // announced prefix, e.g. "198.51.100.0/24"
}

// Client looks up ASN and holder.
type Client struct {
	Base string
	HTTP *http.Client
}

// New returns a client for RIPEstat using transport rt (nil = default).
func New(rt http.RoundTripper) *Client {
	return &Client{Base: DefaultBase, HTTP: &http.Client{Timeout: Timeout, Transport: rt}}
}

// ErrNotAnnounced means the address is not in any announced prefix (private
// space, unrouted) so there is no ASN to report.
var ErrNotAnnounced = errors.New("address is not announced")

// QueryPrefix returns the prefix sent instead of the address: /24 or /48.
func QueryPrefix(addr string) (string, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "", err
	}
	a = a.Unmap()
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// Lookup asks RIPEstat which ASN announces addr.
func (c *Client) Lookup(ctx context.Context, addr string) (Info, error) {
	pfx, err := QueryPrefix(addr)
	if err != nil {
		return Info{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	u := strings.TrimRight(c.Base, "/") + "/data/prefix-overview/data.json?resource=" + url.QueryEscape(pfx) + "&sourceapp=" + url.QueryEscape(brand.Name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Info{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", brand.Name+" (+"+brand.Homepage+")")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf("RIPEstat HTTP %d", resp.StatusCode)
	}
	var j struct {
		Status string `json:"status"`
		Data   struct {
			Announced bool   `json:"announced"`
			Resource  string `json:"resource"`
			ASNs      []struct {
				ASN    int    `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&j); err != nil {
		return Info{}, fmt.Errorf("RIPEstat answer not understood: %w", err)
	}
	if !j.Data.Announced || len(j.Data.ASNs) == 0 || j.Data.ASNs[0].ASN <= 0 {
		return Info{}, ErrNotAnnounced
	}
	// Several origin ASNs (MOAS) are rare; the first one is reported.
	a := j.Data.ASNs[0]
	return Info{ASN: a.ASN, Holder: CleanHolder(a.Holder), Prefix: j.Data.Resource}, nil
}

var (
	handleRe  = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._-]*[A-Z0-9]$`)
	trailCCRe = regexp.MustCompile(`,\s*[A-Z]{2}$`)
)

// CleanHolder turns a registry holder string into an organisation name:
// "ORACLE-BMC-31898 - Oracle Corporation" -> "Oracle Corporation",
// "HETZNER-AS Hetzner Online GmbH" -> "Hetzner Online GmbH",
// "AMAZON-02 - Amazon.com, Inc., US" -> "Amazon.com, Inc.".
func CleanHolder(h string) string {
	h = strings.Join(strings.Fields(h), " ")
	if i := strings.Index(h, " - "); i > 0 && handleRe.MatchString(h[:i]) {
		h = h[i+3:]
	} else if first, rest, ok := strings.Cut(h, " "); ok && handleRe.MatchString(first) && strings.ContainsAny(first, "-0123456789") {
		h = rest
	}
	h = trailCCRe.ReplaceAllString(h, "")
	if len(h) > 128 {
		h = h[:128]
	}
	return strings.TrimSpace(h)
}
