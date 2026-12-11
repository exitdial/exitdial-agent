package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/netinfo"
	"exitdial.com/checker/internal/report"
)

// Seams for tests.
var (
	whoamiFn = func(ctx context.Context, a *api.Client) (report.IP, error) { return a.Whoami(ctx) }
	traceFn  = trace
	lookupFn = func(ctx context.Context, addr string) (netinfo.Info, error) {
		return netinfo.New(nil).Lookup(ctx, addr)
	}
)

// lookupAllowed combines --no-lookup and EXITDIAL_NO_LOOKUP.
func lookupAllowed(noLookupFlag bool) bool {
	if noLookupFlag {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv(brand.NoLookupEnv)))
	return v == "" || v == "0" || v == "false" || v == "no"
}

// identify asks our API (whoami). On failure it says so in one line and falls
// back to Cloudflare's public trace for address and country and, unless
// lookup is false, to RIPEstat for ASN and organisation (one request, only the
// /24 or /48 prefix is sent, about 4 s at most).
func identify(ctx context.Context, a *api.Client, fam check.Family, lookup bool, stderr io.Writer) report.IP {
	wctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ip, err := whoamiFn(wctx, a)
	if err == nil {
		return ip
	}
	reason := firstLine(err.Error())
	t, terr := traceFn(ctx, fam)
	if terr != nil {
		fmt.Fprintf(stderr, "note: whoami unavailable (%s); IP details unknown\n", reason)
		return report.IP{}
	}
	if !lookup {
		fmt.Fprintf(stderr, "note: whoami unavailable (%s); address and country from Cloudflare trace, ASN lookup off\n", reason)
		return t
	}
	info, lerr := lookupFn(ctx, t.Address)
	if lerr != nil {
		why := "lookup failed"
		if errors.Is(lerr, netinfo.ErrNotAnnounced) {
			why = "address not announced"
		}
		fmt.Fprintf(stderr, "note: whoami unavailable (%s); address and country from Cloudflare trace, ASN unknown (RIPEstat: %s)\n", reason, why)
		return t
	}
	t.ASN, t.Org = info.ASN, info.Holder
	fmt.Fprintf(stderr, "note: whoami unavailable (%s); address and country from Cloudflare trace, ASN from RIPEstat\n", reason)
	return t
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if strings.Contains(s, "no such host") || strings.Contains(s, "lookup ") {
		return "API host does not resolve"
	}
	if len(s) > 70 {
		s = s[:70] + "..."
	}
	return s
}

// trace reads https://www.cloudflare.com/cdn-cgi/trace (ip= and loc=).
func trace(ctx context.Context, fam check.Family) (report.IP, error) {
	c := check.NewClient(check.ClientOptions{Family: fam})
	tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	r, err := c.Do(tctx, check.Req{URL: "https://www.cloudflare.com/cdn-cgi/trace", MaxBody: 8 << 10})
	if err != nil {
		return report.IP{}, err
	}
	return parseTrace(r.Body)
}

func parseTrace(body []byte) (report.IP, error) {
	var ip report.IP
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			ip.Address = v
		case "loc":
			if v != "XX" {
				ip.Country = v
			}
		}
	}
	if ip.Address == "" {
		return report.IP{}, errors.New("no ip in trace")
	}
	ip.Version = 4
	if strings.Contains(ip.Address, ":") {
		ip.Version = 6
	}
	return ip, nil
}
