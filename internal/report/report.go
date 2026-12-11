// Package report builds the result document (DESIGN.md section 3).
package report

import (
	"net/netip"
	"runtime"
	"strings"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
)

// Schema is the document schema version. 2 added results[].confidence.
const Schema = 2

type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// IP describes the checked address. asn is 0 and org empty if unknown.
type IP struct {
	Address string `json:"address"`
	Version int    `json:"version"`
	ASN     int    `json:"asn"`
	Org     string `json:"org"`
	Country string `json:"country"`
	City    string `json:"city"`
}

type Document struct {
	Schema     int            `json:"schema"`
	Tool       Tool           `json:"tool"`
	StartedAt  string         `json:"startedAt"`
	DurationMs int64          `json:"durationMs"`
	IP         IP             `json:"ip"`
	Results    []check.Result `json:"results"`
	// Custom holds the customer's own checks. They are private to the monitor: the agent
	// sends them, a share never does (WithoutCustom).
	Custom []CustomResult `json:"custom,omitempty"`
	// Label is the agent's name for this exit, sent with agent runs only.
	Label string `json:"label,omitempty"`
}

// CustomResult is one custom check's result: the built-in fields plus the check's title. The URL, headers and
// matchers stay on the machine.
type CustomResult struct {
	check.Result
	Title string `json:"title"`
}

// WithoutCustom returns a copy with no custom results, for sharing in public.
func (d Document) WithoutCustom() Document {
	d.Custom = nil
	d.Label = ""
	return d
}

// New assembles a document.
func New(version string, started time.Time, dur time.Duration, ip IP, results []check.Result) Document {
	if ip.Version == 0 {
		if a, err := netip.ParseAddr(ip.Address); err == nil {
			ip.Version = 4
			if a.Is6() && !a.Is4In6() {
				ip.Version = 6
			}
		}
	}
	return Document{
		Schema:     Schema,
		Tool:       Tool{Name: brand.Name, Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH},
		StartedAt:  started.UTC().Format("2006-01-02T15:04:05Z"),
		DurationMs: dur.Milliseconds(),
		IP:         ip,
		Results:    results,
	}
}

// Masked returns a copy for printing: ip.address as MaskIP gives it, and the full address replaced by the
// masked one in every result detail. The document itself is left untouched, because sharing and the agent must
// send the full address (the API accepts a result only from the IP it describes, compares the two, and shows
// only the masked form in public).
func (d Document) Masked() Document {
	full := d.IP.Address
	out := d
	out.IP.Address = MaskIP(full)
	out.Results = make([]check.Result, len(d.Results))
	copy(out.Results, d.Results)
	if d.Custom != nil {
		out.Custom = make([]CustomResult, len(d.Custom))
		copy(out.Custom, d.Custom)
	}
	if full == "" {
		return out
	}
	for i := range out.Results {
		out.Results[i].Detail = strings.ReplaceAll(out.Results[i].Detail, full, out.IP.Address)
	}
	for i := range out.Custom {
		out.Custom[i].Detail = strings.ReplaceAll(out.Custom[i].Detail, full, out.IP.Address)
	}
	return out
}

// MaskIP hides the host part: IPv4 a.b.c.x, IPv6 the /48 prefix (DESIGN.md section 2).
func MaskIP(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return itoa(int(b[0])) + "." + itoa(int(b[1])) + "." + itoa(int(b[2])) + ".x"
	}
	p, _ := a.Prefix(48)
	return p.Masked().String()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [4]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}
