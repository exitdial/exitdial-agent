package report

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
)

// IngestMaxBody is the cloud's limit for one agent run.
const IngestMaxBody = 512 << 10

// Encode is the JSON the CLI and agent send: no HTML escaping, so <, > and & cost one byte, not six.
func Encode(d Document) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

var ipCandidate = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[0-9A-Za-z]+)?`)

// ScrubIPs replaces IP address literals with "[ip]" (the cloud scrubs too; this keeps them off the wire).
func ScrubIPs(s string) string {
	return ipCandidate.ReplaceAllStringFunc(s, func(m string) string {
		if _, err := netip.ParseAddr(m); err == nil {
			return "[ip]"
		}
		return m
	})
}

// ForIngest is the document as the agent uploads it. Custom titles and details lose IP literals (a title can reach
// a public status page), and if the JSON would exceed
// limit, custom results give way (details emptied first, then results dropped from the end) so the built-in
// results always arrive. It returns how many custom results were dropped.
func ForIngest(d Document, limit int) (Document, int, error) {
	if d.Custom != nil {
		c := make([]CustomResult, len(d.Custom))
		copy(c, d.Custom)
		for i := range c {
			c[i].Title = ScrubIPs(c[i].Title)
			c[i].Detail = ScrubIPs(c[i].Detail)
		}
		d.Custom = c
	}
	fits := func(x Document) (bool, error) {
		b, err := Encode(x)
		return len(b) <= limit, err
	}
	ok, err := fits(d)
	if err != nil || ok || len(d.Custom) == 0 {
		return d, 0, err
	}
	for i := range d.Custom {
		d.Custom[i].Detail = ""
	}
	if ok, err = fits(d); err != nil || ok {
		return d, 0, err
	}
	// the largest number of custom results that still fits
	all := d.Custom
	lo, hi := 0, len(all)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		d.Custom = all[:mid]
		if ok, err = fits(d); err != nil {
			return d, 0, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	d.Custom = all[:lo]
	if lo == 0 {
		d.Custom = nil
	}
	return d, len(all) - lo, nil
}
