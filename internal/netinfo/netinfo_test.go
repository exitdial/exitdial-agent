package netinfo

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(code int, body string) rtFunc {
	return func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	}
}

// Shape of a RIPEstat prefix-overview answer (trimmed; documentation addresses and ASN, RFC 5737 / RFC 5398).
const prefixAnswer = `{"status":"ok","data":{"is_less_specific":true,"announced":true,"asns":[{"asn":64500,"holder":"EXAMPLE-AS-64500 - Example Hosting"}],"resource":"198.51.100.0/24","type":"prefix"}}`

func TestLookup(t *testing.T) {
	var asked string
	c := New(rtFunc(func(r *http.Request) (*http.Response, error) {
		asked = r.URL.String()
		return answer(200, prefixAnswer)(r)
	}))
	info, err := c.Lookup(context.Background(), "198.51.100.50")
	if err != nil || info.ASN != 64500 || info.Holder != "Example Hosting" || info.Prefix != "198.51.100.0/24" {
		t.Fatalf("got %+v, %v", info, err)
	}
	if !strings.Contains(asked, "resource=198.51.100.0%2F24") || strings.Contains(asked, "100.50") {
		t.Errorf("full address leaked or wrong prefix: %s", asked)
	}
	if !strings.Contains(asked, "sourceapp=") {
		t.Errorf("no sourceapp: %s", asked)
	}
}

func TestLookupErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := New(answer(200, `{"data":{"announced":false,"asns":[]}}`)).Lookup(ctx, "10.0.0.1"); !errors.Is(err, ErrNotAnnounced) {
		t.Errorf("private space: %v", err)
	}
	if _, err := New(answer(503, "busy")).Lookup(ctx, "203.0.113.7"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("503: %v", err)
	}
	if _, err := New(answer(200, "<html>")).Lookup(ctx, "203.0.113.7"); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := New(answer(200, prefixAnswer)).Lookup(ctx, "not-an-ip"); err == nil {
		t.Error("bad address accepted")
	}
}

func TestQueryPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.77":         "203.0.113.0/24",
		"::ffff:203.0.113.77":  "203.0.113.0/24",
		"2a01:4f8:c0c:1234::1": "2a01:4f8:c0c::/48",
	} {
		if got, err := QueryPrefix(in); err != nil || got != want {
			t.Errorf("QueryPrefix(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestCleanHolder(t *testing.T) {
	for in, want := range map[string]string{
		"ORACLE-BMC-31898 - Oracle Corporation": "Oracle Corporation",
		"HETZNER-AS Hetzner Online GmbH":        "Hetzner Online GmbH",
		"CLOUDFLARENET - Cloudflare, Inc.":      "Cloudflare, Inc.",
		"AMAZON-02 - Amazon.com, Inc., US":      "Amazon.com, Inc.",
		"OVH SAS":                               "OVH SAS",
		"Some Small ISP":                        "Some Small ISP",
	} {
		if got := CleanHolder(in); got != want {
			t.Errorf("CleanHolder(%q) = %q, want %q", in, got, want)
		}
	}
}
