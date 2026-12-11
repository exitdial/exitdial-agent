package report

import (
	"strings"
	"testing"

	"exitdial.com/checker/internal/check"
)

func TestScrubIPs(t *testing.T) {
	cases := map[string]string{
		"blocked 203.0.113.9 at edge":     "blocked [ip] at edge",
		"via 2001:db8::1 and fe80::1%en0": "via [ip] and [ip]",
		"version 1.2.3 and 12:30:45":      "version 1.2.3 and 12:30:45",
		"HTTP 403":                        "HTTP 403",
	}
	for in, want := range cases {
		if got := ScrubIPs(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// 500 custom results with the longest titles and details, written in characters JSON must escape, still upload:
// custom results give way, built-in ones never do.
func TestForIngestFits(t *testing.T) {
	d := Document{Schema: Schema, IP: IP{Address: "203.0.113.7"}}
	for i := 0; i < 200; i++ {
		d.Results = append(d.Results, check.FailedRes(strings.Repeat("x", 80)))
	}
	for i := 0; i < 500; i++ {
		d.Custom = append(d.Custom, CustomResult{Result: check.Result{ID: strings.Repeat("c", 36) + string(rune('a'+i%26)), Status: check.OK, Detail: strings.Repeat(" ", 80) + " 198.51.100.4"}, Title: strings.Repeat(`"`, 60)})
	}
	full, _ := Encode(d)
	const limit = 64 << 10
	if len(full) <= limit {
		t.Fatalf("test document too small: %d", len(full))
	}
	out, dropped, err := ForIngest(d, limit)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Encode(out)
	if len(b) > limit || len(out.Results) != 200 || dropped == 0 || len(out.Custom)+dropped != 500 {
		t.Fatalf("size %d, results %d, custom %d, dropped %d", len(b), len(out.Results), len(out.Custom), dropped)
	}
	if d.Custom[0].Detail == "" {
		t.Fatal("ForIngest changed the caller's document")
	}
	// within the limit: only the scrub
	small := Document{Custom: []CustomResult{{Result: check.Result{Detail: "from 192.0.2.1"}, Title: "API via 203.0.113.7"}}}
	out, dropped, _ = ForIngest(small, limit)
	if dropped != 0 || out.Custom[0].Detail != "from [ip]" || out.Custom[0].Title != "API via [ip]" ||
		small.Custom[0].Detail != "from 192.0.2.1" || small.Custom[0].Title != "API via 203.0.113.7" {
		t.Fatalf("scrub: %+v", out.Custom)
	}
}

func TestEncodeNoHTMLEscape(t *testing.T) {
	b, _ := Encode(Document{Label: "a<b>&"})
	if !strings.Contains(string(b), `"label":"a<b>&"`) {
		t.Fatal(string(b))
	}
}
