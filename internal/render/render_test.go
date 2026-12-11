package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestTable(t *testing.T) {
	doc := report.New("0.1.0", time.Unix(0, 0), 3200*time.Millisecond,
		report.IP{Address: "203.0.113.7", ASN: 24940, Org: "Hetzner", Country: "DE", City: "Falkenstein"},
		[]check.Result{
			{ID: "netflix", Status: check.Partial, Region: "DE", Detail: "Originals only", LatencyMs: 412},
			{ID: "chatgpt", Status: check.OK, Detail: "Answered normally", LatencyMs: 90},
		})
	var b bytes.Buffer
	Table(&b, doc, Options{Catalog: testCatalog})
	out := b.String()
	for _, want := range []string{"203.0.113.x", "AS24940 Hetzner", "Streaming", "AI", "Netflix", "Originals only",
		"◐ partial", "● works", "Clean: nothing refuses this address. 1 partial (Netflix).", "1 works · 1 partial · 0 blocked · 2 checks in 3.2s"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("colour codes without Color")
	}
	b.Reset()
	Table(&b, doc, Options{Color: true, ShowIP: true, Catalog: testCatalog})
	out = b.String()
	for _, want := range []string{"\x1b[33m◐ partial", "203.0.113.7", "\x1b[2mAnswered normally", "\x1b[1;32mClean"} {
		if !strings.Contains(out, want) {
			t.Errorf("colour/show-ip: missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[2mOriginals only") {
		t.Error("a problem row is dimmed")
	}
}

func TestTableVocabulary(t *testing.T) {
	doc := report.New("0.1.0", time.Unix(0, 0), time.Second, report.IP{Country: "UA"},
		[]check.Result{
			{ID: "perplexity", Status: check.Flagged, Confidence: check.Signal, Detail: "Cloudflare challenge (a browser may pass)"},
			{ID: "reddit", Status: check.Flagged, Confidence: check.Confirmed, Detail: "Refused by the site"},
			{ID: "netflix", Status: check.Partial, Confidence: check.Signal, Detail: "Originals only"},
			{ID: "disneyplus", Status: check.Region, Confidence: check.Confirmed, Detail: "Not offered"},
			{ID: "dazn", Status: check.Failed, Confidence: check.Signal, Detail: "x"},
			{ID: "openaiapi", Status: check.OK, Confidence: check.Confirmed, Detail: "Endpoint reached"},
		})
	var b bytes.Buffer
	Table(&b, doc, Options{Catalog: testCatalog, Color: true})
	out := b.String()
	for _, want := range []string{
		"\x1b[33m◐ challenge", // amber, not red: a challenge is not a confirmed block
		"\x1b[31m× blocked", "◐ partial*", "\x1b[36m◌ not in region", "\x1b[2m○ check failed",
		"Blocked by 1: Reddit. Challenged by 1: perplexity. 1 not offered in UA, 1 partial (Netflix), 1 check failed.",
		"AI APIs (pack ai-api)", "not a confirmed block", "* = inferred",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, bad := range []string{"failed*", "\x1b[35m", "\x1b[90m", "flagged", " ok "} {
		if strings.Contains(out, bad) {
			t.Errorf("%q in:\n%s", bad, out)
		}
	}
	// the pack's rows are under its own heading, after the categories
	if i, j := strings.Index(out, "AI APIs (pack ai-api)"), strings.Index(out, "Social"); i < j {
		t.Errorf("pack heading before the categories:\n%s", out)
	}
	b.Reset()
	Table(&b, doc, Options{Catalog: testCatalog, ASCII: true})
	for _, want := range []string{"x blocked", "~ challenge", "- not in region", "? check failed", "+ works", "1 works, 0 partial"[:7]} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("ASCII: missing %q in:\n%s", want, b.String())
		}
	}
	if strings.ContainsAny(b.String(), "●◐◌×○·") {
		t.Errorf("non-ASCII marks in ASCII mode:\n%s", b.String())
	}
}

func TestVerdict(t *testing.T) {
	rows := func(st ...check.Status) []row {
		var out []row
		for i, s := range st {
			out = append(out, row{name: string(rune('A' + i)), r: check.Result{Status: s, Confidence: check.Confirmed}})
		}
		return out
	}
	for _, c := range []struct {
		in   []row
		want string
	}{
		{rows(check.OK, check.OK), "Clean: nothing refuses this address."},
		{rows(check.Unknown, check.Failed), "No verdict: no check gave a reading."},
		{rows(check.Flagged, check.Flagged, check.Flagged, check.Flagged, check.Flagged, check.Flagged, check.Flagged), "Blocked by 7: A, B, C, D, E and 2 more."},
		{rows(check.OK, check.Region, check.Unknown), "Clean: nothing refuses this address. 1 not offered in DE, 1 check without a reading."},
	} {
		if got, _ := verdict(c.in, "DE"); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

var testCatalog = []check.Service{
	{ID: "netflix", Title: "Netflix", Category: check.Streaming},
	{ID: "disneyplus", Title: "Disney+", Category: check.Streaming},
	{ID: "chatgpt", Title: "ChatGPT", Category: check.AI},
	{ID: "openaiapi", Title: "OpenAI API", Category: check.AI, Pack: "ai-api"},
	{ID: "reddit", Title: "Reddit", Category: check.Social},
}
