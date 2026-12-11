package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
)

func TestMaskIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":               "203.0.113.x",
		"::ffff:203.0.113.7":        "203.0.113.x",
		"2001:db8:abcd:1234:5::1":   "2001:db8:abcd::/48",
		"2a01:4f8:c17:1234:ffff::9": "2a01:4f8:c17::/48",
		"not an ip":                 "",
	}
	for in, want := range cases {
		if got := MaskIP(in); got != want {
			t.Errorf("MaskIP(%q)=%q want %q", in, got, want)
		}
	}
}

func TestDocumentJSONShape(t *testing.T) {
	doc := New("0.1.0", time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), 8123*time.Millisecond,
		IP{Address: "203.0.113.7", ASN: 24940, Org: "Hetzner Online GmbH", Country: "DE", City: "Falkenstein"},
		[]check.Result{{ID: "netflix", Status: check.Partial, Region: "DE", Detail: "Originals only", LatencyMs: 412}})
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"schema", "tool", "startedAt", "durationMs", "ip", "results"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %s", k)
		}
	}
	if m["schema"].(float64) != 2 || m["startedAt"] != "2026-12-10T10:00:00Z" || doc.IP.Version != 4 {
		t.Errorf("bad values: %s", b)
	}
	res := m["results"].([]any)[0].(map[string]any)
	for _, k := range []string{"id", "status", "region", "detail", "confidence", "latencyMs"} {
		if _, ok := res[k]; !ok {
			t.Errorf("result missing %s", k)
		}
	}
	tool := m["tool"].(map[string]any)
	if tool["name"] != "exitdial" || tool["os"] == "" || tool["arch"] == "" {
		t.Errorf("tool: %v", tool)
	}
}

func TestMaskedCopy(t *testing.T) {
	doc := New("0.2.0", time.Now(), time.Second,
		IP{Address: "203.0.113.7", ASN: 24940, Country: "DE"},
		[]check.Result{{ID: "reddit", Status: check.Flagged, Detail: "Blocked: 203.0.113.7 is listed"}, {ID: "netflix", Status: check.OK}})
	m := doc.Masked()
	if m.IP.Address != "203.0.113.x" || m.Results[0].Detail != "Blocked: 203.0.113.x is listed" {
		t.Fatalf("not masked: %+v", m)
	}
	// the original (used for --share and the agent) keeps the full address, including in details
	if doc.IP.Address != "203.0.113.7" || doc.Results[0].Detail != "Blocked: 203.0.113.7 is listed" {
		t.Fatalf("original modified: %+v", doc)
	}
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), "203.0.113.7") {
		t.Fatalf("full address in masked JSON: %s", b)
	}
	v6 := New("0.2.0", time.Now(), time.Second, IP{Address: "2001:db8:abcd:12::1"}, nil).Masked()
	if v6.IP.Address != "2001:db8:abcd::/48" {
		t.Errorf("v6 masked to %q", v6.IP.Address)
	}
	if e := New("0.2.0", time.Now(), time.Second, IP{}, nil).Masked(); e.IP.Address != "" {
		t.Errorf("unknown address became %q", e.IP.Address)
	}
}
