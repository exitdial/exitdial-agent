package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/remote"
)

// Test requests from the cabinet are remote checks: public targets only, a secret only for a granted
// origin, and one log line per check, variable and origin.
func TestRunTestIsRemote(t *testing.T) {
	oldT, oldR := customTransport, customResolve
	t.Cleanup(func() { customTransport, customResolve = oldT, oldR })
	hits := 0
	customTransport = check.NewHandlerTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	customResolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "metadata.example" {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	parse := func(js string) check.Result {
		defs, err := remote.ParseChecks([]byte(js))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))
		r := runTest(context.Background(), defs[0], check.Auto, log)
		r2 := runTest(context.Background(), defs[0], check.Auto, log)
		if r2.Status != r.Status || strings.Count(buf.String(), "not granted") > 1 {
			t.Fatalf("second run / log: %s %q", r2.Status, buf.String())
		}
		return r
	}
	if r := parse(`{"version":1,"checks":[{"id":"t1","title":"T","request":{"url":"https://metadata.example/"}}]}`); r.Status != check.Failed || hits != 0 {
		t.Fatalf("private target: %s %q hits=%d", r.Status, r.Detail, hits)
	}
	t.Setenv("EXITDIAL_RULE_RS_TOKEN", "s3cret")
	js := `{"version":1,"checks":[{"id":"t2","title":"T","request":{"url":"https://api.example.com/","headers":{"Authorization":"${env:EXITDIAL_RULE_RS_TOKEN}"}}}]}`
	if r := parse(js); r.Status != check.Unknown || !strings.Contains(r.Detail, "not granted") || hits != 0 {
		t.Fatalf("ungranted secret: %s %q hits=%d", r.Status, r.Detail, hits)
	}
	t.Setenv("EXITDIAL_RULE_RS_TOKEN_ORIGINS", "https://api.example.com")
	if r := parse(js); r.Status == check.Unknown || hits != 2 {
		t.Fatalf("granted secret: %s %q hits=%d", r.Status, r.Detail, hits)
	}
}
