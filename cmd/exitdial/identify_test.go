package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/netinfo"
	"exitdial.com/checker/internal/report"
)

// stubIdentify replaces the network seams for one test.
func stubIdentify(t *testing.T, who error, tr error, look func(string) (netinfo.Info, error)) *int {
	t.Helper()
	ow, ot, ol := whoamiFn, traceFn, lookupFn
	t.Cleanup(func() { whoamiFn, traceFn, lookupFn = ow, ot, ol })
	calls := new(int)
	whoamiFn = func(context.Context, *api.Client) (report.IP, error) {
		if who != nil {
			return report.IP{}, who
		}
		return report.IP{Address: "203.0.113.7", Version: 4, ASN: 64500, Org: "From API", Country: "DE"}, nil
	}
	traceFn = func(context.Context, check.Family) (report.IP, error) {
		if tr != nil {
			return report.IP{}, tr
		}
		return report.IP{Address: "203.0.113.7", Version: 4, Country: "DE"}, nil
	}
	lookupFn = func(_ context.Context, addr string) (netinfo.Info, error) {
		*calls++
		return look(addr)
	}
	return calls
}

func TestIdentifyFallbacks(t *testing.T) {
	oracle := func(string) (netinfo.Info, error) { return netinfo.Info{ASN: 31898, Holder: "Oracle Corporation"}, nil }
	noHost := errors.New("dial tcp: lookup exitdial.com: no such host")
	ctx := context.Background()

	t.Run("whoami works", func(t *testing.T) {
		calls := stubIdentify(t, nil, nil, oracle)
		var e bytes.Buffer
		ip := identify(ctx, nil, check.Auto, true, &e)
		if ip.ASN != 64500 || *calls != 0 || e.Len() != 0 {
			t.Fatalf("%+v calls=%d %q", ip, *calls, e.String())
		}
	})
	t.Run("trace + RIPEstat", func(t *testing.T) {
		calls := stubIdentify(t, noHost, nil, oracle)
		var e bytes.Buffer
		ip := identify(ctx, nil, check.Auto, true, &e)
		if ip.ASN != 31898 || ip.Org != "Oracle Corporation" || ip.Country != "DE" || *calls != 1 {
			t.Fatalf("%+v calls=%d", ip, *calls)
		}
		if !strings.Contains(e.String(), "API host does not resolve") || !strings.Contains(e.String(), "ASN from RIPEstat") {
			t.Errorf("note: %q", e.String())
		}
	})
	t.Run("lookup off", func(t *testing.T) {
		calls := stubIdentify(t, noHost, nil, oracle)
		var e bytes.Buffer
		ip := identify(ctx, nil, check.Auto, false, &e)
		if ip.ASN != 0 || ip.Address == "" || *calls != 0 || !strings.Contains(e.String(), "lookup off") {
			t.Fatalf("%+v calls=%d %q", ip, *calls, e.String())
		}
	})
	t.Run("lookup fails", func(t *testing.T) {
		stubIdentify(t, noHost, nil, func(string) (netinfo.Info, error) { return netinfo.Info{}, netinfo.ErrNotAnnounced })
		var e bytes.Buffer
		ip := identify(ctx, nil, check.Auto, true, &e)
		if ip.ASN != 0 || ip.Address == "" || !strings.Contains(e.String(), "not announced") {
			t.Fatalf("%+v %q", ip, e.String())
		}
	})
	t.Run("trace fails too", func(t *testing.T) {
		calls := stubIdentify(t, noHost, errors.New("offline"), oracle)
		var e bytes.Buffer
		if ip := identify(ctx, nil, check.Auto, true, &e); ip.Address != "" || *calls != 0 {
			t.Fatalf("%+v", ip)
		}
	})
}

func TestLookupAllowed(t *testing.T) {
	for v, want := range map[string]bool{"": true, "0": true, "1": false, "yes": false, "true": false, "false": true} {
		t.Setenv("EXITDIAL_NO_LOOKUP", v)
		if got := lookupAllowed(false); got != want {
			t.Errorf("EXITDIAL_NO_LOOKUP=%q: %v", v, got)
		}
	}
	t.Setenv("EXITDIAL_NO_LOOKUP", "")
	if lookupAllowed(true) {
		t.Error("--no-lookup ignored")
	}
}

func TestParseTrace(t *testing.T) {
	ip, err := parseTrace([]byte("fl=1\nip=2001:db8::1\nloc=XX\n"))
	if err != nil || ip.Version != 6 || ip.Country != "" {
		t.Fatalf("%+v %v", ip, err)
	}
	if _, err := parseTrace([]byte("nothing")); err == nil {
		t.Error("no ip accepted")
	}
}
