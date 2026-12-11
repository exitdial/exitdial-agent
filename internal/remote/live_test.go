package remote_test

// Opt-in check of the agent's config side against a live server (AGENT-CONFIG §5, §5.1). Skipped unless
// EXITDIAL_LIVE_CONFIG_CREDENTIAL_FILE names a file holding an eda_ or ed_ credential; the base is
// EXITDIAL_API (default: production). Only GETs the config (what a running agent does before each run); runs
// no checks and posts nothing. Prints version, issued_at, age, exit id and ETag behaviour, never the credential.
// Against a local Worker with a test CONFIG_SIGNING_KEY, EXITDIAL_LIVE_CONFIG_PUBKEY (raw, base64) trusts its
// public half for this test only. EXITDIAL_LIVE_CONFIG_SKEW (a Go duration, e.g. -2h) skews the agent's clock.
//
//	EXITDIAL_LIVE_CONFIG_CREDENTIAL_FILE=/path/to/cred go test ./internal/remote -run TestLiveConfig -v

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/remote"
)

type liveFetch struct {
	c    *api.Client
	cred string
	last struct {
		status int
		r      remote.Response
	}
}

func (f *liveFetch) Config(ctx context.Context, etag string) (int, remote.Response, error) {
	st, r, err := f.c.AgentConfig(ctx, f.cred, etag)
	f.last.status, f.last.r = st, r
	return st, r, err
}

func (f *liveFetch) TestResult(context.Context, string, check.Result) (int, error) {
	return 0, nil // never posts
}

func TestLiveConfig(t *testing.T) {
	file := os.Getenv("EXITDIAL_LIVE_CONFIG_CREDENTIAL_FILE")
	if file == "" {
		t.Skip("set EXITDIAL_LIVE_CONFIG_CREDENTIAL_FILE to run against a live server")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("credential file not readable")
	}
	cred := strings.TrimSpace(string(b))
	wantKID := remote.ConfigKeyID
	if p := os.Getenv("EXITDIAL_LIVE_CONFIG_PUBKEY"); p != "" {
		k, err := base64.StdEncoding.DecodeString(p)
		if err != nil || len(k) != ed25519.PublicKeySize {
			t.Fatal("EXITDIAL_LIVE_CONFIG_PUBKEY: not a raw base64 Ed25519 key")
		}
		remote.TestKey(k)
		wantKID = remote.KeyID(k)
	}
	base := os.Getenv(brand.APIEnv)
	if base == "" {
		base = brand.DefaultAPI
	}
	f := &liveFetch{c: api.New(base, "0.3.0-livecheck", check.Auto), cred: cred}
	var logs bytes.Buffer
	ctl := &remote.Controller{Fetch: f, Store: remote.Store{Dir: t.TempDir()}, Opts: remote.Options{Credential: cred},
		Log: slog.New(slog.NewTextHandler(&logs, nil))}
	if s := os.Getenv("EXITDIAL_LIVE_CONFIG_SKEW"); s != "" {
		skew, err := time.ParseDuration(s)
		if err != nil {
			t.Fatal("EXITDIAL_LIVE_CONFIG_SKEW: not a duration")
		}
		ctl.Now = func() time.Time { return time.Now().Add(skew) }
	}
	defer func() { t.Logf("agent log:\n%s", strings.ReplaceAll(logs.String(), cred, "[credential]")) }()

	ctx := context.Background()
	ctl.Poll(ctx, true)
	cfg := ctl.Applied()
	if f.last.status != 200 || cfg == nil {
		t.Fatalf("first poll: HTTP %d, nothing applied (see the agent log)", f.last.status)
	}
	date := f.last.r.Date
	exit := int64(0)
	if cfg.Exit != nil {
		exit = cfg.Exit.ID
	}
	t.Logf("signed with key %s; version %d, issued_at %d, Date %d (age %d s, local clock %+d s), poll_sec %d, exit %d",
		f.last.r.KID, cfg.Version, cfg.IssuedAt, date, date-cfg.IssuedAt, time.Now().Unix()-date, cfg.PollSec, exit)
	switch {
	case f.last.r.Sig == "" || f.last.r.KID != wantKID:
		t.Errorf("not signed with key %s", wantKID)
	case cfg.IssuedAt == 0:
		t.Error("no issued_at")
	case date == 0:
		t.Error("no Date header")
	case date-cfg.IssuedAt > 60 || cfg.IssuedAt-date > 5:
		t.Errorf("issued_at not near Date: age %d s", date-cfg.IssuedAt)
	case ctl.Stale() || len(ctl.RemoteChecks()) != len(cfg.CustomDefs):
		t.Error("fresh body reported stale")
	}
	if remote.Enrolled(cred) && exit == 0 {
		t.Error("eda_ credential got no exit (the server binds its own once the exit has run)")
	}
	if remote.Enrolled(cred) && exit != 0 && ctl.Store.LoadBinding(remote.Fingerprint(cred)) != exit {
		t.Error("binding not stored")
	}

	// within the same 10-minute bucket the second poll is a 304 (or, across a bucket edge, a fresher 200)
	time.Sleep(11 * time.Second) // Poll skips a fetch within 10 s
	ctl.Poll(ctx, true)
	switch f.last.status {
	case 304:
		t.Logf("second poll: 304, Date %d", f.last.r.Date)
		if f.last.r.Date == 0 {
			t.Error("304 without Date")
		}
	case 200:
		t.Logf("second poll: 200 (bucket rolled over), issued_at %d", ctl.Applied().IssuedAt)
		if ctl.Applied().IssuedAt < cfg.IssuedAt {
			t.Error("second body older than the first")
		}
	default:
		t.Errorf("second poll: HTTP %d", f.last.status)
	}
}
