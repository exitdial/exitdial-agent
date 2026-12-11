package reach

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"exitdial.com/checker/internal/plan"
)

var testPriv = func() ed25519.PrivateKey {
	k := ed25519.NewKeyFromSeed(make([]byte, 32))
	plan.TestKey("reach-test", k.Public().(ed25519.PublicKey))
	return k
}()

// listOf builds n valid targets, two per country, some with IPv6.
func listOf(n int) []Target {
	out := make([]Target, 0, n)
	for i := 0; i < n; i++ {
		cc := fmt.Sprintf("%c%c", 'A'+i/2/26, 'A'+(i/2)%26)
		t := Target{CC: cc, Host: fmt.Sprintf("x%d-as%d.anchors.atlas.ripe.net", i, 64500+i), IP: fmt.Sprintf("193.0.%d.%d", i/250, i%250+1), ASN: 64500 + i}
		if i%2 == 0 {
			t.IP6, t.ASN6 = fmt.Sprintf("2001:67c:%x::1", i+1), 64500+i
		}
		out = append(out, t)
	}
	return out
}

func sealList(t *testing.T, l any) []byte {
	t.Helper()
	payload, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	b, err := plan.SealPayload(payload, "reach-test", testPriv)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func goodList(now time.Time, n int) TargetList {
	return TargetList{Kind: TargetsKind, V: 1, Generated: now.Add(-time.Hour).Unix(), Expires: now.Add(21 * 24 * time.Hour).Unix(), Targets: listOf(n)}
}

func TestOpenTargetList(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	l, err := OpenTargetList(sealList(t, goodList(now, 120)), now)
	if err != nil || len(l.Targets) != 120 {
		t.Fatalf("good list: %v", err)
	}
	expired := goodList(now, 120)
	expired.Expires = now.Add(-time.Hour).Unix()
	short := goodList(now, 20)
	bad := goodList(now, 120)
	bad.Targets[7].IP = "10.0.0.1"
	badV6 := goodList(now, 120)
	badV6.Targets[8].IP6 = "fd00::1"
	plain := goodList(now, 120)
	plain.Kind = ""
	for name, b := range map[string][]byte{
		"expired":         sealList(t, expired),
		"too short":       sealList(t, short),
		"a private v4":    sealList(t, bad),
		"a private v6":    sealList(t, badV6),
		"no kind":         sealList(t, plain),
		"a plan envelope": sealList(t, map[string]any{"v": 1, "issued": now.Unix(), "expires": now.Add(time.Hour).Unix(), "services": []any{}}),
		"not signed":      []byte(`{"kind":"reach-targets"}`),
	} {
		if _, err := OpenTargetList(b, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a forged signature
	e := map[string]string{}
	_ = json.Unmarshal(sealList(t, goodList(now, 120)), &e)
	e["sig"] = e["sig"][:10] + "AAAA" + e["sig"][14:]
	forged, _ := json.Marshal(e)
	if _, err := OpenTargetList(forged, now); err == nil {
		t.Error("forged signature accepted")
	}
	// and a target list is never a plan
	if _, err := plan.Open(sealList(t, goodList(now, 120)), now); err == nil {
		t.Error("plan.Open accepted a target list")
	}
}

func TestTargetSourceLoad(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	var fetches atomic.Int32
	list := sealList(t, goodList(now, 110))
	src := TargetSource{Dir: dir, Fetch: func(context.Context) ([]byte, error) { fetches.Add(1); return list, nil }}
	ts, from, err := src.Load(context.Background())
	if err != nil || from != "cloud" || len(ts) != 110 {
		t.Fatalf("first: %s %d %v", from, len(ts), err)
	}
	if _, err := os.Stat(filepath.Join(dir, TargetsCacheFile)); err != nil {
		t.Fatal("not cached")
	}
	// within a week: the cache, no request
	ts, from, _ = src.Load(context.Background())
	if from != "cache" || len(ts) != 110 || fetches.Load() != 1 {
		t.Fatalf("second: %s, %d fetches", from, fetches.Load())
	}
	// a week later the cloud fails: still the cache, with the reason
	src.Now = func() time.Time { return now.Add(8 * 24 * time.Hour) }
	src.Fetch = func(context.Context) ([]byte, error) { return nil, errors.New("HTTP 503") }
	ts, from, err = src.Load(context.Background())
	if from != "cache" || err == nil || len(ts) != 110 {
		t.Fatalf("stale: %s %v", from, err)
	}
	// a bad list from the cloud never replaces the cache
	src.Fetch = func(context.Context) ([]byte, error) { return sealList(t, goodList(now, 5)), nil }
	if _, from, _ = src.Load(context.Background()); from != "cache" {
		t.Fatalf("bad list: %s", from)
	}
	// no cache, no cloud: the embedded list
	ts, from, err = TargetSource{Fetch: func(context.Context) ([]byte, error) { return nil, errors.New("offline") }}.Load(context.Background())
	if from != "embedded" || err == nil || len(ts) < 100 {
		t.Fatalf("embedded: %s %d %v", from, len(ts), err)
	}
}

func TestProbeIPv6(t *testing.T) {
	var dialed []string
	p := Prober{Network: "tcp6", Timeout: time.Second, Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, network+" "+addr)
		return nil, context.DeadlineExceeded
	}}
	v6 := Target{CC: "DE", Host: "de-a-as1.anchors.atlas.ripe.net", IP: "193.0.0.1", ASN: 1, IP6: "2001:67c:2e8::1", ASN6: 3333}
	r := p.Probe(context.Background(), v6)
	if len(dialed) != 2 || dialed[0] != "tcp6 [2001:67c:2e8::1]:443" || dialed[1] != "tcp6 [2001:67c:2e8::1]:80" || r.ASN != 3333 {
		t.Fatalf("dialed %v, asn %d", dialed, r.ASN)
	}
	dialed = nil
	if r := p.Probe(context.Background(), anchor); r.Verdict != Failed || len(dialed) != 0 {
		t.Fatalf("a target without IPv6 was dialed over tcp6: %v", dialed)
	}
	if len(WithIPv6([]Target{anchor, v6})) != 1 {
		t.Fatal("WithIPv6")
	}
}

func TestFoldNets(t *testing.T) {
	rs := []TargetResult{{ASN: 2, Verdict: OK}, {ASN: 1, Verdict: Reset}, {ASN: 1, Verdict: OK}, {Verdict: OK}}
	got := FoldNets("CN", rs)
	want := []Net{{ASN: 1, Verdict: Partial, OK: 1, Total: 2}, {ASN: 2, Verdict: Reachable, OK: 1, Total: 1}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v", got)
	}
}
