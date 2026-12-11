package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
)

const cred = "eda_" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

var pub, priv = func() (ed25519.PublicKey, ed25519.PrivateKey) {
	p, k, _ := ed25519.GenerateKey(rand.Reader)
	TestKey(p)
	return p, k
}()

const customOK = `{"version":1,"checks":[{"id":"my-site","title":"My site","request":{"method":"GET","url":"https://shop.example.com/"},"match":[{"when":{"status":["2xx"]},"then":"ok","detail":"Expected answer"}],"default":"auto"}]}`

func body(version int64, extra string) []byte {
	return []byte(fmt.Sprintf(`{"schema":1,"version":%d,"for":"%s","poll_sec":60,"remove":false,"paused":false,"exit":{"id":7,"label":"fra-1"},"interval_sec":900,"services":["netflix","chatgpt"],"family":"4","timeout_sec":12,"update":{"auto":false,"latest":"0.3.1"},"custom":%s,"test_requests":[]%s}`,
		version, Fingerprint(cred), customOK, extra))
}

func signed(b []byte) Response {
	return Response{Body: b, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b)), KID: KeyID(pub), ETag: `"e1"`}
}

func TestFingerprintMatchesServer(t *testing.T) {
	// the Worker: hex(sha256("exitdial-config:" + credential))[:16]
	if got := Fingerprint("ed_example_token_1234"); got != "f22cf9d0e6bf10e5" {
		t.Fatal(got)
	}
	if SigHeader != "X-Exitdial-Config-Signature" || KeyHeader != "X-Exitdial-Config-Key" || UnsignedHeader != "X-Exitdial-Config-Unsigned" {
		t.Fatal(SigHeader, KeyHeader, UnsignedHeader)
	}
}

func TestOpen(t *testing.T) {
	c, err := Open(signed(body(3, "")), Options{Credential: cred})
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 3 || *c.IntervalSec != 900 || *c.Family != "4" || len(*c.Services) != 2 || len(c.CustomDefs) != 1 || c.CustomProblem != "" || c.Exit.Label != "fra-1" {
		t.Fatalf("%+v", c)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	tampered := signed(body(3, ""))
	tampered.Body = append([]byte{}, tampered.Body...)
	tampered.Body[len(tampered.Body)-2] = ' '
	unknownKey := signed(body(3, ""))
	unknownKey.KID = KeyID(other)
	cases := map[string]struct {
		r    Response
		o    Options
		want string
	}{
		"bad signature":        {tampered, Options{Credential: cred}, "signature"},
		"unknown key":          {unknownKey, Options{Credential: cred}, "unknown key"},
		"unsigned":             {Response{Body: body(3, "")}, Options{Credential: cred}, "not signed"},
		"other credential":     {signed(body(3, "")), Options{Credential: "eda_other"}, "not for this"},
		"replay":               {signed(body(2, "")), Options{Credential: cred, MinVersion: 3}, "replay"},
		"schema":               {signed([]byte(`{"schema":2}`)), Options{Credential: cred}, "newer schema"},
		"bad sig, dev allowed": {tampered, Options{Credential: cred, AllowUnsigned: true}, "signature"},
	}
	for name, c := range cases {
		if _, err := Open(c.r, c.o); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Open(Response{Body: body(3, "")}, Options{Credential: cred, AllowUnsigned: true}); err != nil {
		t.Errorf("unsigned in development: %v", err)
	}
	if _, err := Open(signed(body(3, "")), Options{Credential: cred, MinVersion: 3}); err != nil {
		t.Errorf("same version: %v", err)
	}
}

func TestNormalize(t *testing.T) {
	b := []byte(fmt.Sprintf(`{"schema":1,"version":1,"for":"%s","poll_sec":5,"interval_sec":30,"timeout_sec":99,"family":"7","services":["ok-id","Bad Id"],
	  "custom":{"version":1,"checks":[{"id":"p","title":"Post","request":{"method":"POST","url":"https://a.example.com/"},"match":[]}]},
	  "test_requests":[{"id":"Zk3aaaaaaa","expires_at":1,"check":{"id":"t","title":"T","request":{"url":"https://a.example.com/"},"match":[],"default":"auto"}},
	                   {"id":"bad id","expires_at":1,"check":{}}]}`, Fingerprint(cred)))
	c, err := Open(signed(b), Options{Credential: cred})
	if err != nil {
		t.Fatal(err)
	}
	if c.PollSec != MinPollSec || *c.IntervalSec != MinIntervalSec || *c.TimeoutSec != MaxTimeoutSec || c.Family != nil {
		t.Fatalf("clamps: %+v", c)
	}
	if got := *c.Services; len(got) != 1 || got[0] != "ok-id" {
		t.Fatalf("services %v", got)
	}
	if c.CustomDefs != nil || !strings.Contains(c.CustomProblem, "GET or HEAD") {
		t.Fatalf("custom: %v %q", c.CustomDefs, c.CustomProblem)
	}
	if c.TestRequests[0].Problem != "" || c.TestRequests[0].Def.ID != "t" || c.TestRequests[1].Problem == "" {
		t.Fatalf("tests: %+v", c.TestRequests)
	}
	// services: [] stays an empty list (custom checks only), null stays null
	b = []byte(fmt.Sprintf(`{"schema":1,"version":1,"for":"%s","services":[]}`, Fingerprint(cred)))
	if c, _ := Open(signed(b), Options{Credential: cred}); c.Services == nil || len(*c.Services) != 0 || c.PollSec != DefaultPollSec {
		t.Fatalf("empty services: %+v", c)
	}
}

// --- the controller ---------------------------------------------------------------------------------------------

type fakeFetch struct {
	status  int
	resp    Response
	err     error
	etags   []string
	posted  []string
	postErr error
	postSt  int
}

func (f *fakeFetch) Config(_ context.Context, etag string) (int, Response, error) {
	f.etags = append(f.etags, etag)
	return f.status, f.resp, f.err
}

func (f *fakeFetch) TestResult(_ context.Context, id string, r check.Result) (int, error) {
	f.posted = append(f.posted, id+":"+string(r.Status))
	if f.postErr != nil {
		return 0, f.postErr
	}
	if f.postSt == 0 {
		return 200, nil
	}
	return f.postSt, nil
}

func newCtl(t *testing.T, f *fakeFetch, now *time.Time) (*Controller, *int) {
	runs := 0
	c := &Controller{Fetch: f, Store: Store{Dir: t.TempDir()}, Opts: Options{Credential: cred},
		RunTest: func(context.Context, engine.Def) check.Result { runs++; return check.Result{Status: check.OK} },
		Now:     func() time.Time { return *now }}
	return c, &runs
}

func TestControllerKeepsLastGood(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	f := &fakeFetch{status: 200, resp: signed(body(4, ""))}
	c, _ := newCtl(t, f, &now)
	c.Poll(context.Background(), true)
	if c.Applied() == nil || c.Applied().Version != 4 || c.PollEvery() != time.Minute {
		t.Fatalf("not applied: %+v", c.Applied())
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(c.Store.Dir, ConfigFile)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("stored: %v %v", fi, err)
		}
	}
	// a poll within 10 s is skipped; later ones send the ETag
	c.Poll(context.Background(), false)
	now = now.Add(time.Minute)
	f.status = 304
	c.Poll(context.Background(), false)
	if len(f.etags) != 2 || f.etags[1] != `"e1"` || c.Applied().Version != 4 {
		t.Fatalf("etags %v", f.etags)
	}
	// every failure keeps the last good config
	for _, step := range []func(){
		func() { f.status, f.err = 0, errors.New("network down") },
		func() { f.status, f.err = 500, nil },
		func() { f.status, f.resp = 200, signed(body(3, "")) },            // replay
		func() { f.status, f.resp = 200, Response{Body: body(9, "")} },    // unsigned
		func() { f.status, f.resp = 200, signed([]byte(`{"schema":2}`)) }, // newer schema
	} {
		step()
		now = now.Add(time.Minute)
		c.Poll(context.Background(), false)
		if c.Applied() == nil || c.Applied().Version != 4 {
			t.Fatalf("lost the last good config: %+v", c.Applied())
		}
	}
	// 401: no more polls between runs, one before each run
	f.status, f.err = 401, nil
	now = now.Add(time.Minute)
	c.Poll(context.Background(), true)
	n := len(f.etags)
	now = now.Add(time.Minute)
	c.Poll(context.Background(), false)
	if len(f.etags) != n || c.PollEvery() != 0 {
		t.Fatal("polled between runs after a 401")
	}
	// a restart re-verifies the stored config
	c2, _ := newCtl(t, f, &now)
	c2.Store = c.Store
	c2.Start()
	if c2.Applied() == nil || c2.Applied().Version != 4 {
		t.Fatal("stored config not loaded")
	}
	c3, _ := newCtl(t, f, &now)
	c3.Store, c3.Opts.Credential = c.Store, "eda_someone_else_entirely"
	c3.Start()
	if c3.Applied() != nil {
		t.Fatal("stored config of another credential used")
	}
}

func TestControllerTests(t *testing.T) {
	now := time.Unix(1_765_000_000, 0)
	tests := `,"test_requests":[{"id":"Zk3aaaaaaa","expires_at":1765000600,"check":{"id":"t","title":"T","request":{"url":"https://a.example.com/"},"match":[],"default":"auto"}},
	  {"id":"Old0000000","expires_at":1764000000,"check":{"id":"t","title":"T","request":{"url":"https://a.example.com/"},"match":[],"default":"auto"}}]`
	b := []byte(strings.Replace(string(body(5, "")), `,"test_requests":[]`, tests, 1))
	f := &fakeFetch{status: 200, resp: signed(b), postErr: errors.New("down")}
	c, runs := newCtl(t, f, &now)
	c.Poll(context.Background(), false)
	if *runs != 1 || !c.TestsOpen() {
		t.Fatalf("runs %d", *runs)
	}
	// the post failed: posted again at the next poll without running again
	f.postErr, f.status = nil, 304
	now = now.Add(time.Minute)
	c.Poll(context.Background(), false)
	if *runs != 1 || len(f.posted) != 2 || f.posted[1] != "Zk3aaaaaaa:ok" || c.TestsOpen() {
		t.Fatalf("runs %d posted %v", *runs, f.posted)
	}
	now = now.Add(time.Minute)
	c.Poll(context.Background(), false)
	if *runs != 1 || len(f.posted) != 2 {
		t.Fatal("a finished test ran again")
	}
}

func TestProductionKey(t *testing.T) {
	k, err := base64.StdEncoding.DecodeString(ConfigKey)
	if err != nil || len(k) != ed25519.PublicKeySize || KeyID(ed25519.PublicKey(k)) != ConfigKeyID {
		t.Fatalf("ConfigKey does not match its id %s", ConfigKeyID)
	}
	if _, ok := keys[ConfigKeyID]; !ok {
		t.Fatal("production key not trusted")
	}
	// a body signed by another key under the production id is refused
	r := signed(body(1, ""))
	r.KID = ConfigKeyID
	if _, err := Open(r, Options{Credential: cred}); err == nil {
		t.Fatal("accepted a signature by another key")
	}
}

// Checks from the cabinet are remote: public targets only, secrets only for granted origins (engine.Def.IsRemote).
func TestParseChecksMarksRemote(t *testing.T) {
	defs, err := ParseChecks([]byte(`{"version":1,"checks":[{"id":"c1","title":"A","request":{"url":"https://api.example.com/","headers":{"X-K":"${env:EXITDIAL_RULE_K}"}}}]}`))
	if err != nil || len(defs) != 1 || !defs[0].IsRemote() {
		t.Fatalf("%v %+v", err, defs)
	}
}
