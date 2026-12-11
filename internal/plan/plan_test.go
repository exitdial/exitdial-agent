package plan

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
)

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	TestKey("t1", pub)
	return priv
}

func parse(t *testing.T, js string) *Plan {
	t.Helper()
	var p Plan
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

const svcJSON = `{"v":1,"id":"x","issued":%d,"expires":%d,"services":[{"id":"netflix","title":"Netflix","category":"streaming","homepage":"https://www.netflix.com",
 "steps":[{"id":"a","url":"https://www.netflix.com/"}]}]}`

func TestOpen(t *testing.T) {
	priv := testKey(t)
	now := time.Now()
	p := parse(t, fmt.Sprintf(svcJSON, now.Unix(), now.Add(time.Hour).Unix()))
	env, err := Seal(p, "t1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(env, now); err != nil || got.Services[0].ID != "netflix" {
		t.Fatalf("open: %v", err)
	}
	if _, err := Open(env, now.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired plan accepted: %v", err)
	}
	// a changed payload fails the signature
	var e Envelope
	_ = json.Unmarshal(env, &e)
	other, _ := Seal(parse(t, strings.Replace(fmt.Sprintf(svcJSON, now.Unix(), now.Add(time.Hour).Unix()), "www.netflix.com/", "www.netflix.com/x", 1)), "t1", priv)
	var e2 Envelope
	_ = json.Unmarshal(other, &e2)
	e.Payload = e2.Payload
	forged, _ := json.Marshal(e)
	if _, err := Open(forged, now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("forged plan accepted: %v", err)
	}
	// another key
	_, priv2, _ := ed25519.GenerateKey(nil)
	bad, _ := Seal(p, "t1", priv2)
	if _, err := Open(bad, now); err == nil {
		t.Error("plan signed with another key accepted")
	}
	unknown, _ := Seal(p, "zz", priv)
	if _, err := Open(unknown, now); err == nil || !strings.Contains(err.Error(), "unknown signing key") {
		t.Errorf("unknown kid: %v", err)
	}
}

func TestValidate(t *testing.T) {
	head := `{"v":1,"services":[{"id":"s","title":"S","steps":[`
	cases := map[string]string{
		"http":            `{"id":"a","url":"http://www.netflix.com/"}`,
		"user info":       `{"id":"a","url":"https://u:p@www.netflix.com/"}`,
		"host template":   `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"h","header":"X"}]},{"id":"b","url":"https://{a.h}.com/"}`,
		"unknown tmpl":    `{"id":"a","url":"https://www.netflix.com/{z.q}"}`,
		"bad header":      `{"id":"a","url":"https://www.netflix.com/","headers":{"Host":"x"}}`,
		"get body":        `{"id":"a","url":"https://www.netflix.com/","body":"x"}`,
		"later cond":      `{"id":"a","url":"https://www.netflix.com/","if":[{"step":"b","f":"status","eq":"200"}]},{"id":"b","url":"https://www.netflix.com/"}`,
		"two ops":         `{"id":"a","url":"https://www.netflix.com/"},{"id":"b","url":"https://www.netflix.com/","if":[{"step":"a","f":"status","eq":"200","ne":"1"}]}`,
		"body no regex":   `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v"}]}`,
		"bad regex":       `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v","re":"("}]}`,
		"no group":        `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v","re":"a","g":1}]}`,
		"two sources":     `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v","header":"A","cookie":"b"}]}`,
		"in unknown":      `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v","in":"w","re":"a"}]}`,
		"as without json": `{"id":"a","url":"https://www.netflix.com/","x":[{"n":"v","header":"A","as":"type"}]}`,
		"repeated step":   `{"id":"a","url":"https://www.netflix.com/"},{"id":"a","url":"https://www.netflix.com/"}`,
	}
	for name, steps := range cases {
		if err := parse(t, head+steps+`]}]}`).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a step that needs a newer binary is not validated (it is skipped when run)
	if err := parse(t, head+`{"id":"a","need":99,"url":"gopher://x","x":[{"n":"q","newKind":1}]}`+`]}]}`).Validate(); err != nil {
		t.Errorf("future step: %v", err)
	}
}

type routes map[string]func(w http.ResponseWriter, r *http.Request)

func (rt routes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f, ok := rt[r.Host+r.URL.Path]; ok {
		f(w, r)
		return
	}
	http.Error(w, "no route", 599)
}

func run(t *testing.T, js string, rt routes, o Options) ServiceObs {
	t.Helper()
	p := parse(t, `{"v":1,"services":[{"id":"s","title":"S","steps":`+js+`}]}`)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	c := check.NewClient(check.ClientOptions{Transport: check.NewHandlerTransport(rt)})
	return RunService(context.Background(), &p.Services[0], c, o)
}

func TestExtracts(t *testing.T) {
	rt := routes{
		"www.netflix.com/": func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "countryCode", Value: "de", Path: "/"})
			w.Header().Set("Physical-Location", "DE")
			fmt.Fprint(w, `<html><head><title> Netflix  </title><script>"secret":"no"</script></head><body>`+
				`"list":["a1","b2","c3"] "requestCountry":{"id":"DE","status":"ALLOW"} visible sample deny text</body></html>`)
		},
		"api.openai.com/v1/models": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"Error":{"type":"invalid_request_error","code":null,"n":3,"list":["x","edit"]}}`)
		},
	}
	so := run(t, `[
	 {"id":"page","url":"https://www.netflix.com/","x":[
	   {"n":"title","title":true},
	   {"n":"loc","header":"Physical-Location"},
	   {"n":"cc","cookie":"countryCode"},
	   {"n":"country","re":"\"requestCountry\":\\{\"id\":\"([A-Z]{2})\",\"status\":\"([A-Z]+)\"","g":1},
	   {"n":"cstatus","re":"\"requestCountry\":\\{\"id\":\"([A-Z]{2})\",\"status\":\"([A-Z]+)\"","g":2},
	   {"n":"list","re":"\"list\":\\[([^\\]]*)\\]","g":1,"tmp":true},
	   {"n":"items","in":"list","re":"\"([a-z][0-9])\"","g":1,"all":true},
	   {"n":"secret","visible":true,"re":"secret"},
	   {"n":"denied","visible":true,"lim":100000,"re":"(?i)sample deny text"},
	   {"n":"missing","re":"nothing here"}]},
	 {"id":"api","url":"https://api.openai.com/v1/models","x":[
	   {"n":"etype","json":"error.type"},
	   {"n":"code","json":"error.code"},
	   {"n":"num","json":"error.n"},
	   {"n":"t","json":"error","as":"type"},
	   {"n":"absent","json":"nope.x","as":"type"},
	   {"n":"edit","json":"error.list","re":"\"edit\""},
	   {"n":"size","json":"error.list","as":"len"}]}]`, rt, Options{})
	page, api := so.Steps["page"], so.Steps["api"]
	want := map[string][]string{"title": {"Netflix"}, "loc": {"DE"}, "cc": {"de"}, "country": {"DE"}, "cstatus": {"ALLOW"},
		"items": {"a1", "b2", "c3"}, "denied": {"sample deny text"}}
	gotJS, _ := json.Marshal(page.X)
	wantJS, _ := json.Marshal(want)
	if string(gotJS) != string(wantJS) || page.Status != 200 || page.Host != "www.netflix.com" || page.Path != "/" {
		t.Errorf("page: %s\nwant %s", gotJS, wantJS)
	}
	want = map[string][]string{"etype": {"invalid_request_error"}, "code": {"null"}, "num": {"3"}, "t": {"object"}, "absent": {"missing"},
		"edit": {`"edit"`}, "size": {"12"}}
	gotJS, _ = json.Marshal(api.X)
	wantJS, _ = json.Marshal(want)
	if string(gotJS) != string(wantJS) || api.Status != 401 {
		t.Errorf("api: %s\nwant %s", gotJS, wantJS)
	}
}

func TestStepsConditionsTemplates(t *testing.T) {
	var asked []string
	rt := routes{
		"www.spotify.com/premium/": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://www.spotify.com/de-en/premium/", http.StatusFound)
		},
		"www.spotify.com/de-en/signup/": func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("SOCS"); err != nil || c.Value != "CAI" {
				http.Error(w, "no cookie", 400)
				return
			}
			fmt.Fprint(w, "ok")
		},
	}
	o := Options{Audit: func(h, p string) { asked = append(asked, h+p) }}
	so := run(t, `[
	 {"id":"prem","url":"https://www.spotify.com/premium/","noRedirect":true,"x":[{"n":"seg","header":"Location","re":"^(?:https?://[^/]+)?/([^/?#]*)","g":1}]},
	 {"id":"sign","url":"https://www.spotify.com/{prem.seg}/signup/","cookies":{"SOCS":"CAI"},"if":[{"step":"prem","x":"seg","ne":"int"},{"step":"prem","f":"status","re":"^3"}]},
	 {"id":"never","url":"https://www.spotify.com/x","if":[{"step":"sign","f":"status","eq":"500"}]},
	 {"id":"far","url":"https://evil.example.com/"},
	 {"id":"later","need":2,"url":"https://www.spotify.com/y"}]`, rt, o)
	if so.Steps["prem"].Status != 302 || so.Steps["sign"].Status != 200 {
		t.Fatalf("%+v %+v", so.Steps["prem"], so.Steps["sign"])
	}
	if so.Steps["never"].Skip != "if" || so.Steps["far"].Skip != "allowlist" || so.Steps["later"].Skip != "unsupported" {
		t.Errorf("skips: %+v %+v %+v", so.Steps["never"], so.Steps["far"], so.Steps["later"])
	}
	if strings.Join(asked, " ") != "www.spotify.com/premium/ www.spotify.com/de-en/signup/" {
		t.Errorf("audit: %v", asked)
	}
	// a value that is not path-safe never reaches the URL
	rt["www.spotify.com/premium/"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/..%2f..%2fadmin/")
		w.WriteHeader(302)
	}
	so = run(t, `[
	 {"id":"prem","url":"https://www.spotify.com/premium/","noRedirect":true,"x":[{"n":"seg","header":"Location","re":"^/([^/]*)","g":1}]},
	 {"id":"sign","url":"https://www.spotify.com/{prem.seg}/signup/"}]`, rt, Options{})
	if so.Steps["sign"].Skip != "template" {
		t.Errorf("unsafe template value used: %+v", so.Steps["sign"])
	}
}

func TestErrorsAndWalls(t *testing.T) {
	rt := routes{"www.reddit.com/": func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Mitigated", "challenge")
		w.WriteHeader(403)
	}}
	so := run(t, `[{"id":"a","url":"https://www.reddit.com/"}]`, rt, Options{})
	if so.Steps["a"].Wall != "Cloudflare challenge" || so.Steps["a"].Status != 403 {
		t.Errorf("wall: %+v", so.Steps["a"])
	}
	p := parse(t, `{"v":1,"services":[{"id":"s","title":"S","steps":[{"id":"a","url":"https://www.reddit.com/"}]}]}`)
	_ = p.Validate()
	c := check.NewClient(check.ClientOptions{Transport: errTransport{}})
	so = RunService(context.Background(), &p.Services[0], c, Options{})
	if so.Steps["a"].Err != "Network error" || so.Steps["a"].ErrStatus != check.Failed {
		t.Errorf("error detail keeps peer text: %+v", so.Steps["a"])
	}
}

type errTransport struct{}

func (errTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf(`malformed HTTP response "TOKEN=s3cret"`)
}

func TestAuditRotates(t *testing.T) {
	dir := t.TempDir()
	a := OpenAudit(dir)
	_ = os.WriteFile(filepath.Join(dir, "audit.log"), make([]byte, AuditMax), 0o600)
	a.Record("www.netflix.com", "/title/1")
	b, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if !strings.HasSuffix(string(b), " https://www.netflix.com/title/1\n") {
		t.Fatalf("%q", b)
	}
	if fi, err := os.Stat(filepath.Join(dir, "audit.log.1")); err != nil || fi.Size() != AuditMax {
		t.Fatal("not rotated")
	}
	OpenAudit("").Record("x", "/") // no state directory: nothing happens
}

// A redirect from an allowlisted host is followed only to https and public targets, and every hop is audited.
func TestRedirectGuard(t *testing.T) {
	rt := routes{
		"www.netflix.com/meta": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
		},
		"www.netflix.com/local": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://localhost:8080/admin", http.StatusFound)
		},
		"www.netflix.com/plain": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://www.netflix.com/de/", http.StatusMovedPermanently)
		},
		"www.netflix.com/hop": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://www.netflix.com/de/", http.StatusFound)
		},
		"www.netflix.com/de/": func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") },
		"169.254.169.254/latest/meta-data/": func(w http.ResponseWriter, r *http.Request) {
			t.Error("the metadata address was reached")
		},
		"localhost:8080/admin": func(w http.ResponseWriter, r *http.Request) { t.Error("localhost was reached") },
	}
	var audited []string
	o := Options{Audit: func(host, path string) { audited = append(audited, host+path) }}
	so := run(t, `[{"id":"meta","url":"https://www.netflix.com/meta"},{"id":"local","url":"https://www.netflix.com/local"},
	 {"id":"plain","url":"https://www.netflix.com/plain"},{"id":"hop","url":"https://www.netflix.com/hop"}]`, rt, o)
	for _, id := range []string{"meta", "local"} {
		if ob := so.Steps[id]; ob.Err == "" || ob.Status != 0 {
			t.Errorf("%s: followed to an internal target: %+v", id, ob)
		}
	}
	if ob := so.Steps["plain"]; ob.Status != http.StatusMovedPermanently || ob.Err != "" {
		t.Errorf("plain: an http downgrade should stop at the redirect: %+v", ob)
	}
	if ob := so.Steps["hop"]; ob.Status != 200 || ob.Path != "/de/" {
		t.Errorf("hop: a public https redirect should be followed: %+v", ob)
	}
	got := strings.Join(audited, " ")
	if !strings.Contains(got, "www.netflix.com/de/") || strings.Contains(got, "169.254.169.254") {
		t.Errorf("audit: %s", got)
	}
}
