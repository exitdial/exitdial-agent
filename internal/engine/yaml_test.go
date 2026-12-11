package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"exitdial.com/checker/internal/check"
)

const yamlRules = `
version: 1
checks:
  - id: billing-api
    title: "Billing API"
    request:
      url: https://api.example.com/health
      headers:
        Authorization: "Bearer ${env:EXITDIAL_RULE_BILLING_TOKEN}"
      timeoutMs: 5000
    match:
      - when: { status: [200, "2xx"], json: { path: data.n, equals: 3 } }
        then: ok
      - when:
          header: { name: X-Region, contains: eu }
          redirected: false
        then: region
        detail: eu only
    default: failed
`

const jsonRules = `{"version":1,"checks":[{"id":"billing-api","title":"Billing API",
 "request":{"url":"https://api.example.com/health","headers":{"Authorization":"Bearer ${env:EXITDIAL_RULE_BILLING_TOKEN}"},"timeoutMs":5000},
 "match":[{"when":{"status":[200,"2xx"],"json":{"path":"data.n","equals":3}},"then":"ok"},
          {"when":{"header":{"name":"X-Region","contains":"eu"},"redirected":false},"then":"region","detail":"eu only"}],
 "default":"failed"}]}`

// The same rules in YAML and JSON decode to the same definitions.
func TestYAMLEqualsJSON(t *testing.T) {
	y, err := ParseYAML([]byte(yamlRules))
	if err != nil {
		t.Fatal(err)
	}
	j, err := Parse([]byte(jsonRules))
	if err != nil {
		t.Fatal(err)
	}
	yb, _ := json.Marshal(y)
	jb, _ := json.Marshal(j)
	if string(yb) != string(jb) {
		t.Fatalf("YAML and JSON differ:\n%s\n%s", yb, jb)
	}
	// and it runs: status 200 and data.n == 3
	res := Run(context.Background(), y, Options{
		Getenv:    func(string) string { return "t" },
		Resolve:   fakeDNS(),
		Transport: check.NewHandlerTransport(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":{"n":3}}`) })),
	})
	if res[0].Status != check.OK {
		t.Fatalf("got %+v", res[0])
	}
}

func TestYAMLRejects(t *testing.T) {
	head := "version: 1\nchecks:\n  - id: a\n    title: A\n"
	cases := map[string]struct{ src, want string }{
		"typo":            {head + "    request: {url: https://a.example.com/}\n    mach: []\n", `unknown field "mach"`},
		"duplicate key":   {head + "    title: B\n    request: {url: https://a.example.com/}\n", "is set twice"},
		"anchor":          {head + "    request: &r {url: https://a.example.com/}\n", "anchors"},
		"alias":           {"version: 1\nx: &a 1\nchecks: *a\n", "anchors"},
		"merge key":       {head + "    request:\n      <<: {url: https://a.example.com/}\n", "merge"},
		"two documents":   {head + "    request: {url: https://a.example.com/}\n---\nversion: 1\n", "one YAML document"},
		"non-string key":  {head + "    request: {url: https://a.example.com/}\n    match:\n      - when: {200: x}\n        then: ok\n", "must be a name"},
		"wrong type":      {head + "    request: {url: https://a.example.com/, timeoutMs: soon}\n", "timeoutMs"},
		"syntax":          {head + "    request: {url: https://a.example.com/\n", "not valid YAML"},
		"ip literal":      {head + "    request: {url: \"https://10.0.0.1/\"}\n", "not an IP address in any notation"},
		"http":            {head + "    request: {url: \"http://a.example.com/\"}\n", "plain http is refused"},
		"single label":    {head + "    request: {url: \"https://intranet/\"}\n", "reach internal hosts"},
		"custom tag":      {head + "    request: {url: !!binary aGk=}\n", "not supported"},
		"empty":           {"", "empty"},
		"yaml 1.1 yes/no": {head + "    request: {url: https://a.example.com/, followRedirects: yes}\n", "followRedirects"},
	}
	for name, c := range cases {
		_, err := ParseYAML([]byte(c.src))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestFormatOf(t *testing.T) {
	cases := []struct {
		path, data string
		want       Format
	}{
		{"a.yaml", "{}", FormatYAML},
		{"a.YML", "", FormatYAML},
		{"a.json", "version: 1", FormatJSON},
		{"/run/credentials/x/rules", "  {\"version\":1}", FormatJSON},
		{"/run/credentials/x/rules", "version: 1", FormatYAML},
	}
	for _, c := range cases {
		if got := FormatOf(c.path, []byte(c.data)); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.path, c.data, got, c.want)
		}
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "checks.yml")
	_ = os.WriteFile(p, []byte(yamlRules), 0o600)
	if defs, err := Load(p); err != nil || len(defs) != 1 {
		t.Fatalf("Load yml: %v %v", defs, err)
	}
	// a YAML file named .json is read as JSON, and says so
	p = filepath.Join(dir, "checks.json")
	_ = os.WriteFile(p, []byte(yamlRules), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("Load yaml-as-json: %v", err)
	}
}

func TestTraceAndExplain(t *testing.T) {
	defs, err := ParseYAML([]byte(yamlRules))
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Region", "EU-West")
		fmt.Fprint(w, `{"data":{"n":4}}`)
	})
	res, tr := Test(context.Background(), defs[0], Options{Getenv: func(string) string { return "t" }, Resolve: fakeDNS(), Transport: check.NewHandlerTransport(h)})
	if res.Status != check.Region || res.Detail != "eu only" || tr.DecidedBy != "rule 2" || tr.Status != 200 {
		t.Fatalf("result %+v trace %+v", res, tr)
	}
	want := []RuleVerdict{
		{Then: "ok", Held: false, Conds: []CondVerdict{
			{Cond: "status 200|2xx", OK: true, Got: "HTTP 200"},
			{Cond: "json data.n = 3", OK: false}, // a check with secrets hides the answer's values
		}},
		{Then: "region", Held: true, Conds: []CondVerdict{
			{Cond: "redirected=false", OK: true, Got: "redirected=false"},
			{Cond: `header X-Region contains "eu"`, OK: true},
		}},
	}
	gotJS, _ := json.Marshal(tr.Rules)
	wantJS, _ := json.Marshal(want)
	if string(gotJS) != string(wantJS) || !tr.Redacted || tr.FinalURL != "" {
		t.Fatalf("rules:\n%+v\nwant\n%+v", tr.Rules, want)
	}
	// a refused target never reaches the rules
	bad := defs[0]
	_, tr = Test(context.Background(), bad, Options{Getenv: func(string) string { return "t" }, Resolve: fakeDNS("api.example.com"), Transport: check.NewHandlerTransport(h)})
	if tr.Status != 0 || len(tr.Rules) != 0 {
		t.Fatalf("private target traced: %+v", tr)
	}
	ex := strings.Join(Explain(defs[0]), "\n")
	for _, s := range []string{"GET https://api.example.com/health", "timeout 5s", "${env:EXITDIAL_RULE_BILLING_TOKEN} (filled in", "rule 1: if status 200|2xx and json data.n = 3 -> ok", `rule 2: if redirected=false and header X-Region contains "eu" -> region ("eu only")`, "otherwise -> failed"} {
		if !strings.Contains(ex, s) {
			t.Errorf("Explain lacks %q:\n%s", s, ex)
		}
	}
	if got := EnvNames(defs[0]); !reflect.DeepEqual(got, []string{"EXITDIAL_RULE_BILLING_TOKEN"}) {
		t.Errorf("EnvNames %v", got)
	}
}
