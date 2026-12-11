package expect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestValidate(t *testing.T) {
	good := Profile{Profile: 1, Name: "ai", Version: 2, Expect: map[string][]string{"chatgpt": {"ok", "partial"}, "custom:my-api": {"ok"}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(p *Profile){
		"format":      func(p *Profile) { p.Profile = 2 },
		"name":        func(p *Profile) { p.Name = "AI pack" },
		"version":     func(p *Profile) { p.Version = 0 },
		"empty":       func(p *Profile) { p.Expect = nil },
		"bad key":     func(p *Profile) { p.Expect = map[string][]string{"Chat GPT": {"ok"}} },
		"bad word":    func(p *Profile) { p.Expect = map[string][]string{"chatgpt": {"working"}} },
		"no words":    func(p *Profile) { p.Expect = map[string][]string{"chatgpt": {}} },
		"twice":       func(p *Profile) { p.Expect = map[string][]string{"chatgpt": {"ok", "ok"}} },
		"title ctrl":  func(p *Profile) { p.Title = "a\x1b[31m" },
		"custom glob": func(p *Profile) { p.Expect = map[string][]string{"custom:*": {"ok"}} },
	} {
		p := good
		p.Expect = map[string][]string{"chatgpt": {"ok"}}
		mut(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEvaluate(t *testing.T) {
	p := &Profile{Profile: 1, Name: "demo", Version: 1, Expect: map[string][]string{
		"netflix":       {"ok"},
		"google":        {"ok", "partial"},
		"reddit":        {"ok"},
		"spotify":       {"ok"},
		"custom:status": {"ok"},
	}}
	res := []check.Result{
		{ID: "netflix", Status: check.OK, Confidence: check.Confirmed},
		{ID: "google", Status: check.Flagged, Confidence: check.Signal}, // a challenge, not accepted
		{ID: "reddit", Status: check.Unknown, Confidence: check.Signal},
	}
	custom := []report.CustomResult{{Result: check.Result{ID: "status", Status: check.OK, Confidence: check.Confirmed}}}
	o := Evaluate(p, res, custom)
	if o.Code != ExitFail || o.Profile != "demo@1" {
		t.Fatalf("%+v", o)
	}
	want := map[string]string{"netflix": "ok", "google": "fail", "reddit": "inconclusive", "spotify": "inconclusive", "custom:status": "ok"}
	for _, l := range o.Lines {
		if want[l.Key] != l.Result {
			t.Errorf("%s: %s, want %s", l.Key, l.Result, want[l.Key])
		}
	}
	for _, l := range o.Lines {
		if l.Key == "google" && l.Got != "challenge" {
			t.Errorf("challenge word: %+v", l)
		}
	}
	// without the challenge: inconclusive (unknown reddit, unchecked spotify)
	res[1] = check.Result{ID: "google", Status: check.Partial, Confidence: check.Confirmed}
	if o := Evaluate(p, res, custom); o.Code != ExitInconclusive {
		t.Fatalf("code %d", o.Code)
	}
	// a profile may accept unknown explicitly
	p.Expect = map[string][]string{"reddit": {"ok", "unknown"}}
	if o := Evaluate(p, res, nil); o.Code != ExitPass {
		t.Fatalf("code %d", o.Code)
	}
}

func TestFindAndLoad(t *testing.T) {
	list := []Profile{
		{Profile: 1, Name: "ai", Version: 1, Expect: map[string][]string{"chatgpt": {"ok"}}},
		{Profile: 1, Name: "ai", Version: 3, Expect: map[string][]string{"chatgpt": {"ok"}}},
		{Profile: 1, Name: "clean", Version: 1, Expect: map[string][]string{"google": {"ok"}}},
	}
	if p, err := Find(list, "ai"); err != nil || p.Version != 3 {
		t.Fatalf("newest: %+v %v", p, err)
	}
	if p, err := Find(list, "ai@1"); err != nil || p.Version != 1 {
		t.Fatalf("pinned: %+v %v", p, err)
	}
	if _, err := Find(list, "ai@2"); err == nil || !strings.Contains(err.Error(), "ai@1, ai@3") {
		t.Fatalf("missing version: %v", err)
	}
	if _, err := Find(list, "nope"); err == nil || !strings.Contains(err.Error(), "clean@1") {
		t.Fatalf("missing name: %v", err)
	}
	if _, err := Find(list, "ai@x"); err == nil {
		t.Fatal("bad version accepted")
	}

	dir := t.TempDir()
	y := filepath.Join(dir, "host.yaml")
	os.WriteFile(y, []byte("profile: 1\nname: host-ready\nversion: 4\nexpect:\n  chatgpt: [ok, partial]\n  custom:panel: [ok]\n"), 0o600)
	p, err := Load(y)
	if err != nil || p.Ref() != "host-ready@4" || len(p.Services()) != 1 {
		t.Fatalf("yaml: %+v %v", p, err)
	}
	j := filepath.Join(dir, "p.json")
	os.WriteFile(j, []byte(`{"profile":1,"name":"x","version":1,"expect":{"google":["ok"]},"extra":1}`), 0o600)
	if _, err := Load(j); err == nil {
		t.Fatal("unknown field accepted")
	}
	a := filepath.Join(dir, "a.yaml")
	os.WriteFile(a, []byte("profile: 1\nname: x\nversion: 1\nexpect: &e\n  google: [ok]\n"), 0o600)
	if _, err := Load(a); err == nil || strings.Contains(err.Error(), "rules:") {
		t.Fatalf("anchor: %v", err)
	}
	for _, s := range []string{"./p.json", "p.yaml", `C:\x`, "dir/p"} {
		if !IsFile(s) {
			t.Errorf("%s is a file", s)
		}
	}
	for _, s := range []string{"ai", "ai@2"} {
		if IsFile(s) {
			t.Errorf("%s is a name", s)
		}
	}
}

func TestResolveAliases(t *testing.T) {
	canon := func(id string) string {
		return map[string]string{"api-anthropic": "anthropicapi", "api-gemini": "geminiapi"}[id] + map[bool]string{true: id}[id != "api-anthropic" && id != "api-gemini"]
	}
	p := &Profile{Profile: 1, Name: "x", Version: 1, Expect: map[string][]string{
		"api-anthropic": {"ok"}, "api-gemini": {"ok"}, "geminiapi": {"ok", "partial"}, "custom:api-gemini": {"ok"}, "netflix": {"ok"}}}
	p.ResolveAliases(canon)
	want := map[string][]string{"anthropicapi": {"ok"}, "geminiapi": {"ok", "partial"}, "custom:api-gemini": {"ok"}, "netflix": {"ok"}}
	if !reflect.DeepEqual(p.Expect, want) {
		t.Fatalf("%v", p.Expect)
	}
}
