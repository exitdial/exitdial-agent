package packaging

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// packaging/ sits next to the module in this repository (../../../packaging) and inside it in the public one, where
// the module is the repository root (../../packaging, opensource/export.sh).
var root = func() string {
	for _, p := range []string{"../../packaging", "../../../packaging"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return "../../../packaging"
}()

const installer = "../../install.sh"

var (
	action = root + "/github-action"
	role   = root + "/ansible/exitdial_agent"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The Action and the role run the installer itself, so download checks, unit and rollback stay in one place.
func TestVendoredInstallers(t *testing.T) {
	want := read(t, installer)
	for _, p := range []string{action + "/install.sh", role + "/files/install.sh"} {
		if read(t, p) != want {
			t.Errorf("%s differs from checker/install.sh: copy it again (cp checker/install.sh %s)", p, strings.TrimLeft(p, "./"))
		}
	}
}

func TestYAMLParses(t *testing.T) {
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			return err
		}
		n++
		var v any
		if err := yaml.Unmarshal([]byte(read(t, p)), &v); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		return nil
	})
	if err != nil || n < 5 {
		t.Fatalf("walked %d YAML files: %v", n, err)
	}
}

var exprRe = regexp.MustCompile(`\$\{\{\s*inputs\.([a-z0-9-]+)\s*\}\}`)

// Inputs reach the scripts through env only: an input pasted into run: would be a script injection.
func TestActionInputsOnlyViaEnv(t *testing.T) {
	var a struct {
		Inputs map[string]struct {
			Description string `yaml:"description"`
		} `yaml:"inputs"`
		Runs struct {
			Using string `yaml:"using"`
			Steps []struct {
				Run string            `yaml:"run"`
				Env map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal([]byte(read(t, action+"/action.yml")), &a); err != nil {
		t.Fatal(err)
	}
	if a.Runs.Using != "composite" || len(a.Runs.Steps) == 0 {
		t.Fatalf("runs: %+v", a.Runs)
	}
	used := map[string]bool{}
	for _, s := range a.Runs.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("run: has an expression: %q", s.Run)
		}
		for _, v := range s.Env {
			for _, m := range exprRe.FindAllStringSubmatch(v, -1) {
				used[m[1]] = true
				if _, ok := a.Inputs[m[1]]; !ok {
					t.Errorf("env uses undeclared input %q", m[1])
				}
			}
		}
	}
	for name, in := range a.Inputs {
		if !used[name] || in.Description == "" {
			t.Errorf("input %q: used %v, description %q", name, used[name], in.Description)
		}
	}
}

// The exporter unit keeps every sandbox line of the agent unit that install.sh writes.
func TestExporterUnitSandbox(t *testing.T) {
	src := read(t, installer)
	i := strings.Index(src, "# Sandbox:")
	j := strings.Index(src[i:], "[Install]")
	if i < 0 || j < 0 {
		t.Fatal("install.sh: sandbox section not found")
	}
	unit := read(t, role+"/templates/exitdial-exporter.service.j2")
	have := map[string]bool{}
	for _, l := range strings.Split(unit, "\n") {
		have[strings.TrimSpace(l)] = true
	}
	n := 0
	for _, l := range strings.Split(src[i:i+j], "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if l == "StateDirectory=exitdial" {
			l = "StateDirectory=exitdial-exporter" // its own state: two DynamicUser services cannot share one
		}
		n++
		if !have[l] {
			t.Errorf("exporter unit lacks %q", l)
		}
	}
	if n < 20 {
		t.Fatalf("only %d sandbox lines found in install.sh", n)
	}
}

func TestDockerfileMatchesBuildScript(t *testing.T) {
	build := read(t, "../../scripts/build.sh")
	df := read(t, root+"/docker/Dockerfile")
	for _, want := range []string{"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", `-ldflags "-s -w -X main.version=${VERSION}"`, "./cmd/exitdial"} {
		if !strings.Contains(build, want) {
			t.Fatalf("build.sh no longer has %q: update this test and the Dockerfile", want)
		}
		if !strings.Contains(df, want) {
			t.Errorf("Dockerfile lacks %q (as in scripts/build.sh)", want)
		}
	}
	for _, want := range []string{"FROM scratch", "USER 65532:65532", "ENV EXITDIAL_STATE_DIR=/state"} {
		if !strings.Contains(df, want) {
			t.Errorf("Dockerfile lacks %q", want)
		}
	}
}

var varRe = regexp.MustCompile(`\bexitdial_[a-z_]+\b`)

// Every role variable used is a default (a typo is an undefined variable at run time), and every default is documented.
func TestRoleVariables(t *testing.T) {
	var defaults map[string]any
	if err := yaml.Unmarshal([]byte(read(t, role+"/defaults/main.yml")), &defaults); err != nil {
		t.Fatal(err)
	}
	// registered results and facts set by the tasks themselves
	local := map[string]bool{"exitdial_tmp": true, "exitdial_bin_stat": true, "exitdial_stamp_file": true, "exitdial_stamp": true,
		"exitdial_rules_copy": true, "exitdial_exporter_unit_removed": true, "exitdial_agent": true}
	for _, p := range []string{"/tasks/main.yml", "/handlers/main.yml", "/templates/exitdial-exporter.service.j2"} {
		for _, v := range varRe.FindAllString(read(t, role+p), -1) {
			if _, ok := defaults[v]; !ok && !local[v] && !strings.HasPrefix(v, "exitdial_exporter.") {
				t.Errorf("%s uses %s, which has no default", p, v)
			}
		}
	}
	readme := read(t, role+"/README.md")
	for k := range defaults {
		if !strings.Contains(readme, "`"+k+"`") {
			t.Errorf("README does not document %s", k)
		}
	}
}

// --- the Action's scripts, against a stub binary -----------------------------------------------------------------

func shell(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	return sh
}

func slash(p string) string { return filepath.ToSlash(p) }

// stub writes an executable shell script that records its arguments and exits with $STUB_CODE.
func stub(t *testing.T, dir string) string {
	p := filepath.Join(dir, "exitdial")
	body := "#!/bin/sh\n" +
		`[ "$1" = version ] && { echo "exitdial 9.9.9"; exit 0; }` + "\n" +
		`for a in "$@"; do printf '%s\n' "$a"; done >"$STUB_ARGS"` + "\n" +
		`echo '{"results":[]}'` + "\n" +
		`echo "expect ai@1: stub verdict" >&2` + "\n" +
		`exit "${STUB_CODE:-0}"` + "\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func outputs(t *testing.T, p string) map[string]string {
	m := map[string]string{}
	b, _ := os.ReadFile(p)
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestActionRun(t *testing.T) {
	sh := shell(t)
	script, _ := filepath.Abs(action + "/run.sh")
	cases := []struct {
		name, expect, code, failInconclusive string
		wantExit                             int
		result                               string
	}{
		{"report only", "", "0", "true", 0, "ran"},
		{"pass", "ai@1", "0", "true", 0, "pass"},
		{"fail", "ai@1", "3", "true", 1, "fail"},
		{"inconclusive fails", "ai@1", "4", "true", 1, "inconclusive"},
		{"inconclusive allowed", "ai@1", "4", "false", 0, "inconclusive"},
		{"error", "ai@1", "1", "true", 1, "error"},
		{"error without profile", "", "2", "true", 1, "error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := stub(t, dir)
			out, sum, args, js := filepath.Join(dir, "out"), filepath.Join(dir, "summary"), filepath.Join(dir, "args"), filepath.Join(dir, "r.json")
			cmd := exec.Command(sh, slash(script))
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "EXITDIAL_BIN="+slash(bin), "STUB_CODE="+c.code, "STUB_ARGS="+slash(args),
				"GITHUB_OUTPUT="+slash(out), "GITHUB_STEP_SUMMARY="+slash(sum), "RUNNER_TEMP="+slash(dir),
				"INPUT_EXPECT="+c.expect, "INPUT_ONLY=netflix,chatgpt", "INPUT_PACK=", "INPUT_ARGS=--timeout 20s *",
				"INPUT_FAIL_ON_INCONCLUSIVE="+c.failInconclusive, "INPUT_JSON="+slash(js))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			o := outputs(t, out)
			if code != c.wantExit || o["result"] != c.result || o["exit-code"] != c.code || o["json"] != slash(js) {
				t.Fatalf("exit %d, outputs %v; stderr:\n%s", code, o, stderr.String())
			}
			if !strings.Contains(read(t, js), `"results"`) || !strings.Contains(read(t, sum), "stub verdict") || !strings.Contains(stderr.String(), "stub verdict") {
				t.Errorf("report, summary or log missing")
			}
			want := "check\n--json\n"
			if c.expect != "" {
				want += "--expect\n" + c.expect + "\n"
			}
			want += "--only\nnetflix,chatgpt\n--timeout\n20s\n*\n" // args split on spaces, * not expanded
			if got := read(t, args); got != want {
				t.Errorf("args:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestActionSetup(t *testing.T) {
	sh := shell(t)
	script, _ := filepath.Abs(action + "/setup.sh")
	dir := t.TempDir()
	// a fake action directory whose install.sh "installs" the stub into $HOME/.local/bin and counts its runs
	act := filepath.Join(dir, "action")
	os.MkdirAll(act, 0o755)
	stubDir := filepath.Join(dir, "stub")
	os.MkdirAll(stubDir, 0o755)
	bin := stub(t, stubDir)
	fake := "#!/bin/sh\nset -eu\n" +
		`[ "$1 $2" = "--install --no-run" ] || exit 9` + "\n" +
		`echo "$EXITDIAL_VERSION" >>"` + slash(filepath.Join(dir, "runs")) + `"` + "\n" +
		`mkdir -p "$HOME/.local/bin" && cp "` + slash(bin) + `" "$HOME/.local/bin/exitdial"` + "\n"
	os.WriteFile(filepath.Join(act, "install.sh"), []byte(fake), 0o755)

	run := func(version, osName string) (map[string]string, string, error) {
		out, path := filepath.Join(dir, "out"), filepath.Join(dir, "path")
		os.Remove(out)
		os.Remove(path)
		cmd := exec.Command(sh, slash(script))
		cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+slash(act), "RUNNER_TOOL_CACHE="+slash(filepath.Join(dir, "cache")),
			"RUNNER_TEMP="+slash(dir), "RUNNER_OS="+osName, "INPUT_VERSION="+version, "GITHUB_OUTPUT="+slash(out), "GITHUB_PATH="+slash(path))
		b, err := cmd.CombinedOutput()
		p, _ := os.ReadFile(path)
		return outputs(t, out), strings.TrimSpace(string(p)) + "\n" + string(b), err
	}
	for i := 0; i < 2; i++ { // a pinned version installs once, then comes from the tool cache
		o, log, err := run("0.3.0", "Linux")
		if err != nil || !strings.HasSuffix(o["bin"], "/exitdial/0.3.0/.local/bin/exitdial") || !strings.Contains(log, "exitdial 9.9.9") {
			t.Fatalf("run %d: %v %v\n%s", i, err, o, log)
		}
	}
	if runs := read(t, filepath.Join(dir, "runs")); runs != "0.3.0\n" {
		t.Fatalf("installer runs: %q", runs)
	}
	if _, _, err := run("latest", "Linux"); err != nil {
		t.Fatal(err)
	}
	if runs := read(t, filepath.Join(dir, "runs")); runs != "0.3.0\nlatest\n" {
		t.Fatalf("installer runs: %q", runs)
	}
	for _, bad := range []struct{ v, os string }{{"../x", "Linux"}, {"1.0;rm", "Linux"}, {"0.3.0", "Windows"}} {
		if _, log, err := run(bad.v, bad.os); err == nil || !strings.Contains(log, "::error::") {
			t.Errorf("%v: want an error, got %v\n%s", bad, err, log)
		}
	}
}
