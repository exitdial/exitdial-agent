package main

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// The docs' flag tables read Go's flag list.
func TestHelpFlagsFormat(t *testing.T) {
	t.Setenv(HelpFormatEnv, "flags")
	for _, c := range []struct {
		cmd  string
		want []string
	}{
		{"check", []string{"  -only string\n", "  -timeout duration\n", "(default 10s)", "  -json\n"}},
		{"doctor", []string{"  -fix\n", "  -rules string\n"}},
	} {
		var out, errb bytes.Buffer
		if code := run([]string{c.cmd, "-h"}, &out, &errb); code != 0 {
			t.Fatalf("%s -h: exit %d %q", c.cmd, code, errb.String())
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s -h: missing %q in\n%s", c.cmd, w, out.String())
			}
		}
	}
}

func TestHelp(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"help"}, []string{"Start here", "agent --enroll KEY", "help env", "exit 0 pass, 3 fail, 4 inconclusive"}},
		{[]string{"--help"}, []string{"Start here"}},
		{[]string{"help", "env"}, []string{"EXITDIAL_API", "EXITDIAL_NO_UPDATE_CHECK", "EXITDIAL_NO_HINTS", "NO_COLOR"}},
		{[]string{"check", "--help"}, []string{"Usage: exitdial check", "--only ID,ID", "--pack PACK,PACK", "--expect PROFILE", "exitdial check --expect ai@1"}},
		{[]string{"help", "check"}, []string{"Usage: exitdial check"}},
		{[]string{"list", "-h"}, []string{"Usage: exitdial list", "--plain"}},
		{[]string{"help", "doctor"}, []string{"Usage: exitdial doctor", "--fix", "Exit codes"}},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != 0 || errb.Len() != 0 {
			t.Errorf("%v: exit %d, stderr %q", c.args, code, errb.String())
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%v: missing %q in\n%s", c.args, w, out.String())
			}
		}
		for _, bad := range []string{"Usage of", "-only exitdial", "-expect exitdial", "`"} {
			if strings.Contains(out.String(), bad) {
				t.Errorf("%v: %q in\n%s", c.args, bad, out.String())
			}
		}
		for _, line := range strings.Split(out.String(), "\n") {
			if utf8.RuneCountInString(line) > 80 {
				t.Errorf("%v: line over 80 columns: %q", c.args, line)
			}
		}
	}
}

func TestUnknownCommandAndFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"chek"}, "exitdial: unknown command \"chek\". Did you mean \"check\"?\n"},
		{[]string{"lsit"}, "exitdial: unknown command \"lsit\". Did you mean \"list\"?\n"},
		{[]string{"frobnicate"}, "exitdial: unknown command \"frobnicate\"\n→ exitdial help lists the commands\n"},
		{[]string{"help", "nope"}, "exitdial: unknown command \"nope\"\n→ exitdial help lists the commands\n"},
		{[]string{"check", "--onyl", "x"}, "exitdial: check: flag provided but not defined: -onyl\n→ exitdial check --help lists the flags\n"},
		{[]string{"check", "netflix"}, "exitdial: check: unexpected argument \"netflix\"\n→ exitdial check takes only flags; exitdial check --help lists them\n"},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != 2 || errb.String() != c.want || out.Len() != 0 {
			t.Errorf("%v: exit %d\nstderr %q\nwant   %q", c.args, code, errb.String(), c.want)
		}
	}
}

func TestHasFlag(t *testing.T) {
	for args, want := range map[string]bool{
		"--json": true, "-json": true, "--json=true": true, "--json=false": false, "--only json": false,
		"--share --only x": true, "-- --json": false, "--jsonx": false,
	} {
		if got := hasFlag(strings.Fields(args), "json", "share"); got != want {
			t.Errorf("%q: %v", args, got)
		}
	}
}
