// Package term answers "is this a terminal" and "may I colour" without dependencies.
package term

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode/utf8"
)

// IsTTY reports whether f is an interactive terminal.
func IsTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0 && fi.Mode()&os.ModeDevice != 0
}

// UTF8 reports whether the table's status marks (● ◐ ◌ ×) can be shown; otherwise the ASCII ones are used.
// On Unix: a UTF-8 locale (LC_ALL, LC_CTYPE, then LANG). On Windows, where every console takes UTF-8 but the classic
// console font lacks these marks: Windows Terminal or VS Code. EXITDIAL_ASCII=1 always says no.
func UTF8() bool {
	if os.Getenv("EXITDIAL_ASCII") == "1" {
		return false
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM_PROGRAM") == "vscode"
	}
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := os.Getenv(k); v != "" {
			v = strings.ToLower(v)
			return strings.Contains(v, "utf-8") || strings.Contains(v, "utf8")
		}
	}
	return false
}

// UseColor decides colour output for f: only on a TTY, never with NO_COLOR or
// TERM=dumb, and on Windows only if virtual terminal processing can be enabled.
func UseColor(f *os.File, noColorFlag bool) bool {
	if noColorFlag || os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	if !IsTTY(f) {
		return false
	}
	return enableVT(f)
}

// Safe makes text from the network (server answers, service pages, the IP's organisation) safe to print on a
// terminal: control characters (C0, DEL, C1, which includes ESC and CSI) and Unicode bidi controls are shown as
// \xNN or \u{NNNN} instead of being interpreted, so a hostile answer cannot move the cursor, recolour or
// rewrite earlier output, or reorder text.
func Safe(s string) string {
	ok := true
	for _, r := range s {
		if unsafeRune(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			b.WriteString(`�`)
		case r < 0x100 && unsafeRune(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u{%04x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c ||
		r == utf8.RuneError
}

// SafeLines is Safe for multi-line text (a list of problems): each line is made safe, the line breaks are kept.
func SafeLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = Safe(strings.TrimSuffix(l, "\r"))
	}
	return strings.Join(lines, "\n")
}
