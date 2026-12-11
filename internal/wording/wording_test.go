// Package wording holds repository-wide text rules for the checker.
package wording

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Owner rule: no hard-coded service counts in user-facing text. Say "built-in (officially supported) checks"
// and "custom checks"; where a number is shown, compute it from the catalogue.
var countRe = regexp.MustCompile(`(?i)\b(?:about |all |the )?\d{2,3}\+? (?:built-in |supported |official )?(?:services|checks)\b`)

func TestNoLiteralServiceCounts(t *testing.T) {
	root := "../.."
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "testdata" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, "_test.go") || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".sh")) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		for i, line := range strings.Split(string(b), "\n") {
			if countRe.MatchString(line) {
				t.Errorf("%s:%d: literal count: %s", p, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 20 {
		t.Fatalf("scanned only %d files", n)
	}
	if !countRe.MatchString("checks about 30 services") || countRe.MatchString("29 ms") {
		t.Fatal("pattern self-check failed")
	}
}
