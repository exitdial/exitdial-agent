//go:build devallow

package plan

import (
	"os"
	"strings"
)

// Developer builds only (-tags devallow): EXITDIAL_DEV_ALLOW adds hosts to the allowlist so a
// new service can be tried before its hosts are added to allow.go. Release builds never carry this file
// (scripts/build.sh builds without tags), and TestRealPlanValidates checks every real step against allow.go alone.
func init() {
	for _, h := range strings.Split(os.Getenv("EXITDIAL_DEV_ALLOW"), ",") {
		if h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), "."); h != "" {
			allowed[h] = true
		}
	}
}
