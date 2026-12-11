package plan

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditMax is the size at which audit.log is rotated to audit.log.1 (one old file is kept).
const AuditMax = 1 << 20

// AuditLog appends one line per request a plan makes: time, host, path. It lives in the agent's state directory
// (/var/lib/exitdial/audit.log), so the owner of the machine can see every destination.
type AuditLog struct {
	mu   sync.Mutex
	path string
}

// OpenAudit returns an audit log in dir, or nil if dir is empty.
func OpenAudit(dir string) *AuditLog {
	if dir == "" {
		return nil
	}
	return &AuditLog{path: filepath.Join(dir, "audit.log")}
}

// Record writes one line; errors are ignored (auditing must not stop a run), but a failed write is retried on the
// next call.
func (a *AuditLog) Record(host, path string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if fi, err := os.Stat(a.path); err == nil && fi.Size() >= AuditMax {
		_ = os.Rename(a.path, a.path+".1")
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s https://%s%s\n", time.Now().UTC().Format(time.RFC3339), host, path)
}
