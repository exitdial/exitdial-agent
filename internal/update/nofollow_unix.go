//go:build unix

package update

import "syscall"

// openNoFollow makes opening a staged file fail on a symlink and not block on a FIFO.
const openNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
