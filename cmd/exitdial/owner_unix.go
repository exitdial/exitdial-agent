//go:build unix

package main

import (
	"os"
	"syscall"
)

// ownerOf is a file's owner uid (a variable for tests).
var ownerOf = func(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
