//go:build !unix

package main

import "os"

// ownerOf: no owners to compare here, so the hook acts on nothing (it is for systemd units).
var ownerOf = func(os.FileInfo) (uint32, bool) { return 0, false }
