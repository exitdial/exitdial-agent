//go:build !unix

package update

// openNoFollow: self-update runs on Linux only; elsewhere the Lstat check alone applies.
const openNoFollow = 0
