//go:build windows

package term

import (
	"os"
	"syscall"
	"unsafe"
)

// enableVT switches the console to ANSI escape processing (Windows 10+).
func enableVT(f *os.File) bool {
	k := syscall.NewLazyDLL("kernel32.dll")
	get, set := k.NewProc("GetConsoleMode"), k.NewProc("SetConsoleMode")
	var mode uint32
	h := f.Fd()
	if r, _, _ := get.Call(h, uintptr(unsafe.Pointer(&mode))); r == 0 {
		return false
	}
	const enableVTProcessing = 0x0004
	if mode&enableVTProcessing != 0 {
		return true
	}
	r, _, _ := set.Call(h, uintptr(mode|enableVTProcessing))
	return r != 0
}
