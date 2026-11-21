//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	procGetStdHandle       = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode     = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode     = kernel32.NewProc("SetConsoleMode")
)

// initConsole 把控制台切到 UTF-8 并打开 VT 转义，保证中文与颜色正常显示。
func initConsole() {
	procSetConsoleOutputCP.Call(65001)
	const stdOutputHandle = uintptr(0xFFFFFFF5) // (DWORD)-11
	const enableVirtualTerminalProcessing = 0x0004
	h, _, _ := procGetStdHandle.Call(stdOutputHandle)
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode))); r != 0 {
		procSetConsoleMode.Call(h, uintptr(mode|enableVirtualTerminalProcessing))
	}
}
