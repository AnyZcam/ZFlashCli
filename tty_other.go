//go:build !darwin && !windows && !(linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

// Keep offline commands available on platforms without a serial backend.

import (
	"errors"
	"os"
	"path/filepath"
)

type ttyPort = os.File

const defaultTTY = ""

var errUnsupportedOS = errors.New("sapp: serial transport is unavailable on this platform")

func openTTY(string) (*os.File, error)                 { return nil, errUnsupportedOS }
func fdControl(*os.File, func(fd uintptr) error) error { return errUnsupportedOS }
func setDTR(uintptr, bool) error                       { return errUnsupportedOS }
func clearInput(uintptr) error                         { return errUnsupportedOS }
func discardOutput(uintptr) error                      { return errUnsupportedOS }
func openErrClass(error) string                        { return "other" }
func defaultLockPath(tty string) string {
	return filepath.Join(os.TempDir(), "sapp-"+filepath.Base(tty)+".lock")
}
func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o666)
}
func flockTry(*os.File) (bool, error)                    { return false, nil }
func tryDefaultLock(path string) (*os.File, bool, error) { return tryFileLock(path) }
