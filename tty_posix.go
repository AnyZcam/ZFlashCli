//go:build darwin || (linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

type ttyPort = os.File

// fdControl runs fn on the descriptor without taking it out of the runtime
// poller (os.File.Fd would switch it to blocking mode).
func fdControl(f *os.File, fn func(fd uintptr) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(fd) }); err != nil {
		return err
	}
	return ferr
}

// ---- host lock ----

// defaultLockPath names the lock after the resolved device node, so
// /dev/serial/by-id/... and /dev/ttyACMn share one lock.
func defaultLockPath(tty string) string {
	name := filepath.Base(tty)
	if real, err := filepath.EvalSymlinks(tty); err == nil {
		name = filepath.Base(real)
	}
	// The callout and dial-in nodes name the same macOS serial port.
	if runtime.GOOS == "darwin" && strings.HasPrefix(name, "cu.") {
		name = "tty." + strings.TrimPrefix(name, "cu.")
	}
	name = strings.Map(func(r rune) rune {
		if r == '/' || r == 0 {
			return '_'
		}
		return r
	}, name)
	return filepath.Join(os.TempDir(), "sapp-"+name+".lock")
}

func openLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o666)
	if errors.Is(err, fs.ErrPermission) {
		f, err = os.Open(path) // flock works on a read-only descriptor
	}
	return f, err
}

func flockTry(f *os.File) (busy bool, err error) {
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func tryDefaultLock(path string) (*os.File, bool, error) { return tryFileLock(path) }
