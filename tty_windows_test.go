//go:build windows

package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCOMNames(t *testing.T) {
	for _, name := range []string{"COM3", "com3", `\\.\COM3`} {
		if got, err := comName(name); err != nil || got != "COM3" || defaultLockPath(name) != defaultLockPath("COM3") {
			t.Errorf("%q resolved to %q (%v), lock %q", name, got, err, defaultLockPath(name))
		}
	}
	if got, err := comName("COM42"); err != nil || got != "COM42" {
		t.Errorf("COM42: %q, %v", got, err)
	}
	for _, bad := range []string{"", "COM", "COM3.txt", `C:\file`, `\\.\pipe\tty`} {
		if _, err := comName(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDefaultLockProcessExit(t *testing.T) {
	const childPath = "SAPP_TEST_CHILD_LOCK_PATH"
	if path := os.Getenv(childPath); path != "" {
		f, busy, err := tryDefaultLock(path)
		if busy || err != nil {
			t.Fatalf("child lock: busy=%v err=%v", busy, err)
		}
		defer f.Close()
		os.Stdout.WriteString("owned\n")
		time.Sleep(time.Minute)
		return
	}
	path := filepath.Join(t.TempDir(), "sapp-COM42.lock")
	// A leftover marker and an actively held lock from the old implementation.
	old, err := openLockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if busy, err := flockTry(old); busy || err != nil {
		t.Fatalf("old lock: busy=%v err=%v", busy, err)
	}
	if f, busy, err := tryDefaultLock(path); !busy || err != nil || f != nil {
		t.Fatalf("ignored old owner: busy=%v err=%v", busy, err)
	}
	old.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestDefaultLockProcessExit$")
	cmd.Env = append(os.Environ(), childPath+"="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "owned\n" || err != nil {
		t.Fatalf("child did not acquire stale marker: %q %v", line, err)
	}
	if f, busy, err := tryDefaultLock(path); !busy || err != nil || f != nil {
		t.Fatalf("ignored active owner: busy=%v err=%v", busy, err)
	}
	if f, busy, err := tryFileLock(path); !busy || err != nil || f != nil {
		t.Fatalf("explicit path ignored active owner: busy=%v err=%v", busy, err)
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	until := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("generated marker survived owner termination")
		}
		time.Sleep(10 * time.Millisecond)
	}
	f, busy, err := tryDefaultLock(path)
	if busy || err != nil {
		t.Fatalf("reacquire after termination: busy=%v err=%v", busy, err)
	}
	f.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("marker survived normal close: %v", err)
	}
}

// For hardware-free Windows transport tests, supply a connected pair of
// virtual null-modem ports. Ordinary go test never opens a Windows COM port.
func testPortPair(t *testing.T) (*ttyPort, io.ReadWriteCloser) {
	t.Helper()
	pair := os.Getenv("SAPP_TEST_COM_PAIR")
	if pair == "" {
		t.Skip("set SAPP_TEST_COM_PAIR to two linked virtual COM ports")
	}
	a, b, ok := strings.Cut(pair, ",")
	if !ok || defaultLockPath(a) == defaultLockPath(b) {
		t.Fatal("SAPP_TEST_COM_PAIR requires two distinct virtual ports, e.g. COM42,COM43")
	}
	open := func(name string) *ttyPort {
		p, err := openTTY(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		if err := fdControl(p, resetEpoch); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return open(a), open(b)
}
