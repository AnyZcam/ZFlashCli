//go:build darwin || windows || (linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTTYSplitFramesAndDeadlines(t *testing.T) {
	p, peer := testPortPair(t)
	if err := p.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	if n, err := p.Read(buf); n != 0 || !os.IsTimeout(err) {
		t.Fatalf("silent read = %d, %v", n, err)
	}
	if err := p.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	// Keep RX pending while TX runs, then satisfy the large read with one byte.
	read := make(chan error, 1)
	go func() {
		n, err := p.Read(buf)
		if err == nil && (n != 1 || buf[0] != 0xff) {
			err = io.ErrUnexpectedEOF
		}
		read <- err
	}()
	if err := p.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}
	if n, err := p.Write(data); n != len(data) || err != nil {
		t.Fatalf("concurrent write = %d, %v", n, err)
	}
	echo := make([]byte, len(data))
	if _, err := io.ReadFull(peer, echo); err != nil || !bytes.Equal(echo, data) {
		t.Fatalf("raw TX changed: %x, %v", echo, err)
	}
	if _, err := peer.Write([]byte{0xff}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("one byte did not wake the reader")
	}

	packet := encodeFrame(kindTEXT, 0, 7, data)
	for _, piece := range [][]byte{packet[:1], packet[1:8], packet[8:19], packet[19:]} {
		if _, err := peer.Write(piece); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(bufio.NewReader(p))
	if err != nil || f.kind != kindTEXT || f.id != 7 || !bytes.Equal(f.payload, data) {
		t.Fatalf("fragmented frame = %+v, %v", f, err)
	}
	// Teardown must wake an unbounded read from the old epoch.
	if err := p.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := p.Read(buf)
		read <- err
	}()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("closed transport returned a successful read")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("close left a read blocked")
	}
}

func TestTTYStalledWrite(t *testing.T) {
	p, _ := testPortPair(t)
	body := make([]byte, 4<<20)
	if err := p.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Write(body); n == len(body) || !os.IsTimeout(err) {
		t.Fatalf("stalled write returned %d/%d, %v", n, len(body), err)
	}
}

func TestTTYLockContention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serial.lock")
	a, err := openLockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := openLockFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if busy, err := flockTry(a); busy || err != nil {
		t.Fatalf("initial lock: busy %t, %v", busy, err)
	}
	if busy, err := flockTry(b); !busy || err != nil {
		t.Fatalf("owned lock: busy %t, %v", busy, err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if busy, err := flockTry(b); busy || err != nil {
		t.Fatalf("released lock: busy %t, %v", busy, err)
	}
}

func TestExpiredLockWaiter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "custom.lock")
	cfg := &config{lock: path}
	first := &session{cfg: cfg}
	if failure := first.acquireLock(time.Now().Add(time.Second)); failure != nil {
		t.Fatalf("initial owner: %+v", failure)
	}
	defer first.lock.Close()
	second := &session{cfg: cfg}
	if failure := second.acquireLock(time.Now().Add(15 * time.Millisecond)); failure == nil || failure.err != "busy" {
		t.Fatalf("contended lock: %+v", failure)
	}
	first.lock.Close()
	if failure := second.acquireLock(time.Now().Add(time.Second)); failure != nil {
		t.Fatalf("reacquire after timeout: %+v", failure)
	}
	second.lock.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("explicit lock file: %v", err)
	}
}
