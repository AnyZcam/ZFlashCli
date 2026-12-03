//go:build darwin || (linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

import (
	"io"
	"testing"

	"github.com/pkg/term/termios"
	"golang.org/x/sys/unix"
)

func testPortPair(t *testing.T) (*ttyPort, io.ReadWriteCloser) {
	t.Helper()
	master, slave, err := termios.Pty()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	p, err := openTTY(slave.Name())
	slave.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	var settings unix.Termios
	if err := fdControl(p, func(fd uintptr) error {
		return termios.Tcgetattr(fd, &settings)
	}); err != nil {
		t.Fatal(err)
	}
	if settings.Iflag != 0 || settings.Oflag != 0 || settings.Lflag != 0 ||
		settings.Cflag&unix.CSIZE != unix.CS8 || settings.Cflag&(unix.HUPCL|unix.PARENB|unix.CSTOPB) != 0 ||
		settings.Cc[unix.VMIN] != 1 || settings.Cc[unix.VTIME] != 0 {
		t.Fatalf("unexpected raw tty settings: %+v", settings)
	}
	return p, master
}
