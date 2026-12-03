//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/pkg/term/termios"
	"golang.org/x/sys/unix"
)

const defaultTTY = ""

// Apple's IOSerialBSDClient registers its tty and cu nodes for kqueue.
// Keep the descriptor nonblocking so Go can interrupt both reads and writes.
func openTTY(path string) (*ttyPort, error) {
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err = fdControl(f, configureTTY); err == nil {
		err = f.SetDeadline(time.Time{})
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("configure %s: %w", path, err)
	}
	return f, nil
}

func configureTTY(fd uintptr) error {
	if err := unix.IoctlSetInt(int(fd), unix.TIOCEXCL, 0); err != nil {
		return err
	}
	var t unix.Termios
	if err := termios.Tcgetattr(fd, &t); err != nil {
		return err
	}
	t.Iflag, t.Oflag, t.Lflag = 0, 0, 0
	// 8N1, no flow control or HUPCL. A conventional speed is enough for CDC.
	t.Cflag = unix.CS8 | unix.CREAD | unix.CLOCAL
	t.Ispeed, t.Ospeed = unix.B115200, unix.B115200
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	return termios.Tcsetattr(fd, termios.TCSANOW, &t)
}

func setDTR(fd uintptr, high bool) error {
	if high {
		return termios.Tiocmbis(fd, unix.TIOCM_DTR)
	}
	return termios.Tiocmbic(fd, unix.TIOCM_DTR)
}

func clearInput(fd uintptr) error    { return termios.Tcflush(fd, unix.TCIFLUSH) }
func discardOutput(fd uintptr) error { return termios.Tcflush(fd, unix.TCOFLUSH) }

func openErrClass(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission"
	case errors.Is(err, unix.EBUSY):
		return "busy"
	case errors.Is(err, os.ErrNotExist), errors.Is(err, unix.ENXIO), errors.Is(err, unix.ENODEV), errors.Is(err, unix.EIO):
		return "missing"
	default:
		return "other"
	}
}
