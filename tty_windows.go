//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	defaultTTY = ""
	ceRxOver   = 0x0001 // CE_RXOVER
	ceOverrun  = 0x0002 // CE_OVERRUN
)

type deadlineStream interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type ttyPort struct {
	deadlineStream // go-winio owns the handle, simultaneous RX/TX, and CancelIoEx.
	control        sync.Mutex
	handle         windows.Handle
	rxErrors       uint32 // latched under control, including status sampled during a stall
	rxTrace        *comReadTrace
	rxQueueHint    uint32
}

// Use the device namespace for every port, including COM10 and above.
func comName(path string) (string, error) {
	name := strings.TrimPrefix(strings.ToUpper(path), `\\.\`)
	if !strings.HasPrefix(name, "COM") || len(name) == 3 {
		return "", fmt.Errorf("invalid serial port %q (use COM3 or COM10)", path)
	}
	for _, digit := range name[3:] {
		if digit < '0' || digit > '9' {
			return "", fmt.Errorf("invalid COM port %q", path)
		}
	}
	return name, nil
}

func openTTY(path string) (*ttyPort, error) {
	name, err := comName(path)
	if err != nil {
		return nil, err
	}
	wname, err := windows.UTF16PtrFromString(`\\.\` + name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(wname, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err = configureCOM(h); err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "configure", Path: path, Err: err}
	}
	hint, err := setRXQueueHint(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "configure receive queue", Path: path, Err: err}
	}
	stream, err := winio.NewOpenFile(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, &os.PathError{Op: "overlapped I/O", Path: path, Err: err}
	}
	timed, ok := stream.(deadlineStream)
	if !ok {
		stream.Close()
		return nil, errors.New("serial handle lacks read/write deadlines")
	}
	return &ttyPort{deadlineStream: timed, handle: h, rxQueueHint: hint}, nil
}

func configureCOM(h windows.Handle) error {
	var d windows.DCB
	d.DCBlength = uint32(unsafe.Sizeof(d))
	if err := windows.GetCommState(h, &d); err != nil {
		return err
	}
	d.BaudRate, d.ByteSize, d.Parity, d.StopBits = windows.CBR_115200, 8, windows.NOPARITY, windows.ONESTOPBIT
	// fBinary, static DTR/RTS. Disable flow control, NUL stripping, parity
	// substitution and abort-on-error inherited from an earlier user.
	const fBinary = 1
	d.Flags = fBinary | windows.DTR_CONTROL_ENABLE | windows.RTS_CONTROL_ENABLE
	d.XonChar, d.XoffChar = 0x11, 0x13
	if err := windows.SetCommState(h, &d); err != nil {
		return err
	}
	// Both directions use the session's absolute deadlines via CancelIoEx.
	return windows.SetCommTimeouts(h, &windows.CommTimeouts{})
}

func (p *ttyPort) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	// Match VMIN=1: drain what's queued, or wait for exactly one byte.
	// A request for the whole bufio buffer could hold a short FIN indefinitely.
	queued, flags, err := p.receiveStatus()
	if err != nil {
		return 0, err
	}
	// CE_RXOVER and CE_OVERRUN report lost input. ClearCommError acknowledges
	// the flags, so surface the loss before the counted body can consume FIN.
	if flags&(ceRxOver|ceOverrun) != 0 {
		return 0, fmt.Errorf("serial input overrun (ClearCommError flags %#x, %d bytes queued)", flags, queued)
	}
	want := min(uint64(len(b)), max(uint64(queued), 1))
	if p.rxTrace != nil {
		p.rxTrace.begin(queued, uint32(want))
	}
	n, err := p.deadlineStream.Read(b[:want])
	if p.rxTrace != nil {
		p.rxTrace.complete(n)
	}
	return n, err
}

func (p *ttyPort) receiveStatus() (queued, flags uint32, err error) {
	err = fdControl(p, func(fd uintptr) error {
		var stat windows.ComStat
		var observed uint32
		if err := windows.ClearCommError(windows.Handle(fd), &observed, &stat); err != nil {
			return err
		}
		p.rxErrors |= observed
		queued, flags = stat.CBInQue, p.rxErrors
		return nil
	})
	return
}

func (p *ttyPort) Write(b []byte) (int, error) {
	var total int
	for total < len(b) {
		n, err := p.deadlineStream.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (p *ttyPort) Close() error {
	p.control.Lock()
	defer p.control.Unlock()
	if p.handle == windows.InvalidHandle {
		return nil
	}
	p.handle = windows.InvalidHandle
	return p.deadlineStream.Close()
}

func fdControl(p *ttyPort, fn func(uintptr) error) error {
	p.control.Lock()
	defer p.control.Unlock()
	if p.handle == windows.InvalidHandle {
		return os.ErrClosed
	}
	return fn(uintptr(p.handle))
}

func setDTR(fd uintptr, high bool) error {
	h := windows.Handle(fd)
	var d windows.DCB
	d.DCBlength = uint32(unsafe.Sizeof(d))
	if err := windows.GetCommState(h, &d); err != nil {
		return err
	}
	// Change only fDtrControl. Keep the other modem line and framing intact.
	const dtrMask = 0x30
	d.Flags &^= dtrMask
	if high {
		d.Flags |= windows.DTR_CONTROL_ENABLE
	}
	return windows.SetCommState(h, &d)
}

func clearInput(fd uintptr) error {
	return windows.PurgeComm(windows.Handle(fd), windows.PURGE_RXABORT|windows.PURGE_RXCLEAR)
}

func discardOutput(fd uintptr) error {
	return windows.PurgeComm(windows.Handle(fd), windows.PURGE_TXABORT|windows.PURGE_TXCLEAR)
}

func openErrClass(err error) string {
	switch {
	// CreateFile with exclusive access to an already open COM port can
	// report ACCESS_DENIED as well as SHARING_VIOLATION.
	case errors.Is(err, windows.ERROR_ACCESS_DENIED), errors.Is(err, windows.ERROR_SHARING_VIOLATION):
		return "busy"
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND),
		errors.Is(err, windows.ERROR_DEVICE_NOT_CONNECTED):
		return "missing"
	default:
		return "other"
	}
}

func defaultLockPath(tty string) string {
	name, err := comName(tty)
	if err != nil {
		name = "invalid-port"
	}
	return filepath.Join(os.TempDir(), "sapp-"+name+".lock")
}
func openLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o666)
	if lockSharingConflict(err) {
		return nil, errLockHeld
	}
	return f, err
}
func lockSharingConflict(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_DELETE_PENDING)
}
func flockTry(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true, nil
	}
	return false, err
}

// An exclusive delete-on-close handle owns the generated marker. OPEN_ALWAYS
// also adopts an empty marker left by earlier versions after its owner exits.
// Explicit --lock paths still use byte-range locks and are never deleted here.
func tryDefaultLock(path string) (*os.File, bool, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.DELETE,
		0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if lockSharingConflict(err) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return os.NewFile(uintptr(h), path), false, nil
}
