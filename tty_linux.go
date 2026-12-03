//go:build linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64)

package main

// Raw tty and usbfs access through the frozen syscall package only.
// The ioctl numbers and termios bits below are the asm-generic/x86 values;
// mips, powerpc, sparc and alpha use different ones, hence the build tag.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const defaultTTY = linuxDefaultTTY
const supportsEP0 = true

const (
	tcGETS   = 0x5401
	tcSETS   = 0x5402
	tcFLSH   = 0x540B
	tiocEXCL = 0x540C
	tiocMBIS = 0x5416
	tiocMBIC = 0x5417
	tiocmDTR = 0x002
	tcIFLUSH = 0
	tcOFLUSH = 1

	cCSIZE   = 0x30
	cCS8     = 0x30
	cCSTOPB  = 0x40
	cCREAD   = 0x80
	cPARENB  = 0x100
	cHUPCL   = 0x400
	cCLOCAL  = 0x800
	cCRTSCTS = 0x80000000

	vTIME = 5
	vMIN  = 6
)

// ktermios is the kernel's struct termios (NCCS 19) used by TCGETS/TCSETS.
type ktermios struct {
	Iflag, Oflag, Cflag, Lflag uint32
	Line                       uint8
	Cc                         [19]uint8
}

func ioctlPtr(fd, req uintptr, p unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(p)); e != 0 {
		return e
	}
	return nil
}

func ioctlVal(fd, req, v uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, v); e != 0 {
		return e
	}
	return nil
}

// openTTY opens the node non-blocking (so reads park in the poller and
// deadlines work), takes TIOCEXCL and sets raw 8-bit mode. HUPCL is cleared
// so the kernel never drops DTR on close: the only DTR edges are the
// client's own deliberate epoch resets.
func openTTY(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := fdControl(f, setRaw); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func setRaw(fd uintptr) error {
	if err := ioctlVal(fd, tiocEXCL, 0); err != nil {
		return fmt.Errorf("TIOCEXCL: %w", err)
	}
	var t ktermios
	if err := ioctlPtr(fd, tcGETS, unsafe.Pointer(&t)); err != nil {
		return fmt.Errorf("TCGETS: %w", err)
	}
	t.Iflag, t.Oflag, t.Lflag = 0, 0, 0 // no IXON, ICRNL, OPOST, ICANON, ECHO, ISIG
	t.Cflag &^= cCSIZE | cCSTOPB | cPARENB | cHUPCL | cCRTSCTS
	t.Cflag |= cCS8 | cCREAD | cCLOCAL
	t.Cc[vMIN], t.Cc[vTIME] = 1, 0
	if err := ioctlPtr(fd, tcSETS, unsafe.Pointer(&t)); err != nil {
		return fmt.Errorf("TCSETS: %w", err)
	}
	return nil
}

func setDTR(fd uintptr, on bool) error {
	bits := int32(tiocmDTR)
	req := uintptr(tiocMBIC)
	if on {
		req = tiocMBIS
	}
	return ioctlPtr(fd, req, unsafe.Pointer(&bits))
}

func clearInput(fd uintptr) error { return ioctlVal(fd, tcFLSH, tcIFLUSH) }

func discardOutput(fd uintptr) error { return ioctlVal(fd, tcFLSH, tcOFLUSH) }

func openErrClass(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission"
	case errors.Is(err, syscall.EBUSY):
		return "busy"
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENODEV),
		errors.Is(err, syscall.ENXIO), errors.Is(err, syscall.EIO):
		return "missing"
	}
	return "other"
}

// ---- EP0 vendor status over usbfs ----

// usbCtrl mirrors struct usbdevfs_ctrltransfer (24 bytes on 64-bit, 16 on 32-bit).
type usbCtrl struct {
	ReqType uint8
	Req     uint8
	Value   uint16
	Index   uint16
	Length  uint16
	Timeout uint32 // ms
	Data    unsafe.Pointer
}

// USBDEVFS_CONTROL = _IOWR('U', 0, struct usbdevfs_ctrltransfer)
var usbdevfsControl = uintptr(0xC0000000) | unsafe.Sizeof(usbCtrl{})<<16 | uintptr('U')<<8

type ep0Dev struct{ f *os.File }

// openEP0 finds the usbfs node of the device behind the tty through sysfs and
// proves one 48-byte status read before returning.
func openEP0(tty string) (*ep0Dev, error) {
	real, err := filepath.EvalSymlinks(tty)
	if err != nil {
		return nil, err
	}
	iface, err := filepath.EvalSymlinks(filepath.Join("/sys/class/tty", filepath.Base(real), "device"))
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(iface) // interface directory -> USB device directory
	bus, err := sysInt(filepath.Join(dir, "busnum"))
	if err != nil {
		return nil, err
	}
	dev, err := sysInt(filepath.Join(dir, "devnum"))
	if err != nil {
		return nil, err
	}
	node := fmt.Sprintf("/dev/bus/usb/%03d/%03d", bus, dev)
	f, err := os.OpenFile(node, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrPermission) {
		f, err = os.Open(node)
	}
	if err != nil {
		return nil, err
	}
	e := &ep0Dev{f: f}
	if _, err := e.read(0, view0Len); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", node, err)
	}
	return e, nil
}

func sysInt(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// read issues bmRequestType 0xc0 (vendor, device, IN), bRequest 0x53,
// wValue 1, wIndex view, wLength n, and requires exactly n bytes back.
func (e *ep0Dev) read(view uint16, n int) ([]byte, error) {
	buf := make([]byte, n)
	c := &usbCtrl{ReqType: 0xc0, Req: 0x53, Value: 1, Index: view, Length: uint16(n),
		Timeout: 500, Data: unsafe.Pointer(&buf[0])}
	got, _, errno := syscall.Syscall(syscall.SYS_IOCTL, e.f.Fd(), usbdevfsControl, uintptr(unsafe.Pointer(c)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(c)
	runtime.KeepAlive(e.f)
	if errno != 0 {
		return nil, errno
	}
	if int(got) != n {
		return nil, fmt.Errorf("EP0 view %d returned %d of %d bytes", view, got, n)
	}
	return buf, nil
}

func (e *ep0Dev) close() { e.f.Close() }
