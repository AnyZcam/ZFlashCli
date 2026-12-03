package main

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const supportsEP0 = true

var (
	winUSB        = windows.NewLazySystemDLL("winusb.dll")
	winInitialize = winUSB.NewProc("WinUsb_Initialize")
	winFree       = winUSB.NewProc("WinUsb_Free")
	winSetPolicy  = winUSB.NewProc("WinUsb_SetPipePolicy")
	winControl    = winUSB.NewProc("WinUsb_ControlTransfer")
)

type ep0Dev struct {
	file  windows.Handle
	iface windows.Handle
}

func openEP0(tty string) (*ep0Dev, error) {
	path, err := statusPath(tty)
	if err != nil {
		return nil, err
	}
	for _, proc := range []*windows.LazyProc{winInitialize, winFree, winSetPolicy, winControl} {
		if err := proc.Find(); err != nil {
			return nil, fmt.Errorf("load WinUSB: %w", err)
		}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	f, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_DEVICE_NOT_CONNECTED) {
			return nil, fmt.Errorf("%w: interface disconnected before open", errNoEP0)
		}
		return nil, fmt.Errorf("open WinUSB status interface: %w", err)
	}
	e := &ep0Dev{file: f}
	if ok, _, err := winInitialize.Call(uintptr(f), uintptr(unsafe.Pointer(&e.iface))); ok == 0 {
		windows.CloseHandle(f)
		return nil, fmt.Errorf("WinUsb_Initialize: %w", err)
	}
	// The default control pipe is pipe 0. Match the Linux usbfs timeout.
	const pipeTransferTimeout = 3
	timeoutMS := uint32(500)
	if ok, _, err := winSetPolicy.Call(uintptr(e.iface), 0, pipeTransferTimeout, 4, uintptr(unsafe.Pointer(&timeoutMS))); ok == 0 {
		e.close()
		return nil, fmt.Errorf("WinUsb_SetPipePolicy(EP0 timeout): %w", err)
	}
	return e, nil
}

func (e *ep0Dev) read(view uint16, n int) ([]byte, error) {
	if view > 4 || n != viewLen(uint8(view)) {
		return nil, fmt.Errorf("invalid EP0 view %d length %d", view, n)
	}
	buf := make([]byte, n)
	if err := readWinUSB(winControl.Addr(), e.iface, view, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func readWinUSB(proc uintptr, iface windows.Handle, view uint16, buf []byte) error {
	// WINUSB_SETUP_PACKET is an eight-byte struct passed by value. Its
	// little-endian halves are C0 53 01 00 and wIndex/wLength.
	const lo = 0x000153c0
	hi := uint32(view) | uint32(len(buf))<<16
	var ok uintptr
	var got uint32
	var errno syscall.Errno
	if unsafe.Sizeof(uintptr(0)) == 4 {
		ok, _, errno = syscall.SyscallN(proc, uintptr(iface), lo, uintptr(hi), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), 0)
	} else {
		ok, _, errno = syscall.SyscallN(proc, uintptr(iface), uintptr(uint64(hi)<<32|lo), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)), uintptr(unsafe.Pointer(&got)), 0)
	}
	runtime.KeepAlive(buf)
	if ok == 0 {
		return fmt.Errorf("WinUsb_ControlTransfer: %w", errno)
	}
	if int(got) != len(buf) {
		return fmt.Errorf("EP0 view %d returned %d of %d bytes", view, got, len(buf))
	}
	return nil
}

func (e *ep0Dev) close() {
	winFree.Call(uintptr(e.iface))
	windows.CloseHandle(e.file)
}
