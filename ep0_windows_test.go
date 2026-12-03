package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestStatusInterfaceSelection(t *testing.T) {
	if !strings.EqualFold(statusGUID.String(), "{C2AEA90F-360B-4643-ACFA-0597F439EC54}") {
		t.Fatal("status GUID differs from the MS OS descriptor")
	}
	if !matchesHardwareID([]string{strings.ToLower(statusHardwareID)}, statusHardwareID) {
		t.Fatal("case-insensitive MI_02 match failed")
	}
	for _, wrong := range []string{cdcHardwareID, statusHardwareID + "0", `USB\VID_1209&PID_0002&MI_02`, `USB\VID_1209&PID_0001`} {
		if matchesHardwareID([]string{wrong}, statusHardwareID) {
			t.Fatalf("matched the wrong function %s", wrong)
		}
	}
	children := []usbChild{{"A", "path-A"}, {"B", "path-B"}}
	ports := []usbChild{{"b", "COM3"}, {"A", "COM14"}, {"C", "COM5"}}
	for _, tc := range []struct {
		tty         string
		children    []usbChild
		want        string
		unavailable bool
	}{
		{"", children[:1], "path-A", false},
		{"", children, "", false}, // ambiguous
		{"com3", children, "path-B", false},
		{"COM14", children, "path-A", false},
		{"COM5", children, "", true}, // pre-WCID sibling of a WCID device
		{"COM9", children, "", true}, // unrelated or disconnected COM port
	} {
		path, err := selectStatusPath(tc.tty, tc.children, ports)
		if path != tc.want || (err != nil) != (tc.want == "") || errors.Is(err, errNoEP0) != tc.unavailable {
			t.Errorf("tty %q: got path %q, err %v", tc.tty, path, err)
		}
	}
}

// Opt-in, PnP-only check for a pre-WCID device. Verifies the real PortName
// and composite-parent lookup without opening either USB or serial handles.
func TestPreWCIDDiscovery(t *testing.T) {
	port := os.Getenv("SAPP_TEST_PRE_WCID_COM")
	if port == "" {
		t.Skip("set SAPP_TEST_PRE_WCID_COM to a present pre-WCID device port")
	}
	ports, err := usbChildren(&comPortGUID, cdcHardwareID)
	if err != nil {
		t.Fatal(err)
	}
	for _, child := range ports {
		if strings.EqualFold(child.name, port) {
			t.Logf("CDC %s has USB parent %s", port, child.parent)
			if path, err := statusPath(port); path != "" || !errors.Is(err, errNoEP0) {
				t.Fatalf("unexpected status interface %q, %v", path, err)
			}
			return
		}
	}
	t.Fatalf("expected a present ZFlashCore CDC child on %s", port)
}

// Exercise the actual Windows call boundary. The callback receives the
// eight-byte WINUSB_SETUP_PACKET by value and writes a reply and byte count.
func TestWinUSBControlTransferABI(t *testing.T) {
	type sample struct {
		packet                  uint64
		iface, size, overlapped uintptr
	}
	var seen sample
	var short, failed bool
	transfer := func(h uintptr, packet uint64, buffer *byte, size uintptr, got *uint32, ov uintptr) uintptr {
		seen = sample{packet, h, size, ov}
		if failed {
			return 0
		}
		b := unsafe.Slice(buffer, int(size))
		for i := range b {
			b[i] = byte(i)
		}
		*got = uint32(size)
		if short {
			*got--
		}
		return 1
	}
	var proc uintptr
	if unsafe.Sizeof(uintptr(0)) == 4 {
		proc = syscall.NewCallback(func(h, lo, hi uintptr, b *byte, n uintptr, count *uint32, ov uintptr) uintptr {
			return transfer(h, uint64(lo)|uint64(hi)<<32, b, n, count, ov)
		})
	} else {
		proc = syscall.NewCallback(func(h, packet uintptr, b *byte, n uintptr, count *uint32, ov uintptr) uintptr {
			return transfer(h, uint64(packet), b, n, count, ov)
		})
	}
	for view, want := range []uint64{0x00300000000153c0, 0x01a00001000153c0, 0x00c80002000153c0, 0x00600003000153c0, 0x00700004000153c0} {
		n := viewLen(uint8(view))
		b := bytes.Repeat([]byte{0xff}, n)
		err := readWinUSB(proc, 42, uint16(view), b)
		if err != nil || seen != (sample{want, 42, uintptr(n), 0}) {
			t.Fatalf("view %d: call %+v, err %v", view, seen, err)
		}
		for i, v := range b {
			if v != byte(i) {
				t.Fatalf("view %d byte %d = %x", view, i, v)
			}
		}
	}
	short = true
	c := &command{name: "status", kind: ckStatus, opcode: opSTATUS}
	read := func(view uint16, n int) ([]byte, error) {
		b := make([]byte, n)
		return b, readWinUSB(proc, 42, view, b)
	}
	r := ep0ViewResult(c, read)
	if r.Exit != exitTransport || !r.Sent || r.Result != "EP0_ERROR" || !strings.Contains(r.Msg, "47 of 48") {
		t.Fatalf("short reply reported as %+v", r)
	}
	short = false
	for c.view = 0; c.view < 5; c.view++ {
		r := ep0ViewResult(c, read)
		if r.Exit != exitOK || !r.Sent || r.Result != "EP0" || r.Data["source"] != "ep0" || r.Data["view"] != c.view {
			t.Fatalf("view %d result %+v", c.view, r)
		}
	}
	failed = true
	if err := readWinUSB(proc, 42, 0, make([]byte, 48)); err == nil || !strings.Contains(err.Error(), "WinUsb_ControlTransfer") {
		t.Fatalf("failed control request: %v", err)
	}
	if _, err := (&ep0Dev{iface: windows.InvalidHandle}).read(0, 47); err == nil {
		t.Fatal("accepted an invalid view length")
	}
}
