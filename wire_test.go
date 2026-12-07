package main

// Offline checks against the spec's published vectors and size formulas.
// Run: go test ./...   (no device needed)

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const testNonce = 0x0102030405060708

func TestSpecVectors(t *testing.T) {
	hello := encodeFrame(kindREQ, opHELLO, 0, helloPayload(testNonce))
	want := unhex(t, "01 f1 01 01 00 00 0c 00 8c 67 10 e1 33 99 9e 50 01 01 00 00 08 07 06 05 04 03 02 01")
	if !bytes.Equal(hello, want) {
		t.Fatalf("HELLO\n got %x\nwant %x", hello, want)
	}
	ep := epoch{gen: 7, nonce: testNonce}
	status := encodeFrame(kindREQ, opSTATUS, 1, statusPayload(ep, 0))
	want = unhex(t, "01 f1 01 02 01 00 0d 00 53 a3 ad 0d 38 9f a3 7e 07 00 00 00 08 07 06 05 04 03 02 01 00")
	if !bytes.Equal(status, want) {
		t.Fatalf("STATUS\n got %x\nwant %x", status, want)
	}
	if got := crc([]byte("123456789")); got != 0xcbf43926 {
		t.Fatalf("crc check value %08x", got)
	}
	if crc(nil) != 0 {
		t.Fatal("empty CRC must be zero")
	}
}

// deviceFrame builds a device->host frame for the reader tests.
func deviceFrame(kind, code uint8, id uint16, ep epoch, body []byte) []byte {
	return encodeFrame(kind, code, id, append(ep.put(nil), body...))
}

func TestReadFrameAndCorruption(t *testing.T) {
	ep := epoch{gen: 9, nonce: testNonce}
	fin := deviceFrame(kindFIN, finOK, 3, ep, []byte{0x11, 2, 0, 0, 0xff, 0xff, 0xff, 0xff, 5, 0, 0, 0})
	f, err := readFrame(bytes.NewReader(fin))
	if err != nil {
		t.Fatal(err)
	}
	e, body, ok := splitE(f.payload)
	if !ok || e != ep || f.id != 3 || f.kind != kindFIN {
		t.Fatalf("decoded %+v %+v", f, e)
	}
	fi, err := parseFIN(f.code, body)
	if err != nil || fi.originOp != 0x11 || fi.phase != 2 || fi.detail != -1 || fi.job != 5 {
		t.Fatalf("FIN %+v %v", fi, err)
	}
	for i := range fin { // every single-byte corruption must be rejected
		bad := append([]byte(nil), fin...)
		bad[i] ^= 0x5a
		if _, err := readFrame(bytes.NewReader(bad)); err == nil {
			t.Fatalf("corruption at byte %d accepted", i)
		}
	}
}

func TestRequestFromDeviceKindRejected(t *testing.T) {
	req := encodeFrame(kindREQ, opSTATUS, 1, nil)
	if _, err := readFrame(bytes.NewReader(req)); err == nil {
		t.Fatal("a REQ kind from the device must be a protocol error")
	}
}

func TestHelloReply(t *testing.T) {
	b := []byte{1, 0, 0, 2, 0x2f, 0x01, 0x0c, 0x04}
	ops := make([]byte, 32)
	ops[0] = 0x1e // 01..04
	ops[2] = 0x01 // 0x10
	b = append(b, ops...)
	b = append(b, 2, 3)
	b = append(b, "ZRabc"...)
	h, err := parseHelloOK(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.MaxRx != 303 || h.MaxTx != 1036 || h.Model != "ZR" || h.Build != "abc" || !h.routed(0x10) || h.routed(0x11) {
		t.Fatalf("%+v", h)
	}
}

func TestReadyValidation(t *testing.T) {
	raw := []byte{2, 1, 1, 0, 7, 0, 0, 0}
	raw = le.AppendUint64(raw, 16384)
	if r, err := parseReady(raw); err != nil || r.WireBytes != 16384 {
		t.Fatal(r, err)
	}
	nat := []byte{2, 2, 6, 2, 7, 0, 0, 0}
	nat = le.AppendUint64(nat, 137441088)
	nat = le.AppendUint32(nat, 0)
	nat = le.AppendUint32(nat, 65536)
	nat = le.AppendUint32(nat, 1)
	nat = le.AppendUint32(nat, 0x12345678)
	if _, err := parseReady(nat); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), raw...)
	bad[2] = 0x06 // raw with native flags
	if _, err := parseReady(bad); err == nil {
		t.Fatal("invalid combination accepted")
	}
}

func TestNativeAccounting(t *testing.T) {
	if got := nativeWireBytes(65536, 2088); got != 137441088 {
		t.Fatal(got)
	}
	if got := nativeWireBytes(55296, 2064); got != 114639232 {
		t.Fatal(got)
	}
}

// buildNative makes a synthetic NDP2 body with valid header CRCs; contents
// beyond the header CRC are arbitrary, which is all copyNative relies on.
func buildNative(pages, stride, stopAfter int) []byte {
	var out []byte
	frameOf := func(size int, fill byte) {
		f := bytes.Repeat([]byte{fill}, size)
		le.PutUint32(f[60:], crc(f[:60]))
		out = append(out, f...)
	}
	frameOf(ndpHdr+ndpOpen, 0x01)
	done := 0
	for done < pages {
		k := pages - done
		if k > ndpPerData {
			k = ndpPerData
		}
		if stopAfter >= 0 && done+k > stopAfter {
			k = stopAfter - done
			if k > 0 {
				frameOf(ndpHdr+k*stride, 0xf1)
			}
			frameOf(ndpHdr+ndpClose, 0x03)
			return out
		}
		frameOf(ndpHdr+k*stride, 0x01) // 0x01 0xf1-free filler; magic-shaped bytes are tested below
		done += k
	}
	frameOf(ndpHdr+ndpClose, 0x03)
	return out
}

func TestCopyNative(t *testing.T) {
	ep := epoch{gen: 4, nonce: testNonce}
	fin := deviceFrame(kindFIN, finOK, 9, ep, make([]byte, 12+32))
	for _, tc := range []struct{ pages, stop int }{{1, -1}, {7, -1}, {8, -1}, {15, -1}, {15, 0}, {15, 3}, {15, 7}, {15, 10}} {
		body := buildNative(tc.pages, 2088, tc.stop)
		rd := readyInfo{Format: fmtPhysical, Pages: uint32(tc.pages), WireBytes: nativeWireBytes(uint32(tc.pages), 2088)}
		var sink bytes.Buffer
		br := bufio.NewReaderSize(bytes.NewReader(append(append([]byte(nil), body...), fin...)), 64<<10)
		end := copyNative(&sink, br, 9, ep, rd)
		if end.err != nil {
			t.Fatalf("%+v: %v", tc, end.err)
		}
		wantEnd := uint8(1)
		if tc.stop >= 0 {
			wantEnd = 2
		}
		if end.end != wantEnd || !bytes.Equal(sink.Bytes(), body) {
			t.Fatalf("%+v: end %d, %d of %d bytes", tc, end.end, sink.Len(), len(body))
		}
		next, err := readFrame(br)
		if err != nil || next.kind != kindFIN {
			t.Fatalf("%+v: FIN not next: %v", tc, err)
		}
	}
}

func TestOperandEncoding(t *testing.T) {
	src := &source{size: 2072, crc: 0xdeadbeef}
	b, err := encodeOperands("u32 N u32 BCRC", []string{"0x20000", "7"}, src)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 2, 0, 0x18, 0x08, 0, 0, 7, 0, 0, 0, 0xef, 0xbe, 0xad, 0xde}
	if !bytes.Equal(b, want) {
		t.Fatalf("got %x want %x", b, want)
	}
	if b, err = encodeOperands("u8 [u32 u32] name", []string{"0", "dump.bin"}, nil); err != nil || len(b) != 1+8 {
		t.Fatalf("%x %v", b, err)
	}
	if b, err = encodeOperands("u8 [u32 u32] name", []string{"1", "0", "4096", "dump.bin"}, nil); err != nil || len(b) != 1+8+8 {
		t.Fatalf("%x %v", b, err)
	}
	if _, err = encodeOperands("u32 [u32 u32 u32 u32]", []string{"1", "2", "3"}, nil); err == nil {
		t.Fatal("partial optional group accepted")
	}
	if _, err = encodeOperands("name", []string{"a\x00b"}, nil); err == nil {
		t.Fatal("NUL in name accepted")
	}
	// The longest product request: 12 + 4 + 32 + 255 = 303 bytes.
	up := &source{size: 192}
	b, err = encodeOperands("N SHA name", []string{strings.Repeat("é", 127) + "x"}, up)
	if err != nil || eLen+len(b) != maxTxPay {
		t.Fatalf("%d %v", eLen+len(b), err)
	}
	r, err := encodeRaw([]string{"u8:1", "u32:0x10", "hex:abcd", "str:hi"}, nil)
	if err != nil || hex.EncodeToString(r) != "0110000000abcd6869" {
		t.Fatalf("%x %v", r, err)
	}
}

func TestParseCommand(t *testing.T) {
	c, err := parseCommand([]string{"pull", "A.BIN", "--out", "-"})
	if err != nil || c.opcode != 0x24 || c.out != "-" || c.pos[0] != "A.BIN" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := parseCommand([]string{"pull", "A.BIN"}); err == nil {
		t.Fatal("pull without --out accepted")
	}
	if _, err := parseCommand([]string{"info", "--out", "x"}); err == nil {
		t.Fatal("--out on info accepted")
	}
	c, err = parseCommand([]string{"revert", "ls"})
	if err != nil || c.kind != ckStatus || c.view != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := parseCommand([]string{"install", "P.ZPLUGIN", "--confirm-hash", "0xCBF43926"}); err == nil {
		t.Fatal("--confirm-hash on install accepted")
	}
	if _, _, err := parseArgv([]string{"status", "+", "+", "info"}); err == nil {
		t.Fatal("empty batch command accepted")
	}
	_, cmds, err := parseArgv([]string{"--idle-timeout", "30", "info", "+", "list"})
	if err != nil || len(cmds) != 2 {
		t.Fatal(err)
	}
}

func TestCardAndPatchCommands(t *testing.T) {
	for _, tc := range []struct {
		args string
		op   byte
		ro   bool
		body []byte
	}{
		{"shutdown", 0x28, false, []byte{1}},
		{"poweroff", 0x28, false, []byte{1}},
		{"activate IMG-X.BIN", 0x29, false, []byte("IMG-X.BIN")},
		{"card-activate IMG-X.BIN", 0x29, false, []byte("IMG-X.BIN")},
		{"history", 0x18, true, nil},
		{"history purge", 0x18, false, []byte{1}},
		{"history clear", 0x18, false, []byte{1}},
		{"plugin-history", 0x18, true, nil},
		{"plugin-status", 0x18, true, nil},
		{"list", 0x12, true, nil},
		{"plugin-list", 0x12, true, nil},
		{"revert", 0x16, false, nil},
		{"revert ls", opSTATUS, true, []byte{1}},
		{"revert status", opSTATUS, true, []byte{0}},
	} {
		t.Run(tc.args, func(t *testing.T) {
			c, err := parseCommand(strings.Fields(tc.args))
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, &config{}, nil); f != nil || c.opcode != tc.op || c.readOnly != tc.ro ||
				!bytes.Equal(c.operands, tc.body) || c.stream != 0 || c.stage != nil {
				t.Fatalf("command=%+v prepare=%+v", c, f)
			}
		})
	}
	for _, args := range []string{"shutdown now", "poweroff now", "reboot", "activate", "activate A B", "history 2", "history purge extra", "history --confirm-hash 1234", "plugin-status --ep0", "revert 2"} {
		c, err := parseCommand(strings.Fields(args))
		if err == nil && prepare(c, &config{}, nil) == nil {
			t.Errorf("accepted %q", args)
		}
	}
	c, err := parseCommand([]string{"history"})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{hello: &helloInfo{}}
	if r := s.execute(c); r.Sent || r.Error != "not_advertised" || r.Result != "NOT_SENT" {
		t.Fatalf("history on firmware without 0x18: %+v", r)
	}
}

func TestPatchListAndHistoryText(t *testing.T) {
	for _, tc := range []struct {
		op    string
		parts []string
	}{
		{"list", []string{"FILE name=\"OLD.SPT\" bytes=192\r\n", "FILE name=\"A.dec\" bytes=256 kind=", "image\r\n"}},
		{"history", []string{"first diagnostic record\r\nsecond", " diagnostic record\r\n"}},
	} {
		c, err := parseCommand([]string{tc.op})
		if err != nil {
			t.Fatal(err)
		}
		s := &session{ep: epoch{gen: 7, nonce: testNonce}}
		st := &reqState{fg: 1, c: c, r: newResult(c)}
		for _, part := range tc.parts {
			s.onEvent(st, rxEvent{f: frame{kind: kindTEXT, id: st.fg, payload: append(s.ep.put(nil), part...)}}, nil)
		}
		fin := make([]byte, 12)
		fin[0] = c.opcode
		s.onEvent(st, rxEvent{f: frame{kind: kindFIN, id: st.fg, payload: append(s.ep.put(nil), fin...)}}, nil)
		r := s.conclude(st)
		if !st.finished || r.Exit != exitOK || r.Text == nil || *r.Text != strings.Join(tc.parts, "") || r.Stream != nil {
			t.Errorf("%s text result: %+v", tc.op, r)
		}
	}
}
