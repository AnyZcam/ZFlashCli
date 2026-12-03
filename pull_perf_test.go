package main

import "testing"

func TestPullPerfExtension(t *testing.T) {
	ext := make([]byte, 92)
	copy(ext, "PUL1")
	for i := 1; i <= 22; i++ {
		le.PutUint32(ext[4*i:], uint32(0x01000000+i))
	}
	device := map[string]any{"body_bytes": uint64(123)}
	recordPullPerf(device, nil)
	recordPullPerf(device, []byte("PUL2"))
	if len(device) != 1 {
		t.Fatal(device)
	}
	recordPullPerf(device, ext[:len(ext)-1])
	if device["perf_error"] == nil || device["perf_pull"] != nil {
		t.Fatal(device)
	}
	device = map[string]any{"body_bytes": uint64(123)}
	recordPullPerf(device, ext)
	p := device["perf_pull"].(map[string]uint32)
	if len(p) != 22 || p["tick_hz"] != 0x01000001 || p["card_usb_ticks"] != 0x01000005 ||
		p["slot_wait_ticks"] != 0x01000008 || p["dma_ticks"] != 0x0100000b ||
		p["retired_bytes"] != 0x01000015 || p["crc_hw"] != 0x01000016 || device["body_bytes"] != uint64(123) {
		t.Fatal(device)
	}
}

func TestCardPullFINWithAndWithoutCounters(t *testing.T) {
	const size, crc = 82437, 0x21b5abbf
	original := make([]byte, 36)
	original[0], original[1] = fmtRaw, 1
	le.PutUint64(original[8:], size)
	le.PutUint32(original[16:], size)
	le.PutUint32(original[20:], size)
	le.PutUint32(original[32:], crc)
	profiled := append(append([]byte{}, original...), make([]byte, 92)...)
	copy(profiled[36:], "PUL1")
	le.PutUint32(profiled[40:], 8000)
	le.PutUint32(profiled[36+21*4:], size)
	check := func(tail []byte, localCRC uint32) *result {
		st := reqState{c: &command{opcode: opCardPull}, r: &result{Stream: &streamResult{}},
			ready: &readyInfo{Format: fmtRaw, WireBytes: size}, pulled: &bodyEnd{n: size, crc: localCRC},
			fin: &finInfo{code: finOK}}
		new(session).checkStream(&st, tailRawCRC, tail)
		return st.r
	}
	legacy := check(original, crc)
	if legacy.Exit != exitOK || legacy.Stream.Device["perf_pull"] != nil {
		t.Fatal(legacy)
	}
	measured := check(profiled, crc)
	if measured.Exit != exitOK || measured.Stream.Device["perf_pull"].(map[string]uint32)["retired_bytes"] != size {
		t.Fatal(measured)
	}
	short := check(profiled[:80], crc)
	if short.Exit != exitOK || short.Stream.Device["perf_error"] == nil {
		t.Fatal(short)
	}
	bad := check(profiled, crc^1)
	if bad.Error != "verify_failed" || bad.Stream.Device["perf_pull"] != nil {
		t.Fatal(bad)
	}
}
