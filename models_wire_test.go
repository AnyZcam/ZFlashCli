//go:build darwin || windows || (linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildHelloOKBody(dev, text, policy uint8, ops [32]byte, model, build string) []byte {
	b := []byte{1, dev, text, policy, 0x2f, 0x01, 0x0c, 0x04} // maxRx=303, maxTx=1036
	b = append(b, ops[:]...)
	b = append(b, uint8(len(model)), uint8(len(build)))
	b = append(b, model...)
	b = append(b, build...)
	return b
}

// TestHelloDualModelHandshake exercises live awaitHello() + `sapp hello` over
// a serial pair for Z8, M2 (Z8 publish alias), ZR, M1 (ZR publish alias), and
// an unknown model string.
func TestHelloDualModelHandshake(t *testing.T) {
	cases := []struct {
		reported      string
		wantCanonical string
		wantNORUnit   uint32
		wantNORUnits  uint32
		wantBaseUnit  uint32
	}{
		{"Z8", "Z8", 65536, 2048, 22},
		{"M2", "Z8", 65536, 2048, 22},
		{"ZR", "ZR", 131072, 1024, 11},
		{"M1", "ZR", 131072, 1024, 11},
		{"Z6III", "Z6III", 131072, 1024, 11},
		{"M3", "Z6III", 131072, 1024, 11},
		{"Zf", "Zf", 65536, 2048, 22},
		{"M4", "Zf", 65536, 2048, 22},
		{"Z5II", "Z5II", 65536, 2048, 22},
		{"M5", "Z5II", 65536, 2048, 22},
		{"CUSTOM", "", 0, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.reported, func(t *testing.T) {
			tty, peer := testPortPair(t)
			s := &session{
				cfg: &config{connectTimeout: 2 * time.Second, idleTimeout: 2 * time.Second},
				out: &output{stdout: io.Discard, stderr: io.Discard},
				tty: tty,
				br:  bufio.NewReaderSize(tty, 64<<10),
			}
			nonce := uint64(0x1122334455667788)
			ep := epoch{gen: 3, nonce: nonce}
			var ops [32]byte
			ops[0] = 0x1e
			ops[2] = 0xff
			ops[3] = 0x01

			reply := deviceFrame(kindFIN, finOK, 0, ep, buildHelloOKBody(0, 0, 1, ops, tc.reported, "ZFlashCore 0.2.0"))
			if _, err := peer.Write(reply); err != nil {
				t.Fatal(err)
			}
			ok, f, bad := s.awaitHello(nonce, time.Now().Add(2*time.Second))
			if !ok || f != nil || bad != "" {
				t.Fatalf("awaitHello(%s): ok=%v f=%+v bad=%q", tc.reported, ok, f, bad)
			}
			if tc.wantCanonical == "" {
				if s.model != nil {
					t.Fatalf("unknown model %q unexpectedly resolved to %+v", tc.reported, s.model)
				}
			} else if s.model == nil || s.model.Name != tc.wantCanonical || s.model.NORUnitBytes != tc.wantNORUnit {
				t.Fatalf("awaitHello(%s): resolved %+v, want %s/%d", tc.reported, s.model, tc.wantCanonical, tc.wantNORUnit)
			}

			c, err := parseCommand([]string{"hello"})
			if err != nil {
				t.Fatal(err)
			}
			r := s.run(c)
			if r.Exit != exitOK || r.Data["model"] != tc.reported {
				t.Fatalf("hello result: %+v", r)
			}
			prof, hasProf := r.Data["profile"].(map[string]any)
			if tc.wantCanonical == "" {
				if hasProf {
					t.Fatalf("unknown model emitted profile: %+v", prof)
				}
				return
			}
			if !hasProf || prof["canonical"] != tc.wantCanonical ||
				prof["nor_unit_bytes"] != tc.wantNORUnit ||
				prof["nor_units"] != tc.wantNORUnits ||
				prof["nor_eg_base_unit"] != tc.wantBaseUnit {
				t.Fatalf("hello profile mismatch for %s: %+v", tc.reported, prof)
			}
		})
	}
}

// TestZ8NorPush64KiBWireReplay exercises a full 64 KiB Z8 NOR Unit-0 push over
// the framed H2D pipe with model="Z8", verifying unchanged wire framing, exact
// 65,536-byte transfer, and BCRC/FIN verification.
func TestZ8NorPush64KiBWireReplay(t *testing.T) {
	z8 := lookupModel("Z8")
	unitBytes := make([]byte, z8.NORUnitBytes) // 65536 B
	for i := range unitBytes {
		unitBytes[i] = byte((i*31 + 7) & 0xff)
	}
	bodyCRC := crc32.ChecksumIEEE(unitBytes)
	liveUnit0CRC := uint32(0xd7d6e8c3) // real Z8 stock Unit 0 CRC-32

	path := filepath.Join(t.TempDir(), "z8-unit0-64k.bin")
	if err := os.WriteFile(path, unitBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 21, nonce: testNonce}
	var ops [32]byte
	ops[0x3a/8] |= 1 << (0x3a % 8) // nor-push
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Z8", Build: "z8-dev"},
		model:  z8,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	c, err := parseCommand([]string{"nor-push", "0x0", "0xd7d6e8c3", "--in", path})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(c, s.cfg, nil); f != nil {
		t.Fatal(f)
	}

	wantOps := make([]byte, 0, 16)
	wantOps = le.AppendUint32(wantOps, 0)
	wantOps = le.AppendUint32(wantOps, z8.NORUnitBytes)
	wantOps = le.AppendUint32(wantOps, liveUnit0CRC)
	wantOps = le.AppendUint32(wantOps, bodyCRC)
	wantReq := encodeFrame(kindREQ, 0x3a, 1, append(ep.put(nil), wantOps...))

	resCh := make(chan *result, 1)
	go func() { resCh <- s.run(c) }()

	// Verify exact REQ frame on the wire.
	gotReq := make([]byte, len(wantReq))
	if _, err := io.ReadFull(peer, gotReq); err != nil || !bytes.Equal(gotReq, wantReq) {
		t.Fatalf("nor-push REQ mismatch: err=%v got=%x want=%x", err, gotReq, wantReq)
	}
	// Device announces H2D raw stream of 65,536 bytes.
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, 7)
	ready = le.AppendUint64(ready, uint64(z8.NORUnitBytes))
	if _, err := peer.Write(deviceFrame(kindRESP, respREADY, 1, ep, ready)); err != nil {
		t.Fatal(err)
	}
	// Read all 65,536 body bytes from host.
	gotBody := make([]byte, z8.NORUnitBytes)
	if _, err := io.ReadFull(peer, gotBody); err != nil || !bytes.Equal(gotBody, unitBytes) {
		t.Fatalf("nor-push 64 KiB body mismatch: err=%v", err)
	}
	// Device finishes with stream tail + body CRC-32.
	tail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(z8.NORUnitBytes))
	tail = le.AppendUint32(tail, z8.NORUnitBytes)
	tail = le.AppendUint32(tail, z8.NORUnitBytes)
	tail = append(tail, make([]byte, 8)...)
	tail = le.AppendUint32(tail, bodyCRC)
	finBody := append(le.AppendUint32([]byte{0x3a, 7, 0, 0, 0, 0, 0, 0}, 7), tail...)
	if _, err := peer.Write(deviceFrame(kindFIN, finOK, 1, ep, finBody)); err != nil {
		t.Fatal(err)
	}

	select {
	case r := <-resCh:
		if r.Exit != exitOK || r.Stream == nil || r.Stream.Bytes != int64(z8.NORUnitBytes) || r.Stream.CRC32 != hex32(bodyCRC) {
			t.Fatalf("Z8 nor-push result: %+v", r)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Z8 nor-push timed out")
	}
}

// TestZ8PluginAndFlashLifecycleWireReplay exercises the full Z8 production
// command path (install --upload -> history -> revert -> flash --check both ->
// flash verify) on a single Z8 session with model="Z8".
func TestZ8PluginAndFlashLifecycleWireReplay(t *testing.T) {
	z8 := lookupModel("Z8")
	pluginBytes := append([]byte("ZPLUGIN\x00"), bytes.Repeat([]byte{0x5a, 0xa5}, 256)...)
	pluginSHA := sha256.Sum256(pluginBytes)
	pluginPath := filepath.Join(t.TempDir(), "z8-c311.zplugin")
	if err := os.WriteFile(pluginPath, pluginBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 33, nonce: testNonce}
	var ops [32]byte
	for _, op := range []uint8{0x13, 0x14, 0x15, 0x16, 0x17, 0x18} {
		ops[op/8] |= 1 << (op % 8)
	}
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 0, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Z8", Build: "ZFlashCore 0.2.0 (Z8)"},
		model:  z8,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	id := uint16(1)
	expect := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("wire mismatch at id=%d: err=%v got=%x want=%x", id, err, got, want)
		}
	}
	send := func(kind, code byte, body []byte) {
		t.Helper()
		if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(op, code byte, tail []byte) {
		common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, uint32(id))
		send(kindFIN, code, append(common, tail...))
		id++
	}

	// 1) Staged Z8 zplugin install --upload (ID 1 upload + ID 2 install).
	cInst, err := parseCommand([]string{"install", "--upload", "--in", pluginPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cInst, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	resCh := make(chan *result, 1)
	go func() { resCh <- s.run(cInst) }()

	upBody := le.AppendUint32(nil, uint32(len(pluginBytes)))
	upBody = append(upBody, pluginSHA[:]...)
	upBody = append(upBody, "z8-c311.zplugin"...)
	expect(encodeFrame(kindREQ, 0x13, id, append(ep.put(nil), upBody...)))
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(pluginBytes))))
	expect(pluginBytes)
	upTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = append(upTail, make([]byte, 8)...)
	upTail = append(upTail, pluginSHA[:]...)
	upTail = append(upTail, "Z8-C311.ZPLUGIN"...)
	fin(0x13, finOK, upTail)

	expect(encodeFrame(kindREQ, 0x15, id, append(ep.put(nil), []byte("Z8-C311.ZPLUGIN")...)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z8\" firmware=0003000b members=00000001\r\nDONE PLUGIN active\r\n"))
	fin(0x15, finOK, nil)

	if r := <-resCh; r.Exit != exitOK || r.Staging == nil || r.Staging.Exit != exitOK || r.Text == nil {
		t.Fatalf("Z8 staged install failed: %+v", r)
	}

	// 2) Z8 history (ID 3) + revert (ID 4).
	for _, tc := range []struct {
		args []string
		op   byte
		text string
	}{
		{[]string{"history"}, 0x18, "HISTORY state=present name=\"Z8-C311.ZPLUGIN\" vendor=\"Nikon\" model=\"Z8\" firmware=0003000b format=00000006 members=00000001 entry_count=00000004 phase=ACTIVE last_tag=00000001/00000003 pending_tag=none revertable=yes\r\n"},
		{[]string{"revert"}, 0x16, "PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z8\" firmware=0003000b members=00000001\r\nDONE PLUGIN REVERT stock\r\n"},
	} {
		c, err := parseCommand(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		prepare(c, s.cfg, nil)
		go func() { resCh <- s.run(c) }()
		expect(encodeFrame(kindREQ, tc.op, id, ep.put(nil)))
		send(kindTEXT, 0, []byte(tc.text))
		fin(tc.op, finOK, nil)
		if r := <-resCh; r.Exit != exitOK || r.Text == nil || *r.Text != tc.text {
			t.Fatalf("Z8 %v failed: %+v", tc.args, r)
		}
	}

	// 3) Z8 flash --check both (ID 5) and flash verify (ID 6).
	cCheck, err := parseCommand([]string{"flash", "--check", "both", "eg2070_0311i0.bi", "li2070_0311i0.bi"})
	if err != nil {
		t.Fatal(err)
	}
	prepare(cCheck, s.cfg, nil)
	go func() { resCh <- s.run(cCheck) }()
	wantCheck := append([]byte{9, 16}, "eg2070_0311i0.bili2070_0311i0.bi"...)
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), wantCheck...)))
	send(kindTEXT, 0, []byte("check eg2070_0311i0.bi valid form=member bytes=81807709 units=1249 trailer=ok crc32=12345678\r\ncheck li2070_0311i0.bi valid form=member bytes=15822848 units=7726 trailer=ok crc32=87654321\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || !cCheck.readOnly {
		t.Fatalf("Z8 flash --check both failed: %+v", r)
	}

	cVer, err := parseCommand([]string{"flash", "verify", "Z_8_0311.DEC"})
	if err != nil {
		t.Fatal(err)
	}
	prepare(cVer, s.cfg, nil)
	go func() { resCh <- s.run(cVer) }()
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), append([]byte{1}, "Z_8_0311.DEC"...)...)))
	send(kindTEXT, 0, []byte("PLAN LI li2070_0311i0.bi file_offset=208 bytes=15822848 crc16=abcd\r\nPLAN EG eg2070_0311i0.bi file_offset=15823058 bytes=81807709 crc16=1234\r\nDONE FLASH VERIFY members=2 aggregate_crc16=9999 stock_digest=unchecked eligibility=unchecked\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z8 flash verify failed: %+v", r)
	}
}

// TestZ6IIINorPushAndPluginLifecycleWireReplay exercises Z6III 128 KiB NOR
// unit push and the full production command path (install --upload -> history
// -> revert -> flash --check both -> flash verify) on a Z6III session.
func TestZ6IIINorPushAndPluginLifecycleWireReplay(t *testing.T) {
	z6 := lookupModel("Z6III")
	unitBytes := make([]byte, z6.NORUnitBytes) // 131072 B
	for i := range unitBytes {
		unitBytes[i] = byte((i*29 + 13) & 0xff)
	}
	bodyCRC := crc32.ChecksumIEEE(unitBytes)
	liveUnit0CRC := uint32(0x176ff927) // real Z6III Candidate-1 Unit 0 CRC-32

	unitPath := filepath.Join(t.TempDir(), "z6iii-unit0-128k.bin")
	if err := os.WriteFile(unitPath, unitBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pluginBytes := append([]byte("ZPLUGIN\x00"), bytes.Repeat([]byte{0x63, 0x36}, 256)...)
	pluginSHA := sha256.Sum256(pluginBytes)
	pluginPath := filepath.Join(t.TempDir(), "z6iii-c200.zplugin")
	if err := os.WriteFile(pluginPath, pluginBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 44, nonce: testNonce}
	var ops [32]byte
	for _, op := range []uint8{0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x3a} {
		ops[op/8] |= 1 << (op % 8)
	}
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Z6III", Build: "ZFlashCore (Z6III)"},
		model:  z6,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	id := uint16(1)
	expect := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Z6III wire mismatch at id=%d: err=%v got=%x want=%x", id, err, got, want)
		}
	}
	send := func(kind, code byte, body []byte) {
		t.Helper()
		if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(op, code byte, tail []byte) {
		common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, uint32(id))
		send(kindFIN, code, append(common, tail...))
		id++
	}

	resCh := make(chan *result, 1)

	// 1) 128 KiB Z6III nor-push on Unit 0 (ID 1).
	cPush, err := parseCommand([]string{"nor-push", "0x0", "0x176ff927", "--in", unitPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cPush, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cPush) }()

	wantOps := make([]byte, 0, 16)
	wantOps = le.AppendUint32(wantOps, 0)
	wantOps = le.AppendUint32(wantOps, z6.NORUnitBytes)
	wantOps = le.AppendUint32(wantOps, liveUnit0CRC)
	wantOps = le.AppendUint32(wantOps, bodyCRC)
	expect(encodeFrame(kindREQ, 0x3a, id, append(ep.put(nil), wantOps...)))
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(z6.NORUnitBytes)))
	expect(unitBytes)
	pTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(z6.NORUnitBytes))
	pTail = le.AppendUint32(pTail, z6.NORUnitBytes)
	pTail = le.AppendUint32(pTail, z6.NORUnitBytes)
	pTail = append(pTail, make([]byte, 8)...)
	pTail = le.AppendUint32(pTail, bodyCRC)
	fin(0x3a, finOK, pTail)
	if r := <-resCh; r.Exit != exitOK || r.Stream == nil || r.Stream.Bytes != int64(z6.NORUnitBytes) || r.Stream.CRC32 != hex32(bodyCRC) {
		t.Fatalf("Z6III nor-push failed: %+v", r)
	}

	// 2) Staged Z6III zplugin install --upload (ID 2 upload + ID 3 install).
	cInst, err := parseCommand([]string{"install", "--upload", "--in", pluginPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cInst, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cInst) }()

	upBody := le.AppendUint32(nil, uint32(len(pluginBytes)))
	upBody = append(upBody, pluginSHA[:]...)
	upBody = append(upBody, "z6iii-c200.zplugin"...)
	expect(encodeFrame(kindREQ, 0x13, id, append(ep.put(nil), upBody...)))
	ready = le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(pluginBytes))))
	expect(pluginBytes)
	upTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = append(upTail, make([]byte, 8)...)
	upTail = append(upTail, pluginSHA[:]...)
	upTail = append(upTail, "Z6III-C200.ZPLUGIN"...)
	fin(0x13, finOK, upTail)

	expect(encodeFrame(kindREQ, 0x15, id, append(ep.put(nil), []byte("Z6III-C200.ZPLUGIN")...)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z6III\" firmware=00020000 members=00000001\r\nDONE PLUGIN active\r\n"))
	fin(0x15, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || r.Staging == nil || r.Staging.Exit != exitOK {
		t.Fatalf("Z6III staged install failed: %+v", r)
	}

	// 3) Z6III history (ID 4), revert (ID 5), flash --check both (ID 6), flash verify (ID 7).
	cHist, _ := parseCommand([]string{"history"})
	prepare(cHist, s.cfg, nil)
	go func() { resCh <- s.run(cHist) }()
	expect(encodeFrame(kindREQ, 0x18, id, ep.put(nil)))
	send(kindTEXT, 0, []byte("HISTORY state=present name=\"Z6III-C200.ZPLUGIN\" vendor=\"Nikon\" model=\"Z6III\" firmware=00020000 format=00000006 members=00000001 entry_count=00000002 phase=ACTIVE last_tag=00000001/00000001 pending_tag=none revertable=yes\r\n"))
	fin(0x18, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z6III history failed: %+v", r)
	}

	cRev, _ := parseCommand([]string{"revert"})
	prepare(cRev, s.cfg, nil)
	go func() { resCh <- s.run(cRev) }()
	expect(encodeFrame(kindREQ, 0x16, id, ep.put(nil)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z6III\" firmware=00020000 members=00000001\r\nDONE PLUGIN REVERT stock\r\n"))
	fin(0x16, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z6III revert failed: %+v", r)
	}

	cCheck, _ := parseCommand([]string{"flash", "--check", "both", "eg2010_0200i1.bi", "li2010_0201i0.bi"})
	prepare(cCheck, s.cfg, nil)
	go func() { resCh <- s.run(cCheck) }()
	wantCheck := append([]byte{9, 16}, "eg2010_0200i1.bili2010_0201i0.bi"...)
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), wantCheck...)))
	send(kindTEXT, 0, []byte("check eg2010_0200i1.bi valid form=member bytes=88830365 units=678 trailer=ok crc32=904ed9e1\r\ncheck li2010_0201i0.bi valid form=member bytes=27389952 units=13374 trailer=ok crc32=bd66028e\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || !cCheck.readOnly {
		t.Fatalf("Z6III flash --check both failed: %+v", r)
	}

	cVer, _ := parseCommand([]string{"flash", "verify", "Z6_3_0200.DEC"})
	prepare(cVer, s.cfg, nil)
	go func() { resCh <- s.run(cVer) }()
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), append([]byte{1}, "Z6_3_0200.DEC"...)...)))
	send(kindTEXT, 0, []byte("PLAN LI li2010_0201i0.bi file_offset=816 bytes=27389952 crc16=abcd\r\nPLAN EG eg2010_0200i1.bi file_offset=27390770 bytes=88830365 crc16=1234\r\nDONE FLASH VERIFY members=2 aggregate_crc16=9999 stock_digest=unchecked eligibility=unchecked\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z6III flash verify failed: %+v", r)
	}
}

// TestZfNorPushAndPluginLifecycleWireReplay exercises Zf 64 KiB NOR unit push
// and the full production command path (install --upload -> history -> revert
// -> flash --check both -> flash verify) on a Zf session.
func TestZfNorPushAndPluginLifecycleWireReplay(t *testing.T) {
	zf := lookupModel("Zf")
	unitBytes := make([]byte, zf.NORUnitBytes) // 65536 B
	for i := range unitBytes {
		unitBytes[i] = byte((i*37 + 19) & 0xff)
	}
	bodyCRC := crc32.ChecksumIEEE(unitBytes)
	liveUnit0CRC := uint32(0xecab3dd7) // real Zf C3.01 stock Unit 0 CRC-32

	unitPath := filepath.Join(t.TempDir(), "zf-unit0-64k.bin")
	if err := os.WriteFile(unitPath, unitBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pluginBytes := append([]byte("ZPLUGIN\x00"), bytes.Repeat([]byte{0x4f, 0xf4}, 256)...)
	pluginSHA := sha256.Sum256(pluginBytes)
	pluginPath := filepath.Join(t.TempDir(), "zf-c301.zplugin")
	if err := os.WriteFile(pluginPath, pluginBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 55, nonce: testNonce}
	var ops [32]byte
	for _, op := range []uint8{0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x3a} {
		ops[op/8] |= 1 << (op % 8)
	}
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Zf", Build: "ZFlashCore (Zf)"},
		model:  zf,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	id := uint16(1)
	expect := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Zf wire mismatch at id=%d: err=%v got=%x want=%x", id, err, got, want)
		}
	}
	send := func(kind, code byte, body []byte) {
		t.Helper()
		if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(op, code byte, tail []byte) {
		common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, uint32(id))
		send(kindFIN, code, append(common, tail...))
		id++
	}

	resCh := make(chan *result, 1)

	// 1) 64 KiB Zf nor-push on Unit 0 (ID 1).
	cPush, err := parseCommand([]string{"nor-push", "0x0", "0xecab3dd7", "--in", unitPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cPush, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cPush) }()

	wantOps := make([]byte, 0, 16)
	wantOps = le.AppendUint32(wantOps, 0)
	wantOps = le.AppendUint32(wantOps, zf.NORUnitBytes)
	wantOps = le.AppendUint32(wantOps, liveUnit0CRC)
	wantOps = le.AppendUint32(wantOps, bodyCRC)
	expect(encodeFrame(kindREQ, 0x3a, id, append(ep.put(nil), wantOps...)))
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(zf.NORUnitBytes)))
	expect(unitBytes)
	pTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(zf.NORUnitBytes))
	pTail = le.AppendUint32(pTail, zf.NORUnitBytes)
	pTail = le.AppendUint32(pTail, zf.NORUnitBytes)
	pTail = append(pTail, make([]byte, 8)...)
	pTail = le.AppendUint32(pTail, bodyCRC)
	fin(0x3a, finOK, pTail)
	if r := <-resCh; r.Exit != exitOK || r.Stream == nil || r.Stream.Bytes != int64(zf.NORUnitBytes) || r.Stream.CRC32 != hex32(bodyCRC) {
		t.Fatalf("Zf nor-push failed: %+v", r)
	}

	// 2) Staged Zf zplugin install --upload (ID 2 upload + ID 3 install).
	cInst, err := parseCommand([]string{"install", "--upload", "--in", pluginPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cInst, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cInst) }()

	upBody := le.AppendUint32(nil, uint32(len(pluginBytes)))
	upBody = append(upBody, pluginSHA[:]...)
	upBody = append(upBody, "zf-c301.zplugin"...)
	expect(encodeFrame(kindREQ, 0x13, id, append(ep.put(nil), upBody...)))
	ready = le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(pluginBytes))))
	expect(pluginBytes)
	upTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = append(upTail, make([]byte, 8)...)
	upTail = append(upTail, pluginSHA[:]...)
	upTail = append(upTail, "ZF-C301.ZPLUGIN"...)
	fin(0x13, finOK, upTail)

	expect(encodeFrame(kindREQ, 0x15, id, append(ep.put(nil), []byte("ZF-C301.ZPLUGIN")...)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Zf\" firmware=00030001 members=00000001\r\nDONE PLUGIN active\r\n"))
	fin(0x15, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || r.Staging == nil || r.Staging.Exit != exitOK {
		t.Fatalf("Zf staged install failed: %+v", r)
	}

	// 3) Zf flash --check both (ID 4) and flash verify (ID 5).
	cCheck, _ := parseCommand([]string{"flash", "--check", "both", "eg2110_030100.bi", "li2110_030100.bi"})
	prepare(cCheck, s.cfg, nil)
	go func() { resCh <- s.run(cCheck) }()
	wantCheck := append([]byte{9, 16}, "eg2110_030100.bili2110_030100.bi"...)
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), wantCheck...)))
	send(kindTEXT, 0, []byte("check eg2110_030100.bi valid form=member bytes=79144341 units=1208 trailer=ok crc32=11223344\r\ncheck li2110_030100.bi valid form=member bytes=27254784 units=13308 trailer=ok crc32=55667788\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || !cCheck.readOnly {
		t.Fatalf("Zf flash --check both failed: %+v", r)
	}

	cVer, _ := parseCommand([]string{"flash", "verify", "Z_F_0301.DEC"})
	prepare(cVer, s.cfg, nil)
	go func() { resCh <- s.run(cVer) }()
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), append([]byte{1}, "Z_F_0301.DEC"...)...)))
	send(kindTEXT, 0, []byte("PLAN LI li2110_030100.bi file_offset=816 bytes=27254784 crc16=84da\r\nPLAN EG eg2110_030100.bi file_offset=27255602 bytes=79144341 crc16=1234\r\nDONE FLASH VERIFY members=5 aggregate_crc16=a804 stock_digest=unchecked eligibility=unchecked\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Zf flash verify failed: %+v", r)
	}
}

// TestZ5IINorPushAndPluginLifecycleWireReplay exercises Z5II 64 KiB NOR unit push
// and the full production command path (install --upload -> flash --check both ->
// flash verify) on a Z5II session.
func TestZ5IINorPushAndPluginLifecycleWireReplay(t *testing.T) {
	z5ii := lookupModel("Z5II")
	unitBytes := make([]byte, z5ii.NORUnitBytes) // 65536 B
	for i := range unitBytes {
		unitBytes[i] = byte((i*41 + 7) & 0xff)
	}
	bodyCRC := crc32.ChecksumIEEE(unitBytes)
	liveUnit0CRC := uint32(0xba12d494) // real Z5II C1.10 stock Unit 0 CRC-32

	unitPath := filepath.Join(t.TempDir(), "z5ii-unit0-64k.bin")
	if err := os.WriteFile(unitPath, unitBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pluginBytes := append([]byte("ZPLUGIN\x00"), bytes.Repeat([]byte{0x5a, 0xa5}, 256)...)
	pluginSHA := sha256.Sum256(pluginBytes)
	pluginPath := filepath.Join(t.TempDir(), "z5ii-c110.zplugin")
	if err := os.WriteFile(pluginPath, pluginBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 56, nonce: testNonce}
	var ops [32]byte
	for _, op := range []uint8{0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x3a} {
		ops[op/8] |= 1 << (op % 8)
	}
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Z5II", Build: "ZFlashCore (Z5II)"},
		model:  z5ii,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	id := uint16(1)
	expect := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Z5II wire mismatch at id=%d: err=%v got=%x want=%x", id, err, got, want)
		}
	}
	send := func(kind, code byte, body []byte) {
		t.Helper()
		if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(op, code byte, tail []byte) {
		common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, uint32(id))
		send(kindFIN, code, append(common, tail...))
		id++
	}

	resCh := make(chan *result, 1)

	// 1) 64 KiB Z5II nor-push on Unit 0 (ID 1).
	cPush, err := parseCommand([]string{"nor-push", "0x0", "0xba12d494", "--in", unitPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cPush, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cPush) }()

	wantOps := make([]byte, 0, 16)
	wantOps = le.AppendUint32(wantOps, 0)
	wantOps = le.AppendUint32(wantOps, z5ii.NORUnitBytes)
	wantOps = le.AppendUint32(wantOps, liveUnit0CRC)
	wantOps = le.AppendUint32(wantOps, bodyCRC)
	expect(encodeFrame(kindREQ, 0x3a, id, append(ep.put(nil), wantOps...)))
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(z5ii.NORUnitBytes)))
	expect(unitBytes)
	pTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(z5ii.NORUnitBytes))
	pTail = le.AppendUint32(pTail, z5ii.NORUnitBytes)
	pTail = le.AppendUint32(pTail, z5ii.NORUnitBytes)
	pTail = append(pTail, make([]byte, 8)...)
	pTail = le.AppendUint32(pTail, bodyCRC)
	fin(0x3a, finOK, pTail)
	if r := <-resCh; r.Exit != exitOK || r.Stream == nil || r.Stream.Bytes != int64(z5ii.NORUnitBytes) || r.Stream.CRC32 != hex32(bodyCRC) {
		t.Fatalf("Z5II nor-push failed: %+v", r)
	}

	// 2) Staged Z5II zplugin install --upload (ID 2 upload + ID 3 install).
	cInst, err := parseCommand([]string{"install", "--upload", "--in", pluginPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cInst, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cInst) }()

	upBody := le.AppendUint32(nil, uint32(len(pluginBytes)))
	upBody = append(upBody, pluginSHA[:]...)
	upBody = append(upBody, "z5ii-c110.zplugin"...)
	expect(encodeFrame(kindREQ, 0x13, id, append(ep.put(nil), upBody...)))
	ready = le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(pluginBytes))))
	expect(pluginBytes)
	upTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = append(upTail, make([]byte, 8)...)
	upTail = append(upTail, pluginSHA[:]...)
	upTail = append(upTail, "Z5II-C110.ZPLUGIN"...)
	fin(0x13, finOK, upTail)

	expect(encodeFrame(kindREQ, 0x15, id, append(ep.put(nil), []byte("Z5II-C110.ZPLUGIN")...)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z5II\" firmware=0001000a members=00000001\r\nDONE PLUGIN active\r\n"))
	fin(0x15, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || r.Staging == nil || r.Staging.Exit != exitOK {
		t.Fatalf("Z5II staged install failed: %+v", r)
	}

	// 3) Z5II flash --check both (ID 4) and flash verify (ID 5).
	cCheck, _ := parseCommand([]string{"flash", "--check", "both", "eg2270_011000.bi", "li2270_011000.bi"})
	prepare(cCheck, s.cfg, nil)
	go func() { resCh <- s.run(cCheck) }()
	wantCheck := append([]byte{9, 16}, "eg2270_011000.bili2270_011000.bi"...)
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), wantCheck...)))
	send(kindTEXT, 0, []byte("check eg2270_011000.bi valid form=member bytes=80050549 units=1222 trailer=ok crc32=11223344\r\ncheck li2270_011000.bi valid form=member bytes=27379712 units=13369 trailer=ok crc32=55667788\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || !cCheck.readOnly {
		t.Fatalf("Z5II flash --check both failed: %+v", r)
	}

	cVer, _ := parseCommand([]string{"flash", "verify", "Z5_2_0110.DEC"})
	prepare(cVer, s.cfg, nil)
	go func() { resCh <- s.run(cVer) }()
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), append([]byte{1}, "Z5_2_0110.DEC"...)...)))
	send(kindTEXT, 0, []byte("PLAN LI li2270_011000.bi file_offset=81229395 bytes=27379712 crc16=64de\r\nPLAN EG eg2270_011000.bi file_offset=581844 bytes=80050549 crc16=37ab\r\nDONE FLASH VERIFY members=5 aggregate_crc16=ff5c stock_digest=unchecked eligibility=unchecked\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z5II flash verify failed: %+v", r)
	}
}

// TestZ9NorPushAndPluginLifecycleWireReplay exercises Z9 128 KiB NOR unit push
// and the full production command path (install --upload -> flash --check both ->
// flash verify with 6 members including _gst00_0017.bin) on a Z9 session.
func TestZ9NorPushAndPluginLifecycleWireReplay(t *testing.T) {
	z9 := lookupModel("Z9")
	unitBytes := make([]byte, z9.NORUnitBytes) // 131072 B
	for i := range unitBytes {
		unitBytes[i] = byte((i*43 + 11) & 0xff)
	}
	bodyCRC := crc32.ChecksumIEEE(unitBytes)
	liveUnit0CRC := uint32(0xdf074a08) // real Z9 C5.30 stock Unit 0 64 KiB CRC-32

	unitPath := filepath.Join(t.TempDir(), "z9-unit0-64k.bin")
	if err := os.WriteFile(unitPath, unitBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pluginBytes := append([]byte("ZPLUGIN\x00"), bytes.Repeat([]byte{0x9a, 0xa9}, 256)...)
	pluginSHA := sha256.Sum256(pluginBytes)
	pluginPath := filepath.Join(t.TempDir(), "z9-c530.zplugin")
	if err := os.WriteFile(pluginPath, pluginBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tty, peer := testPortPair(t)
	ep := epoch{gen: 57, nonce: testNonce}
	var ops [32]byte
	for _, op := range []uint8{0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x3a} {
		ops[op/8] |= 1 << (op % 8)
	}
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, Dev: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "Z9", Build: "ZFlashCore (Z9)"},
		model:  z9,
		nextID: 1,
		rx:     make(chan rxEvent, 16),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)

	id := uint16(1)
	expect := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Z9 wire mismatch at id=%d: err=%v got=%x want=%x", id, err, got, want)
		}
	}
	send := func(kind, code byte, body []byte) {
		t.Helper()
		if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
			t.Fatal(err)
		}
	}
	fin := func(op, code byte, tail []byte) {
		common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, uint32(id))
		send(kindFIN, code, append(common, tail...))
		id++
	}

	resCh := make(chan *result, 1)

	// 1) 64 KiB Z9 nor-push on Unit 0 (ID 1).
	cPush, err := parseCommand([]string{"nor-push", "0x0", "0xdf074a08", "--in", unitPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cPush, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cPush) }()

	wantOps := make([]byte, 0, 16)
	wantOps = le.AppendUint32(wantOps, 0)
	wantOps = le.AppendUint32(wantOps, z9.NORUnitBytes)
	wantOps = le.AppendUint32(wantOps, liveUnit0CRC)
	wantOps = le.AppendUint32(wantOps, bodyCRC)
	expect(encodeFrame(kindREQ, 0x3a, id, append(ep.put(nil), wantOps...)))
	ready := le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(z9.NORUnitBytes)))
	expect(unitBytes)
	pTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(z9.NORUnitBytes))
	pTail = le.AppendUint32(pTail, z9.NORUnitBytes)
	pTail = le.AppendUint32(pTail, z9.NORUnitBytes)
	pTail = append(pTail, make([]byte, 8)...)
	pTail = le.AppendUint32(pTail, bodyCRC)
	fin(0x3a, finOK, pTail)
	if r := <-resCh; r.Exit != exitOK || r.Stream == nil || r.Stream.Bytes != int64(z9.NORUnitBytes) || r.Stream.CRC32 != hex32(bodyCRC) {
		t.Fatalf("Z9 nor-push failed: %+v", r)
	}

	// 2) Staged Z9 zplugin install --upload (ID 2 upload + ID 3 install).
	cInst, err := parseCommand([]string{"install", "--upload", "--in", pluginPath})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(cInst, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	go func() { resCh <- s.run(cInst) }()

	upBody := le.AppendUint32(nil, uint32(len(pluginBytes)))
	upBody = append(upBody, pluginSHA[:]...)
	upBody = append(upBody, "z9-c530.zplugin"...)
	expect(encodeFrame(kindREQ, 0x13, id, append(ep.put(nil), upBody...)))
	ready = le.AppendUint32([]byte{dirToDevice, fmtRaw, 0x01, 0}, uint32(id))
	send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(pluginBytes))))
	expect(pluginBytes)
	upTail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = le.AppendUint32(upTail, uint32(len(pluginBytes)))
	upTail = append(upTail, make([]byte, 8)...)
	upTail = append(upTail, pluginSHA[:]...)
	upTail = append(upTail, "Z9-C530.ZPLUGIN"...)
	fin(0x13, finOK, upTail)

	expect(encodeFrame(kindREQ, 0x15, id, append(ep.put(nil), []byte("Z9-C530.ZPLUGIN")...)))
	send(kindTEXT, 0, []byte("PLUGIN metadata=ok vendor=\"Nikon\" model=\"Z9\" firmware=0005001e members=00000001\r\nDONE PLUGIN active\r\n"))
	fin(0x15, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || r.Staging == nil || r.Staging.Exit != exitOK {
		t.Fatalf("Z9 staged install failed: %+v", r)
	}

	// 3) Z9 flash --check both (ID 4) and flash verify (ID 5).
	cCheck, _ := parseCommand([]string{"flash", "--check", "both", "eg1990_0530p0.bi", "li1990_0530p0.bi"})
	prepare(cCheck, s.cfg, nil)
	go func() { resCh <- s.run(cCheck) }()
	wantCheck := append([]byte{9, 16}, "eg1990_0530p0.bili1990_0530p0.bi"...)
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), wantCheck...)))
	send(kindTEXT, 0, []byte("check eg1990_0530p0.bi valid form=member bytes=81823629 units=625 trailer=ok crc32=4ab46a4e\r\ncheck li1990_0530p0.bi valid form=member bytes=17940480 units=8760 trailer=ok crc32=cb8824ab\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK || !cCheck.readOnly {
		t.Fatalf("Z9 flash --check both failed: %+v", r)
	}

	cVer, _ := parseCommand([]string{"flash", "verify", "Z_9_0530.DEC"})
	prepare(cVer, s.cfg, nil)
	go func() { resCh <- s.run(cVer) }()
	expect(encodeFrame(kindREQ, opFlash, id, append(ep.put(nil), append([]byte{1}, "Z_9_0530.DEC"...)...)))
	send(kindTEXT, 0, []byte("PLAN LI li1990_0530p0.bi file_offset=83906081 bytes=17940480 crc16=c8d6\r\nPLAN EG eg1990_0530p0.bi file_offset=581876 bytes=81823629 crc16=beb3\r\nPLAN GPS _gst00_0017.bin file_offset=83244171 bytes=661908 crc16=f95f\r\nDONE FLASH VERIFY members=6 aggregate_crc16=9a85 stock_digest=unchecked eligibility=unchecked\r\n"))
	fin(opFlash, finOK, nil)
	if r := <-resCh; r.Exit != exitOK {
		t.Fatalf("Z9 flash verify failed: %+v", r)
	}
}
