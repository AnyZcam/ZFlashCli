package main

import (
	"bufio"
	"encoding/hex"
	"io"
	"os"
	"testing"
	"time"
)

func makeView4Bytes(schema, flags, profile uint8, epoch uint64, gitHex, inputsHex, utcISO, model string) []byte {
	b := make([]byte, view4Len)
	b[0] = schema
	b[1] = flags
	b[2] = profile
	le.PutUint64(b[8:16], epoch)
	if gitHex != "" {
		g, _ := hex.DecodeString(gitHex)
		copy(b[16:36], g)
	}
	if inputsHex != "" {
		in, _ := hex.DecodeString(inputsHex)
		copy(b[36:68], in)
	}
	copy(b[68:92], utcISO)
	copy(b[92:108], model)
	return b
}

func TestVerParseCommandAndView4Routing(t *testing.T) {
	c, err := parseCommand([]string{"ver"})
	if err != nil {
		t.Fatalf("parse ver: %v", err)
	}
	if c.kind != ckStatus || c.opcode != opSTATUS || c.view != 4 || !c.readOnly || c.ep0 {
		t.Fatalf("ver routed unexpectedly: %+v", c)
	}

	cEP0, err := parseCommand([]string{"ver", "--ep0"})
	if err != nil {
		t.Fatalf("parse ver --ep0: %v", err)
	}
	if cEP0.kind != ckStatus || cEP0.opcode != opSTATUS || cEP0.view != 4 || !cEP0.ep0 {
		t.Fatalf("ver --ep0 routed unexpectedly: %+v", cEP0)
	}

	cEcho, err := parseCommand([]string{"ver", "0x1234abcd"})
	if err != nil {
		t.Fatalf("parse ver echo: %v", err)
	}
	if cEcho.kind != ckOp || cEcho.opcode != 0x10 {
		t.Fatalf("ver with echo nonce routed unexpectedly: %+v", cEcho)
	}

	cSt4, err := parseCommand([]string{"status", "4"})
	if err != nil || cSt4.kind != ckStatus || cSt4.view != 4 {
		t.Fatalf("status 4 failed: c=%+v err=%v", cSt4, err)
	}
	if _, err := parseCommand([]string{"status", "5"}); err == nil {
		t.Fatal("status 5 unexpectedly accepted")
	}
}

func TestView4DecodeAndEp0Path(t *testing.T) {
	const (
		gitHex    = "0123456789abcdef0123456789abcdef01234567"
		inputsHex = "fedcba9876543210fedcba987654321000112233445566778899aabbccddeeff"
		epoch     = uint64(1796208300)
		utcISO    = "2026-12-02T10:45:00Z"
	)

	// Dirty build with dev_extract + wcid.
	rawDirty := makeView4Bytes(1, 1|2|4|8|32, 1, epoch, gitHex, inputsHex, utcISO, "ZR")
	m, err := viewFields(4, rawDirty)
	if err != nil {
		t.Fatalf("viewFields(4) dirty: %v", err)
	}
	if m["view"] != uint8(4) || m["dirty"] != true || m["git_valid"] != true || m["inputs_valid"] != true ||
		m["dev_extract"] != true || m["text_shell"] != false || m["wcid"] != true ||
		m["model"] != "ZR" || m["profile_name"] != "N" ||
		m["git_hash"] != gitHex || m["git_short"] != "01234567+dirty" ||
		m["inputs_hash"] != inputsHex || m["inputs_short"] != "fedcba98" ||
		m["build_utc"] != utcISO || m["build_utc_epoch"] != epoch {
		t.Fatalf("unexpected view4 dirty fields: %+v", m)
	}

	// Clean build (dirty=false) with empty utc_iso exercises epoch fallback formatting.
	rawClean := makeView4Bytes(1, 2|4, 2, epoch, gitHex, inputsHex, "", "Z8")
	mc, err := viewFields(4, rawClean)
	if err != nil {
		t.Fatalf("viewFields(4) clean: %v", err)
	}
	if mc["dirty"] != false || mc["git_short"] != "01234567" || mc["profile_name"] != "C2" ||
		mc["model"] != "Z8" || mc["build_utc"] != utcISO {
		t.Fatalf("unexpected view4 clean fields: %+v", mc)
	}

	// Untracked / unknown git state (git_valid=false).
	rawUnknown := makeView4Bytes(1, 1, 3, 0, "", "", "1970-01-01T00:00:00Z", "Z6III")
	mu, err := viewFields(4, rawUnknown)
	if err != nil {
		t.Fatalf("viewFields(4) unknown: %v", err)
	}
	if mu["git_hash"] != "" || mu["git_short"] != "unknown" || mu["inputs_hash"] != "" || mu["profile_name"] != "shell" {
		t.Fatalf("unexpected view4 unknown fields: %+v", mu)
	}

	// Release-stamped publish builds (flags bit 6 set, git_valid=false, dirty=false)
	// for ZR (M1), Z8 (M2), Z6III (M3), Zf (M4), Z5II (M5), and Z9 (M7).
	for _, tc := range []struct {
		model, label, product, version string
	}{
		{"M1", "ZFlashCore 0.1.0", "ZFlashCore", "0.1.0"},
		{"M2", "ZFlashCore 0.2.0", "ZFlashCore", "0.2.0"},
		{"M3", "ZFlashCore 0.3.0", "ZFlashCore", "0.3.0"},
		{"M4", "ZFlashCore 0.4.0", "ZFlashCore", "0.4.0"},
		{"M5", "ZFlashCore 0.5.0", "ZFlashCore", "0.5.0"},
		{"M7", "ZFlashCore 0.7.0", "ZFlashCore", "0.7.0"},
	} {
		rawRel := makeView4Bytes(1, 4|64, 1, 1796256000, "", inputsHex, "2026-12-03T00:00:00Z", tc.model)
		copy(rawRel[16:36], tc.label)
		mr, err := viewFields(4, rawRel)
		if err != nil {
			t.Fatalf("viewFields(4) release %s: %v", tc.model, err)
		}
		if mr["release"] != true || mr["product"] != tc.product || mr["version"] != tc.version ||
			mr["model"] != tc.model || mr["build_date"] != "2026-12-03" || mr["dirty"] != false ||
			mr["git_short"] != "" || mr["inputs_short"] != "fedcba98" {
			t.Fatalf("unexpected view4 release fields (%s): %+v", tc.model, mr)
		}
	}

	// Truncated view 4 rejected.
	if _, err := viewFields(4, rawDirty[:view4Len-1]); err == nil {
		t.Fatal("truncated view 4 accepted")
	}

	// Direct EP0 result path for `sapp ver --ep0`.
	c, _ := parseCommand([]string{"ver", "--ep0"})
	r := ep0ViewResult(c, func(view uint16, n int) ([]byte, error) {
		if view != 4 || n != view4Len {
			t.Fatalf("ep0 read view=%d n=%d, want 4/%d", view, n, view4Len)
		}
		return rawDirty, nil
	})
	if r.Exit != exitOK || r.Result != "EP0" || r.Data["git_hash"] != gitHex || r.Data["inputs_hash"] != inputsHex || r.Data["dirty"] != true {
		t.Fatalf("unexpected ep0ViewResult for ver --ep0: %+v", r)
	}
}

func readOneFrame(t *testing.T, r io.Reader) (uint8, uint8, uint16, []byte) {
	t.Helper()
	hdr := make([]byte, hdrLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	kind, op, id, n := hdr[2], hdr[3], le.Uint16(hdr[4:6]), le.Uint16(hdr[6:8])
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatalf("read frame body: %v", err)
	}
	return kind, op, id, body
}

func newVerTestSession(t *testing.T) (*session, io.ReadWriter) {
	t.Helper()
	tty, peer := testPortPair(t)
	ep := epoch{gen: 7, nonce: 0x0102030405060708}
	var ops [32]byte
	ops[2] = 0x01 // op 0x10 routed
	s := &session{
		cfg:    &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second, noProgress: true, noRecover: true},
		out:    &output{stdout: io.Discard, stderr: io.Discard},
		tty:    tty,
		ep:     ep,
		hello:  &helloInfo{Version: 1, MaxRx: 303, MaxTx: 1036, Ops: ops, Model: "ZR", Build: "test"},
		nextID: 1,
		rx:     make(chan rxEvent, 16),
		sigs:   make(chan os.Signal, 1),
	}
	go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)
	return s, peer
}

func TestVerLiveSessionAndLegacyFallback(t *testing.T) {
	const (
		gitHex    = "aabbccddeeff00112233445566778899aabbccdd"
		inputsHex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
		epochSec  = uint64(1796208300)
		utcISO    = "2026-12-02T10:45:00Z"
	)

	// 1) New firmware responds directly to STATUS(4) in a single frame.
	t.Run("view4_fast_path", func(t *testing.T) {
		s, peer := newVerTestSession(t)
		raw4 := makeView4Bytes(1, 2|4, 1, epochSec, gitHex, inputsHex, utcISO, "ZR")
		done := make(chan struct{})
		go func() {
			defer close(done)
			kind, op, id, body := readOneFrame(t, peer)
			if kind != kindREQ || op != opSTATUS || len(body) != eLen+1 || body[eLen] != 4 {
				t.Errorf("unexpected REQ: kind=%d op=0x%02x body=%x", kind, op, body)
				return
			}
			finPay := append(s.ep.put(nil), opSTATUS, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4)
			finPay = append(finPay, raw4...)
			peer.Write(encodeFrame(kindFIN, finOK, id, finPay))
		}()
		c, err := parseCommand([]string{"ver"})
		if err != nil {
			t.Fatal(err)
		}
		if f := prepare(c, s.cfg, s.sigs); f != nil {
			t.Fatalf("prepare: %+v", f)
		}
		r := s.run(c)
		<-done
		if r.Exit != exitOK || r.Data["git_hash"] != gitHex || r.Data["inputs_hash"] != inputsHex ||
			r.Data["build_utc"] != utcISO || r.Data["dirty"] != false {
			t.Fatalf("unexpected ver result: %+v", r)
		}
	})

	// 2) Legacy firmware rejecting STATUS(4) with BAD_ARGS falls back to op 0x10.
	t.Run("legacy_fallback", func(t *testing.T) {
		s, peer := newVerTestSession(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, op1, id1, _ := readOneFrame(t, peer)
			if op1 != opSTATUS {
				t.Errorf("want STATUS first, got 0x%02x", op1)
				return
			}
			finBad := append(s.ep.put(nil), opSTATUS, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			peer.Write(encodeFrame(kindFIN, finBadArgs, id1, finBad))

			_, op2, id2, _ := readOneFrame(t, peer)
			if op2 != 0x10 {
				t.Errorf("want legacy ver 0x10 fallback, got 0x%02x", op2)
				return
			}
			txtPay := append(s.ep.put(nil), []byte("sappOS model=ZR build=legacy\r\n")...)
			peer.Write(encodeFrame(kindTEXT, 0, id2, txtPay))
			finOKPay := append(s.ep.put(nil), 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
			peer.Write(encodeFrame(kindFIN, finOK, id2, finOKPay))
		}()
		c, _ := parseCommand([]string{"ver"})
		prepare(c, s.cfg, s.sigs)
		r := s.run(c)
		<-done
		if r.Exit != exitOK || r.Text == nil || *r.Text != "sappOS model=ZR build=legacy\r\n" {
			t.Fatalf("unexpected fallback ver result: %+v", r)
		}
	})
}
