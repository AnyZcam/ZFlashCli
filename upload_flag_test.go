package main

import (
	"bytes"
	"crypto/sha256"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUploadFlagArguments(t *testing.T) {
	for _, args := range [][]string{
		{"check", "--upload"}, {"check", "A.SPT", "--upload", "--in", "-"},
		{"install", "A.SPT", "--in", "file"}, {"check", "--upload", "--in", "image.dec"},
		{"install", "../A.SPT", "--upload", "--in", "valid.spt"},
		{"install", `C:\A.SPT`, "--upload", "--in", "valid.spt"},
		{"flash", "--upload", "--in", "A.dec"}, {"flash", "--verify", "--scratch-eg", "1", "A.dec"},
		{"flash", "status", "--upload", "--in", "A.dec"}, {"flash", "scratch-eg", "--upload", "--in", "A.dec"},
		{"flash", "verify", "A.dec", "--in", "A.dec"}, {"flash", "verify", "--upload", "--in", "A.dec", "--no-verify"},
		{"flash", "--no-confirm"}, {"flash", "verify", "--no-confirm", "A.dec"},
		{"flash", "scratch-eg", "12345678", "EG.dec", "--no-confirm"},
		{"flash", "scratch-li", "12345678", "LI.dec", "--no-confirm"},
		{"flash", "eg", "--no-confirm", "EG.BIN"}, {"flash", "li", "--no-confirm", "LI.BIN"},
		{"flash", "both", "--no-confirm", "EG.BIN", "LI.BIN"},
		{"flash", "eg", "--confirm-hash", "12345678", "EG.BIN"},
		{"flash", "li", "--confirm-hash", "12345678", "LI.BIN"},
		{"flash", "both", "--confirm-hash", "12345678", "EG.BIN", "LI.BIN"},
		{"flash", "--check"},
		{"flash", "--check", "verify", "A.dec"},
		{"flash", "--check", "scratch-eg", "12345678", "A.dec"},
		{"flash", "--check", "scratch-li", "12345678", "A.dec"},
		{"flash", "--check", "eg", "EG.BIN", "--confirm-hash", "12345678"},
		{"flash", "--check", "eg", "EG.BIN", "--no-confirm"},
		{"flash", "--check", "eg", "EG.BIN", "--upload", "--in", "local.bin"},
		{"flash", "--check", "li", "LI.BIN", "--confirm-hash", "12345678"},
		{"flash", "--check", "both", "EG.BIN", "LI.BIN", "--confirm-hash", "12345678"},
		{"flash", "--check", "both", "EG.BIN", "LI.BIN", "--upload", "--in", "local.bin"},
		{"install", "A.SPT", "--no-confirm"}, {"revert", "--no-confirm"},
		{"nor-plugin-apply", "A.SPT", "--no-confirm"}, {"nor-revert", "--no-confirm"},
		{"nand-plugin-apply", "A.SPT", "--no-confirm"}, {"nand-stage", "P.BIN", "--no-confirm"},
		{"nor-erase", "--no-confirm", "--confirm-hash", "12345678", "11"},
		{"revert", "--upload", "--in", "A.SPT"}, {"push", "--upload", "--in", "file"},
	} {
		if _, err := parseCommand(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "local.spt")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config{idleTimeout: time.Second}
	for _, tc := range []struct {
		args []string
		want []byte
	}{
		{[]string{"flash"}, nil},
		{[]string{"flash", "verify", "image.dec"}, append([]byte{1}, "image.dec"...)},
		{[]string{"flash", "--scratch-eg", "12345678", "EG.dec"}, append([]byte{2, 0x78, 0x56, 0x34, 0x12}, "EG.dec"...)},
		{[]string{"flash", "scratch-li", "0xfedcba98", "LI.dec"}, append([]byte{3, 0x98, 0xba, 0xdc, 0xfe}, "LI.dec"...)},
		{[]string{"flash", "eg", "EG.BIN"}, append([]byte{4}, "EG.BIN"...)},
		{[]string{"flash", "li", "LI.BIN"}, append([]byte{5}, "LI.BIN"...)},
		{[]string{"flash", "both", "EG.BIN", "LI.BIN"}, append([]byte{6, 6}, "EG.BINLI.BIN"...)},
		{[]string{"flash", "--check", "eg", "EG.BIN"}, append([]byte{7}, "EG.BIN"...)},
		{[]string{"flash", "eg", "--check", "EG.BIN"}, append([]byte{7}, "EG.BIN"...)},
		{[]string{"flash", "--check", "li", "LI.BIN"}, append([]byte{8}, "LI.BIN"...)},
		{[]string{"flash", "--check", "both", "EG.BIN", "LI.BIN"}, append([]byte{9, 6}, "EG.BINLI.BIN"...)},
		{[]string{"plugin-check", "A.SPT"}, []byte("A.SPT")},
		{[]string{"plugin-apply", "--upload", "--in", path}, []byte("local.spt")},
	} {
		c, err := parseCommand(tc.args)
		if err != nil {
			t.Fatal(err)
		}
		if f := prepare(c, cfg, nil); f != nil || !bytes.Equal(c.operands, tc.want) || c.src != nil {
			t.Fatalf("%v: body=%x source=%v failure=%+v", tc.args, c.operands, c.src, f)
		}
	}
	c, err := parseCommand([]string{"flash", "scratch-li", "not-hex", "--upload", "--in", path})
	if err == nil && prepare(c, cfg, nil) == nil {
		t.Fatal("accepted invalid scratch CRC")
	}
	for _, topic := range []string{"check", "install", "flash", "flash verify", "flash scratch-eg", "flash scratch-li"} {
		page, err := helpPage(topic)
		if err != nil || !strings.Contains(page, "--upload --in PATH") {
			t.Errorf("missing staged usage for %q: %v", topic, err)
		}
	}
	if got := requestedPage(t, "flash", "--scratch-eg", "--help"); got != requestedPage(t, "help", "flash", "scratch-eg") {
		t.Error("flash selector help differs from its topic")
	}
	for _, args := range [][]string{
		{"flash", "--check", "eg", "EG.BIN"},
		{"flash", "--check", "li", "LI.BIN"},
		{"flash", "--check", "both", "EG.BIN", "LI.BIN"},
	} {
		c, err := parseCommand(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if f := prepare(c, cfg, nil); f != nil || !c.readOnly || c.wantsFlashLegs() {
			t.Fatalf("%v: ro=%v wantsLegs=%v failure=%+v", args, c.readOnly, c.wantsFlashLegs(), f)
		}
	}

	// Dev write verbs: --no-confirm appends detectable 0x80 flags byte (NUL+0x80 on nand-lwrite)
	// while keeping standard operand offsets and payload BCRC intact.
	binPath := filepath.Join(dir, "d.bin")
	binData := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	if err := os.WriteFile(binPath, binData, 0o600); err != nil {
		t.Fatal(err)
	}
	binCRC := le.AppendUint32(nil, crc32.ChecksumIEEE(binData))
	for _, tc := range []struct {
		args []string
		want []byte
	}{
		{[]string{"nor-program", "--no-confirm", "0x160000", "--in", binPath},
			[]byte{0x00, 0x00, 0x16, 0x00, 4, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x80}},
		{[]string{"nor-erase", "--no-confirm", "11"},
			[]byte{11, 0, 0, 0, 0, 0, 0, 0, 0x80}},
		{[]string{"nor-write-inline", "--no-confirm", "0x160000", "--in", binPath},
			[]byte{0x00, 0x00, 0x16, 0x00, 4, 0, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x80}},
		{[]string{"nor-push", "--no-confirm", "0x160000", "--in", binPath},
			append(append([]byte{0x00, 0x00, 0x16, 0x00, 4, 0, 0, 0, 0, 0, 0, 0}, binCRC...), 0x80)},
		{[]string{"nor-write-stream", "--no-confirm", "0x160000", "--in", binPath},
			append(append([]byte{0x00, 0x00, 0x16, 0x00, 4, 0, 0, 0, 0, 0, 0, 0}, binCRC...), 0x80)},
		{[]string{"nand-write", "--no-confirm", "10", "3"},
			[]byte{10, 0, 0, 0, 3, 0, 0, 0, 0x80}},
		{[]string{"nand-erase", "--no-confirm", "10"},
			[]byte{10, 0, 0, 0, 0, 0, 0, 0, 0x80}},
		{[]string{"nand-lwrite", "--no-confirm", "100", "P.BIN"},
			append([]byte{100, 0, 0, 0}, append([]byte("P.BIN"), 0x00, 0x80)...)},
		{[]string{"nand-ldiscard", "--no-confirm", "100"},
			[]byte{100, 0, 0, 0, 0x80}},
	} {
		cmd, err := parseCommand(tc.args)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if f := prepare(cmd, cfg, nil); f != nil || !bytes.Equal(cmd.operands, tc.want) {
			t.Fatalf("%v: got %x want %x failure=%+v", tc.args, cmd.operands, tc.want, f)
		}
	}
	// Passing an explicit live-hash positional alongside --no-confirm is rejected.
	for _, bad := range [][]string{
		{"nor-program", "--no-confirm", "0x160000", "1", "0x12345678", "--in", binPath},
		{"nor-erase", "--no-confirm", "11", "0x12345678"},
		{"nor-push", "--no-confirm", "0x160000", "0x12345678", "--in", binPath},
		{"nand-erase", "--no-confirm", "10", "0x12345678"},
	} {
		cmd, err := parseCommand(bad)
		if err == nil && prepare(cmd, cfg, nil) == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	// --confirm-hash is removed completely from the host client (not kept as an option).
	for _, bad := range [][]string{
		{"install", "A.SPT", "--confirm-hash", "12345678"},
		{"revert", "--confirm-hash", "12345678"},
		{"nor-plugin-apply", "A.SPT", "--confirm-hash", "12345678"},
		{"nor-revert", "--confirm-hash", "12345678"},
		{"nand-plugin-apply", "A.SPT", "--confirm-hash", "12345678"},
		{"flash", "scratch-eg", "12345678", "EG.dec", "--confirm-hash", "12345678"},
		{"nor-erase", "11", "0x12345678", "--confirm-hash", "12345678"},
		{"raw", "0x15", "--confirm-hash", "12345678", "str:A.SPT"},
	} {
		if _, err := parseCommand(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestStagedActionPreflight(t *testing.T) {
	c, err := parseCommand([]string{"install", "--upload", "--in", "test.spt"})
	if err != nil {
		t.Fatal(err)
	}
	s := &session{hello: &helloInfo{}, nextID: 1}
	s.hello.Ops[0x13/8] = 1 << (0x13 % 8)
	r := s.execute(c)
	if r.Error != "not_advertised" || r.Sent || r.Staging != nil || s.nextID != 1 {
		t.Fatalf("staged for an unavailable action: %+v", r)
	}
	s.hello.Ops[0x15/8] |= 1 << (0x15 % 8)
	s.nextID = 0xffff
	r = s.execute(c)
	if r.Error != "id_exhausted" || r.Sent || r.Staging != nil || s.nextID != 0xffff {
		t.Fatalf("staged without IDs for the action: %+v", r)
	}
}

func TestStagingFINBeforeWriteNotification(t *testing.T) {
	data := []byte("the final host write was acknowledged on the wire")
	n := uint32(len(data))
	src := &source{size: int64(n), crc: crc32.ChecksumIEEE(data), sha: sha256.Sum256(data)}
	c, _ := parseCommand([]string{"upload", "a.spt", "--in", "local"})
	c.src = src
	st := &reqState{c: c, r: newResult(c), inBody: true, data: map[string]any{},
		ready: &readyInfo{Dir: dirToDevice, Format: fmtRaw, WireBytes: uint64(n)}}
	st.r.Stream = &streamResult{}
	s := &session{}
	tail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(n))
	tail = le.AppendUint32(tail, n)
	tail = le.AppendUint32(tail, n)
	tail = append(tail, make([]byte, 8)...)
	tail = append(tail, src.sha[:]...)
	tail = append(tail, "A.SPT"...)
	fin := append([]byte{opPatchUpload, 9, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0}, tail...)
	s.onFIN(st, finOK, fin)
	if st.finished || !st.inBody {
		t.Fatal("stage completed before the local byte count and CRC were available")
	}
	s.onPushed(st, txEnd{n: int64(n), crc: src.crc})
	if !st.finished || st.r.Exit != 0 || st.data["name"] != "A.SPT" {
		t.Fatalf("lost verified upload: result=%+v data=%v", st.r, st.data)
	}
}
