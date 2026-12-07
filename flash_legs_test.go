package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func encodeView0(gen, jobGen, serial uint32, originID uint16, op, act, res, unit uint8, stepDone, stepTotal, done, total uint32) []byte {
	b := make([]byte, view0Len)
	b[0] = 1
	b[1] = 2 // bound_control
	b[2] = op
	b[3] = act
	le.PutUint32(b[4:8], gen)
	le.PutUint32(b[8:12], jobGen)
	le.PutUint32(b[12:16], serial)
	le.PutUint16(b[16:18], originID)
	b[20] = res
	b[21] = unit
	le.PutUint32(b[28:32], stepDone)
	le.PutUint32(b[32:36], stepTotal)
	le.PutUint32(b[36:40], done)
	le.PutUint32(b[40:44], total)
	return b
}

func encodeFlashLeg(b []byte, l flashLeg) {
	le.PutUint32(b[0:4], l.UnitsDone)
	le.PutUint32(b[4:8], l.UnitsTotal)
	le.PutUint32(b[8:12], l.Unit)
	le.PutUint32(b[12:16], l.StepDone)
	le.PutUint32(b[16:20], l.StepTotal)
	le.PutUint32(b[20:24], l.Attempt)
	le.PutUint32(b[24:28], l.Failures)
	le.PutUint32(b[28:32], uint32(l.Result))
	le.PutUint32(b[32:36], uint32(l.MediaError))
	b[36] = l.Phase
	b[37] = l.State
	b[38] = l.Touched
	b[39] = 0
}

func encodeView3(v view3) []byte {
	b := make([]byte, view3Len)
	b[0] = v.Schema
	b[1] = v.Kind
	b[2] = v.Mode
	b[3] = v.Flags
	le.PutUint32(b[4:8], v.JobSerial)
	le.PutUint32(b[8:12], v.OriginGen)
	le.PutUint16(b[12:14], v.OriginReq)
	b[14] = v.Activity
	b[15] = v.Result
	encodeFlashLeg(b[16:56], v.LI)
	encodeFlashLeg(b[56:96], v.EG)
	return b
}

func TestView3DecodeAndStatusCommand(t *testing.T) {
	c, err := parseCommand([]string{"status", "3"})
	if err != nil || c.kind != ckStatus || c.view != 3 {
		t.Fatalf("status 3: %+v %v", c, err)
	}
	if f := prepare(c, &config{}, nil); f != nil || !bytes.Equal(c.operands, []byte{3}) {
		t.Fatalf("prepare status 3: %+v %x", f, c.operands)
	}
	if _, err := parseCommand([]string{"status", "5"}); err == nil {
		t.Fatal("status 5 should be rejected")
	}

	want := view3{
		Schema: 1, Kind: 5, Mode: 1, Flags: 0x03,
		JobSerial: 42, OriginGen: 7, OriginReq: 3, Activity: 7, Result: 0,
		LI: flashLeg{
			UnitsDone: 2389, UnitsTotal: 13368, Unit: 2389, StepDone: 2048, StepTotal: 2048,
			Attempt: 1, Failures: 0, Phase: 6, State: 1, Touched: 1,
		},
		EG: flashLeg{
			UnitsDone: 12, UnitsTotal: 680, Unit: 23, StepDone: 65536, StepTotal: 131072,
			Attempt: 2, Failures: 1, Result: 0, MediaError: 8, Phase: 4, State: 1, Touched: 1,
		},
	}
	raw := encodeView3(want)
	got, ok := parseView3(raw)
	if !ok || got != want {
		t.Fatalf("parseView3 mismatch:\n got %+v\nwant %+v", got, want)
	}
	m, err := viewFields(3, raw)
	if err != nil {
		t.Fatal(err)
	}
	if m["view"] != uint8(3) || m["kind_name"] != "file_both" || m["mode_name"] != "parallel" || m["active"] != true {
		t.Fatalf("view3 header fields: %+v", m)
	}
	li := m["li"].(map[string]any)
	eg := m["eg"].(map[string]any)
	if li["units_done"] != uint32(2389) || li["units_total"] != uint32(13368) || li["phase_name"] != "lwrite" || li["state_name"] != "running" {
		t.Fatalf("view3 li fields: %+v", li)
	}
	if eg["units_done"] != uint32(12) || eg["units_total"] != uint32(680) || eg["unit"] != uint32(23) ||
		eg["phase_name"] != "program" || eg["attempt"] != uint32(2) || eg["failures"] != uint32(1) || eg["media_error"] != int32(8) {
		t.Fatalf("view3 eg fields: %+v", eg)
	}
	if _, err := viewFields(3, raw[:95]); err == nil {
		t.Fatal("truncated view 3 accepted")
	}
}

func TestFlashBothProgressStreamAndSingleLegUnchanged(t *testing.T) {
	var stderr bytes.Buffer
	ep := epoch{gen: 7, nonce: testNonce}
	s := &session{
		cfg: &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
		out: &output{stderr: &stderr},
		ep:  ep,
	}

	c, err := parseCommand([]string{"flash", "both", "EG.BIN", "LI.BIN"})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(c, s.cfg, nil); f != nil {
		t.Fatal(f)
	}
	if !c.wantsFlashLegs() {
		t.Fatal("flash both should request flash legs")
	}
	t0 := time.Now()
	st := &reqState{c: c, r: newResult(c), fg: 1, start: t0, last: t0}

	// Sample 1: Overlap — both LI and EG actively running.
	s.onSnapshot(st, encodeView0(7, 7, 1, 1, opFlash, 7, 0, 1, 2048, 2048, 2401, 14048), "ep0")
	s.onLegSnapshot(st, encodeView3(view3{
		Schema: 1, Kind: 5, Mode: 1, Flags: 0x03, JobSerial: 1, OriginGen: 7, OriginReq: 1, Activity: 7,
		LI: flashLeg{UnitsDone: 2389, UnitsTotal: 13368, Unit: 2389, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
		EG: flashLeg{UnitsDone: 12, UnitsTotal: 680, Unit: 23, StepDone: 65536, StepTotal: 131072, Attempt: 1, Phase: 4, State: 1, Touched: 1},
	}), "ep0")
	s.progressRecord(st, t0.Add(2*time.Second))

	// Sample 2: LI finished (13368/13368 done), EG keeps advancing (45/680 running).
	s.onSnapshot(st, encodeView0(7, 7, 1, 1, opFlash, 8, 0, 1, 98304, 131072, 13413, 14048), "ep0")
	s.onLegSnapshot(st, encodeView3(view3{
		Schema: 1, Kind: 5, Mode: 1, Flags: 0x03, JobSerial: 1, OriginGen: 7, OriginReq: 1, Activity: 8,
		LI: flashLeg{UnitsDone: 13368, UnitsTotal: 13368, Unit: 13367, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 2, Touched: 1},
		EG: flashLeg{UnitsDone: 45, UnitsTotal: 680, Unit: 56, StepDone: 98304, StepTotal: 131072, Attempt: 1, Phase: 5, State: 1, Touched: 1},
	}), "ep0")
	s.progressRecord(st, t0.Add(4*time.Second))

	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 progress lines, got %d:\n%s", len(lines), stderr.String())
	}
	var p1, p2 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &p1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &p2); err != nil {
		t.Fatal(err)
	}
	if p1["mode"] != "parallel" || p1["done"].(float64) != 2401 {
		t.Fatalf("sample 1 header: %s", lines[0])
	}
	li1 := p1["li"].(map[string]any)
	eg1 := p1["eg"].(map[string]any)
	if li1["state"] != "running" || li1["units_done"].(float64) != 2389 || eg1["state"] != "running" || eg1["units_done"].(float64) != 12 || eg1["phase"] != "program" {
		t.Fatalf("sample 1 legs: %s", lines[0])
	}
	li2 := p2["li"].(map[string]any)
	eg2 := p2["eg"].(map[string]any)
	if li2["state"] != "done" || li2["units_done"].(float64) != 13368 || eg2["state"] != "running" || eg2["units_done"].(float64) != 45 || eg2["phase"] != "compare" {
		t.Fatalf("sample 2 legs: %s", lines[1])
	}

	// Single-leg `flash eg` must NOT emit mode/li/eg fields.
	stderr.Reset()
	cEG, err := parseCommand([]string{"flash", "eg", "EG.BIN"})
	if err != nil {
		t.Fatal(err)
	}
	prepare(cEG, s.cfg, nil)
	if cEG.wantsFlashLegs() {
		t.Fatal("flash eg should not request flash legs")
	}
	stEG := &reqState{c: cEG, r: newResult(cEG), fg: 2, start: t0, last: t0}
	s.onSnapshot(stEG, encodeView0(7, 7, 2, 2, opFlash, 7, 0, 1, 65536, 131072, 12, 680), "ep0")
	s.progressRecord(stEG, t0.Add(2*time.Second))
	var pEG map[string]any
	if err := json.Unmarshal(stderr.Bytes(), &pEG); err != nil {
		t.Fatal(err)
	}
	if _, ok := pEG["li"]; ok {
		t.Fatalf("single-leg flash eg emitted li field: %s", stderr.String())
	}
	if _, ok := pEG["eg"]; ok {
		t.Fatalf("single-leg flash eg emitted eg field: %s", stderr.String())
	}
}

func readReqFrame(r io.Reader) (frame, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}
	n := le.Uint16(hdr[6:8])
	pay := make([]byte, n)
	if _, err := io.ReadFull(r, pay); err != nil {
		return frame{}, err
	}
	return frame{kind: hdr[2], code: hdr[3], id: le.Uint16(hdr[4:6]), payload: pay}, nil
}

func TestFlashBothSidebandStatus3AndFallback(t *testing.T) {
	tty, peer := testPortPair(t)

	var stderr bytes.Buffer
	ep := epoch{gen: 9, nonce: testNonce}
	s := &session{
		cfg: &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
		out: &output{stderr: &stderr},
		tty: tty,
		ep:  ep,
	}
	c, err := parseCommand([]string{"flash", "both", "EG.BIN", "LI.BIN"})
	if err != nil {
		t.Fatal(err)
	}
	prepare(c, s.cfg, nil)
	t0 := time.Now()
	st := &reqState{c: c, r: newResult(c), fg: 5, start: t0, last: t0}

	// Drain device side writes in background and inspect REQ frames sent by host.
	gotCh := make(chan frame, 4)
	go func() {
		for {
			f, err := readReqFrame(peer)
			if err != nil {
				return
			}
			gotCh <- f
		}
	}()

	// 1) Tick triggers sideband STATUS(0).
	s.onTick(st, t0.Add(1500*time.Millisecond))
	f0 := <-gotCh
	if f0.kind != kindREQ || f0.code != opSTATUS || f0.id != 5 || f0.payload[eLen] != 0 {
		t.Fatalf("expected sideband STATUS(0), got %+v", f0)
	}

	// 2) Device returns STATE(0) -> host automatically follows up with STATUS(3).
	v0 := encodeView0(9, 9, 3, 5, opFlash, 7, 0, 1, 2048, 2048, 10, 22)
	s.onResp(st, respSTATE, append([]byte{0}, v0...), nil)
	f3 := <-gotCh
	if f3.kind != kindREQ || f3.code != opSTATUS || f3.id != 5 || f3.payload[eLen] != 3 {
		t.Fatalf("expected sideband STATUS(3) follow-up, got %+v", f3)
	}

	// 3) Device returns STATE(3) -> progressRecord includes both legs over "state".
	v3 := encodeView3(view3{
		Schema: 1, Kind: 5, Mode: 1, Flags: 0x03, JobSerial: 3, OriginGen: 9, OriginReq: 5, Activity: 7,
		LI: flashLeg{UnitsDone: 8, UnitsTotal: 16, Unit: 8, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
		EG: flashLeg{UnitsDone: 2, UnitsTotal: 6, Unit: 13, StepDone: 32768, StepTotal: 131072, Attempt: 1, Phase: 3, State: 1, Touched: 1},
	})
	s.onResp(st, respSTATE, append([]byte{3}, v3...), nil)
	s.progressRecord(st, t0.Add(2*time.Second))
	if !strings.Contains(stderr.String(), `"src":"state"`) || !strings.Contains(stderr.String(), `"li":{`) || !strings.Contains(stderr.String(), `"eg":{`) {
		t.Fatalf("sideband progress missing legs: %s", stderr.String())
	}

	// 4) Older firmware rejects STATUS(3) with CONTROL_REJECT -> host sets noView3 and stops asking.
	stOld := &reqState{c: c, r: newResult(c), fg: 6, start: t0, last: t0, ctl: "status3"}
	stderr.Reset()
	s.onResp(stOld, respControlReject, []byte{opSTATUS, 1}, nil)
	if !stOld.noView3 || stOld.ctl != "" {
		t.Fatalf("expected graceful view3 downgrade, got noView3=%v ctl=%q", stOld.noView3, stOld.ctl)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected error diagnostic on view3 downgrade: %s", stderr.String())
	}
}

func TestPatchInstallAndRevertDualLegProgressStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		op   uint8
		kind uint8
	}{
		{"install", []string{"install", "COMBINED.zplugin"}, 0x15, 6},
		{"revert", []string{"revert"}, 0x16, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 11, nonce: testNonce}
			s := &session{
				cfg: &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out: &output{stderr: &stderr},
				ep:  ep,
			}
			c, err := parseCommand(tc.argv)
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			if !c.wantsFlashLegs() {
				t.Fatalf("%s should request dual-leg view 3 progress", tc.name)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 4, start: t0, last: t0}

			// Phase 0: metadata gate
			s.onSnapshot(st, encodeView0(11, 11, 7, 4, tc.op, 3, 0, 1, 0, 0, 0, 10), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: tc.kind, Mode: 2, Flags: 0x01, JobSerial: 7, OriginGen: 11, OriginReq: 4, Activity: 3,
				LI: flashLeg{UnitsDone: 0, UnitsTotal: 0, Phase: 8, State: 0},
				EG: flashLeg{UnitsDone: 0, UnitsTotal: 0, Phase: 8, State: 0},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			// Phase 1: pre-write grouped validation (parallel)
			s.onSnapshot(st, encodeView0(11, 11, 7, 4, tc.op, 3, 0, 1, 0, 0, 4, 10), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: tc.kind, Mode: 1, Flags: 0x01, JobSerial: 7, OriginGen: 11, OriginReq: 4, Activity: 3,
				LI: flashLeg{UnitsDone: 3, UnitsTotal: 8, Unit: 3, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 9, State: 1},
				EG: flashLeg{UnitsDone: 1, UnitsTotal: 2, Unit: 12, StepDone: 65536, StepTotal: 131072, Attempt: 1, Phase: 9, State: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(4*time.Second))

			// Phase 2: hashless parallel write (lwrite + program)
			s.onSnapshot(st, encodeView0(11, 11, 7, 4, tc.op, 7, 0, 3, 6, 10, 6, 10), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: tc.kind, Mode: 1, Flags: 0x03, JobSerial: 7, OriginGen: 11, OriginReq: 4, Activity: 7,
				LI: flashLeg{UnitsDone: 5, UnitsTotal: 8, Unit: 5, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 1, UnitsTotal: 2, Unit: 12, StepDone: 32768, StepTotal: 131072, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(6*time.Second))

			// Phase 3: grouped post-write verification (parallel)
			s.onSnapshot(st, encodeView0(11, 11, 7, 4, tc.op, 8, 0, 1, 0, 0, 10, 10), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: tc.kind, Mode: 1, Flags: 0x03, JobSerial: 7, OriginGen: 11, OriginReq: 4, Activity: 8,
				LI: flashLeg{UnitsDone: 8, UnitsTotal: 8, Unit: 7, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 11, State: 2, Touched: 1},
				EG: flashLeg{UnitsDone: 1, UnitsTotal: 2, Unit: 12, StepDone: 98304, StepTotal: 131072, Attempt: 1, Phase: 11, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(8*time.Second))

			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			if len(lines) != 4 {
				t.Fatalf("expected 4 progress lines, got %d:\n%s", len(lines), stderr.String())
			}
			wantPhases := [][2]string{
				{"metadata", "metadata"},
				{"precheck", "precheck"},
				{"lwrite", "program"},
				{"verify", "verify"},
			}
			for i, want := range wantPhases {
				var rec map[string]any
				if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
					t.Fatal(err)
				}
				li := rec["li"].(map[string]any)
				eg := rec["eg"].(map[string]any)
				if li["phase"] != want[0] || eg["phase"] != want[1] {
					t.Fatalf("sample %d: got li.phase=%v eg.phase=%v want %v", i, li["phase"], eg["phase"], want)
				}
			}
			// Decode view3 fields with kind_name check.
			raw := encodeView3(view3{Schema: 1, Kind: tc.kind, Mode: 1, Flags: 1})
			m, err := viewFields(3, raw)
			if err != nil {
				t.Fatal(err)
			}
			wantKind := "plugin_apply"
			if tc.kind == 7 {
				wantKind = "plugin_revert"
			}
			if m["kind_name"] != wantKind {
				t.Fatalf("view3 kind_name=%v want %s", m["kind_name"], wantKind)
			}
		})
	}
}

// TestZ8FlashLegs64KiBGeometry exercises STATUS view 3 decoding and progress
// records for Z8 geometry: 64 KiB NOR erase units (step_total=65536), EG base
// unit 22 (danger units 0..21), ~1249 EG units, and ~7726 LI pages across
// flash both (parallel and sequential fallback), plugin install, and revert.
func TestZ8FlashLegs64KiBGeometry(t *testing.T) {
	z8 := lookupModel("Z8")
	if z8 == nil {
		t.Fatal("Z8 profile missing")
	}
	egUnitBytes := z8.NORUnitBytes
	egBaseUnit := z8.norEGBaseUnit()
	egUnitsTotal := z8.norUnitsForBytes(0x4e0495d) // Z8 V3.11 EG length -> 1249 units
	liUnitsTotal := z8.nandPagesForBytes(0xf17000) // Z8 V3.11 LI length -> 7726 pages
	if egUnitBytes != 65536 || egBaseUnit != 22 || egUnitsTotal != 1249 || liUnitsTotal != 7726 {
		t.Fatalf("unexpected Z8 derived geometry: unit=%d base=%d eg=%d li=%d",
			egUnitBytes, egBaseUnit, egUnitsTotal, liUnitsTotal)
	}

	// 1) Decode view 3 with Z8 64 KiB step_total and base unit 22+.
	v3 := view3{
		Schema: 1, Kind: 5, Mode: 2, Flags: 0x03, // sequential mode fallback
		JobSerial: 19, OriginGen: 4, OriginReq: 2, Activity: 7, Result: 0,
		LI: flashLeg{
			UnitsDone: liUnitsTotal, UnitsTotal: liUnitsTotal, Unit: liUnitsTotal - 1,
			StepDone: z8.NANDPageBytes, StepTotal: z8.NANDPageBytes, Attempt: 1, Phase: 6, State: 2, Touched: 1,
		},
		EG: flashLeg{
			UnitsDone: 40, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 40,
			StepDone: egUnitBytes / 2, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1,
		},
	}
	m, err := viewFields(3, encodeView3(v3))
	if err != nil {
		t.Fatal(err)
	}
	if m["mode_name"] != "sequential" || m["kind_name"] != "file_both" {
		t.Fatalf("Z8 view3 header: %+v", m)
	}
	eg := m["eg"].(map[string]any)
	li := m["li"].(map[string]any)
	if eg["unit"] != uint32(62) || eg["units_total"] != uint32(1249) ||
		eg["step_done"] != uint32(32768) || eg["step_total"] != uint32(65536) || eg["phase_name"] != "program" {
		t.Fatalf("Z8 view3 eg: %+v", eg)
	}
	if li["units_done"] != uint32(7726) || li["units_total"] != uint32(7726) || li["step_total"] != uint32(2048) {
		t.Fatalf("Z8 view3 li: %+v", li)
	}

	// 2) Dual-leg progress stream on a Z8 session for flash both, install, and revert.
	for _, tc := range []struct {
		name string
		argv []string
		op   uint8
		kind uint8
		mode uint8
	}{
		{"z8_flash_both_sequential", []string{"flash", "both", "EG2070.BIN", "LI2070.BIN"}, opFlash, 5, 2},
		{"z8_flash_both_parallel", []string{"flash", "both", "EG2070.BIN", "LI2070.BIN"}, opFlash, 5, 1},
		{"z8_install", []string{"install", "z8-demo.zplugin"}, 0x15, 6, 1},
		{"z8_revert", []string{"revert"}, 0x16, 7, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 12, nonce: testNonce}
			s := &session{
				cfg:   &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out:   &output{stderr: &stderr},
				ep:    ep,
				hello: &helloInfo{Version: 1, Model: "Z8", Build: "z8-test"},
				model: z8,
			}
			c, err := parseCommand(tc.argv)
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			if !c.wantsFlashLegs() {
				t.Fatalf("%s must enable view3 leg polling", tc.name)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 3, start: t0, last: t0}
			s.onSnapshot(st, encodeView0(12, 12, 8, 3, tc.op, 7, 0, 1, 32768, egUnitBytes, 100, egUnitsTotal+liUnitsTotal), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: tc.kind, Mode: tc.mode, Flags: 0x03,
				JobSerial: 8, OriginGen: 12, OriginReq: 3, Activity: 7,
				LI: flashLeg{UnitsDone: 90, UnitsTotal: liUnitsTotal, Unit: 90, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 10, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 10, StepDone: 32768, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal progress: %v (%s)", err, stderr.String())
			}
			gotEG := rec["eg"].(map[string]any)
			gotLI := rec["li"].(map[string]any)
			if gotEG["unit"].(float64) != float64(egBaseUnit+10) ||
				gotEG["step_total"].(float64) != float64(egUnitBytes) ||
				gotEG["units_total"].(float64) != float64(egUnitsTotal) ||
				gotLI["units_total"].(float64) != float64(liUnitsTotal) {
				t.Fatalf("unexpected Z8 progress legs: %s", stderr.String())
			}
		})
	}
}

// TestZ6IIIFlashLegs128KiBGeometry exercises STATUS view 3 decoding and
// progress records for Z6III geometry: 128 KiB NOR erase units, EG base unit
// 11 (boot u0..10, tail u716..1023), 678 EG units (C2.00 0x54b719d), and 13374
// LI pages (C2.00 0x1a1f000) across flash both parallel and sequential fallback.
func TestZ6IIIFlashLegs128KiBGeometry(t *testing.T) {
	z6 := lookupModel("Z6III")
	if z6 == nil {
		t.Fatal("Z6III profile missing")
	}
	egUnitBytes := z6.NORUnitBytes
	egBaseUnit := z6.norEGBaseUnit()
	egUnitsTotal := z6.norUnitsForBytes(0x54b719d) // Z6III C2.00 EG length -> 678 units
	liUnitsTotal := z6.nandPagesForBytes(0x1a1f000) // Z6III C2.00 LI length -> 13374 pages
	if egUnitBytes != 131072 || egBaseUnit != 11 || egUnitsTotal != 678 || liUnitsTotal != 13374 {
		t.Fatalf("unexpected Z6III derived geometry: unit=%d base=%d eg=%d li=%d",
			egUnitBytes, egBaseUnit, egUnitsTotal, liUnitsTotal)
	}

	for _, tc := range []struct {
		name     string
		mode     uint8
		modeName string
	}{
		{"z6iii_flash_both_parallel", 1, "parallel"},
		{"z6iii_flash_both_sequential", 2, "sequential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 15, nonce: testNonce}
			s := &session{
				cfg:   &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out:   &output{stderr: &stderr},
				ep:    ep,
				hello: &helloInfo{Version: 1, Model: "Z6III", Build: "z6iii-test"},
				model: z6,
			}
			c, err := parseCommand([]string{"flash", "both", "eg2010_0200i1.bi", "li2010_0201i0.bi"})
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 4, start: t0, last: t0}
			s.onSnapshot(st, encodeView0(15, 15, 9, 4, opFlash, 7, 0, 1, 65536, egUnitBytes, 120, egUnitsTotal+liUnitsTotal), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: 5, Mode: tc.mode, Flags: 0x03,
				JobSerial: 9, OriginGen: 15, OriginReq: 4, Activity: 7,
				LI: flashLeg{UnitsDone: 100, UnitsTotal: liUnitsTotal, Unit: 100, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 20, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 20, StepDone: 65536, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal progress: %v (%s)", err, stderr.String())
			}
			gotEG := rec["eg"].(map[string]any)
			gotLI := rec["li"].(map[string]any)
			if rec["mode"] != tc.modeName ||
				gotEG["unit"].(float64) != float64(egBaseUnit+20) ||
				gotEG["step_total"].(float64) != float64(egUnitBytes) ||
				gotEG["units_total"].(float64) != float64(egUnitsTotal) ||
				gotLI["units_total"].(float64) != float64(liUnitsTotal) {
				t.Fatalf("unexpected Z6III progress legs: %s", stderr.String())
			}
		})
	}
}

// TestZfFlashLegs64KiBGeometry exercises STATUS view 3 decoding and progress
// records for Zf geometry: 64 KiB NOR erase units, EG base unit 22 (boot
// u0..21, tail u1432..2047), 1208 EG units (C3.01 0x4b7a595), and 13308 LI
// pages (C3.01 0x19fe000) across parallel and sequential fallback.
func TestZfFlashLegs64KiBGeometry(t *testing.T) {
	zf := lookupModel("Zf")
	if zf == nil {
		t.Fatal("Zf profile missing")
	}
	egUnitBytes := zf.NORUnitBytes
	egBaseUnit := zf.norEGBaseUnit()
	egUnitsTotal := zf.norUnitsForBytes(0x4b7a595) // Zf C3.01 EG -> 1208 units
	liUnitsTotal := zf.nandPagesForBytes(0x19fe000) // Zf C3.01 LI -> 13308 pages
	if egUnitBytes != 65536 || egBaseUnit != 22 || egUnitsTotal != 1208 || liUnitsTotal != 13308 {
		t.Fatalf("unexpected Zf derived geometry: unit=%d base=%d eg=%d li=%d",
			egUnitBytes, egBaseUnit, egUnitsTotal, liUnitsTotal)
	}

	for _, tc := range []struct {
		name     string
		mode     uint8
		modeName string
	}{
		{"zf_flash_both_parallel", 1, "parallel"},
		{"zf_flash_both_sequential", 2, "sequential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 17, nonce: testNonce}
			s := &session{
				cfg:   &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out:   &output{stderr: &stderr},
				ep:    ep,
				hello: &helloInfo{Version: 1, Model: "Zf", Build: "zf-test"},
				model: zf,
			}
			c, err := parseCommand([]string{"flash", "both", "eg2110_030100.bi", "li2110_030100.bi"})
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 4, start: t0, last: t0}
			s.onSnapshot(st, encodeView0(17, 17, 9, 4, opFlash, 7, 0, 1, 32768, egUnitBytes, 120, egUnitsTotal+liUnitsTotal), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: 5, Mode: tc.mode, Flags: 0x03,
				JobSerial: 9, OriginGen: 17, OriginReq: 4, Activity: 7,
				LI: flashLeg{UnitsDone: 100, UnitsTotal: liUnitsTotal, Unit: 100, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 20, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 20, StepDone: 32768, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal progress: %v (%s)", err, stderr.String())
			}
			gotEG := rec["eg"].(map[string]any)
			gotLI := rec["li"].(map[string]any)
			if rec["mode"] != tc.modeName ||
				gotEG["unit"].(float64) != float64(egBaseUnit+20) ||
				gotEG["step_total"].(float64) != float64(egUnitBytes) ||
				gotEG["units_total"].(float64) != float64(egUnitsTotal) ||
				gotLI["units_total"].(float64) != float64(liUnitsTotal) {
				t.Fatalf("unexpected Zf progress legs: %s", stderr.String())
			}
		})
	}
}

// TestZ5IIFlashLegs64KiBGeometry exercises STATUS view 3 decoding and progress
// records for Z5II geometry: 64 KiB NOR erase units, EG base unit 22 (boot
// u0..21, tail u1432..2047), 1222 EG units (C1.10 0x4c57975), and 13369 LI
// pages (C1.10 0x1a1c800) across parallel and sequential fallback.
func TestZ5IIFlashLegs64KiBGeometry(t *testing.T) {
	z5ii := lookupModel("Z5II")
	if z5ii == nil {
		t.Fatal("Z5II profile missing")
	}
	egUnitBytes := z5ii.NORUnitBytes
	egBaseUnit := z5ii.norEGBaseUnit()
	egUnitsTotal := z5ii.norUnitsForBytes(0x4c57975)  // Z5II C1.10 EG -> 1222 units
	liUnitsTotal := z5ii.nandPagesForBytes(0x1a1c800) // Z5II C1.10 LI -> 13369 pages
	if egUnitBytes != 65536 || egBaseUnit != 22 || egUnitsTotal != 1222 || liUnitsTotal != 13369 {
		t.Fatalf("unexpected Z5II derived geometry: unit=%d base=%d eg=%d li=%d",
			egUnitBytes, egBaseUnit, egUnitsTotal, liUnitsTotal)
	}

	for _, tc := range []struct {
		name     string
		mode     uint8
		modeName string
	}{
		{"z5ii_flash_both_parallel", 1, "parallel"},
		{"z5ii_flash_both_sequential", 2, "sequential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 18, nonce: testNonce}
			s := &session{
				cfg:   &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out:   &output{stderr: &stderr},
				ep:    ep,
				hello: &helloInfo{Version: 1, Model: "Z5II", Build: "z5ii-test"},
				model: z5ii,
			}
			c, err := parseCommand([]string{"flash", "both", "eg2270_011000.bi", "li2270_011000.bi"})
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 4, start: t0, last: t0}
			s.onSnapshot(st, encodeView0(18, 18, 9, 4, opFlash, 7, 0, 1, 32768, egUnitBytes, 120, egUnitsTotal+liUnitsTotal), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: 5, Mode: tc.mode, Flags: 0x03,
				JobSerial: 9, OriginGen: 18, OriginReq: 4, Activity: 7,
				LI: flashLeg{UnitsDone: 100, UnitsTotal: liUnitsTotal, Unit: 100, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 20, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 20, StepDone: 32768, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal progress: %v (%s)", err, stderr.String())
			}
			gotEG := rec["eg"].(map[string]any)
			gotLI := rec["li"].(map[string]any)
			if rec["mode"] != tc.modeName ||
				gotEG["unit"].(float64) != float64(egBaseUnit+20) ||
				gotEG["step_total"].(float64) != float64(egUnitBytes) ||
				gotEG["units_total"].(float64) != float64(egUnitsTotal) ||
				gotLI["units_total"].(float64) != float64(liUnitsTotal) {
				t.Fatalf("unexpected Z5II progress legs: %s", stderr.String())
			}
		})
	}
}

// TestZ9FlashLegs128KiBGeometry exercises STATUS view 3 decoding and progress
// records for Z9 geometry: 128 KiB NOR erase units, EG base unit 11
// (boot u0..10, tail u716..1023), 625 EG units (C5.30 0x4e0878d), and 8760 LI
// pages (C5.30 0x111c000) across parallel and sequential fallback.
func TestZ9FlashLegs128KiBGeometry(t *testing.T) {
	z9 := lookupModel("Z9")
	if z9 == nil {
		t.Fatal("Z9 profile missing")
	}
	egUnitBytes := z9.NORUnitBytes
	egBaseUnit := z9.norEGBaseUnit()
	egUnitsTotal := z9.norUnitsForBytes(0x4e0878d)  // Z9 C5.30 EG -> 625 units
	liUnitsTotal := z9.nandPagesForBytes(0x111c000) // Z9 C5.30 LI -> 8760 pages
	if egUnitBytes != 131072 || egBaseUnit != 11 || egUnitsTotal != 625 || liUnitsTotal != 8760 {
		t.Fatalf("unexpected Z9 derived geometry: unit=%d base=%d eg=%d li=%d",
			egUnitBytes, egBaseUnit, egUnitsTotal, liUnitsTotal)
	}

	for _, tc := range []struct {
		name     string
		mode     uint8
		modeName string
	}{
		{"z9_flash_both_parallel", 1, "parallel"},
		{"z9_flash_both_sequential", 2, "sequential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ep := epoch{gen: 19, nonce: testNonce}
			s := &session{
				cfg:   &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute},
				out:   &output{stderr: &stderr},
				ep:    ep,
				hello: &helloInfo{Version: 1, Model: "Z9", Build: "z9-test"},
				model: z9,
			}
			c, err := parseCommand([]string{"flash", "both", "eg1990_0530p0.bi", "li1990_0530p0.bi"})
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			t0 := time.Now()
			st := &reqState{c: c, r: newResult(c), fg: 4, start: t0, last: t0}
			s.onSnapshot(st, encodeView0(19, 19, 10, 4, opFlash, 7, 0, 1, 32768, egUnitBytes, 120, egUnitsTotal+liUnitsTotal), "ep0")
			s.onLegSnapshot(st, encodeView3(view3{
				Schema: 1, Kind: 5, Mode: tc.mode, Flags: 0x03,
				JobSerial: 10, OriginGen: 19, OriginReq: 4, Activity: 7,
				LI: flashLeg{UnitsDone: 100, UnitsTotal: liUnitsTotal, Unit: 100, StepDone: 2048, StepTotal: 2048, Attempt: 1, Phase: 6, State: 1, Touched: 1},
				EG: flashLeg{UnitsDone: 20, UnitsTotal: egUnitsTotal, Unit: egBaseUnit + 20, StepDone: 32768, StepTotal: egUnitBytes, Attempt: 1, Phase: 4, State: 1, Touched: 1},
			}), "ep0")
			s.progressRecord(st, t0.Add(2*time.Second))

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal progress: %v (%s)", err, stderr.String())
			}
			gotEG := rec["eg"].(map[string]any)
			gotLI := rec["li"].(map[string]any)
			if rec["mode"] != tc.modeName ||
				gotEG["unit"].(float64) != float64(egBaseUnit+20) ||
				gotEG["step_total"].(float64) != float64(egUnitBytes) ||
				gotEG["units_total"].(float64) != float64(egUnitsTotal) ||
				gotLI["units_total"].(float64) != float64(liUnitsTotal) {
				t.Fatalf("unexpected Z9 progress legs: %s", stderr.String())
			}
		})
	}
}

func TestFlashForceCLIAndWireEncoding(t *testing.T) {
	cases := []struct {
		argv  []string
		name  string
		subop byte
		legs  bool
	}{
		{[]string{"flash", "--force", "eg", "EG.BIN"}, "flash --force eg", 10, false},
		{[]string{"flash", "eg", "--force", "EG.BIN"}, "flash --force eg", 10, false},
		{[]string{"flash", "eg", "EG.BIN", "--force"}, "flash --force eg", 10, false},
		{[]string{"flash", "--force", "li", "LI.BIN"}, "flash --force li", 11, false},
		{[]string{"flash", "--force", "both", "EG.BIN", "LI.BIN"}, "flash --force both", 12, true},
		{[]string{"flash", "both", "--force", "EG.BIN", "LI.BIN"}, "flash --force both", 12, true},
		{[]string{"flash", "eg", "EG.BIN"}, "flash eg", 4, false},
		{[]string{"flash", "li", "LI.BIN"}, "flash li", 5, false},
		{[]string{"flash", "both", "EG.BIN", "LI.BIN"}, "flash both", 6, true},
		{[]string{"flash", "--check", "eg", "EG.BIN"}, "flash --check eg", 7, false},
		{[]string{"flash", "--check", "li", "LI.BIN"}, "flash --check li", 8, false},
		{[]string{"flash", "--check", "both", "EG.BIN", "LI.BIN"}, "flash --check both", 9, false},
	}
	cfg := &config{idleTimeout: 5 * time.Second}
	for _, tc := range cases {
		c, err := parseCommand(tc.argv)
		if err != nil {
			t.Fatalf("%v: unexpected parse error: %v", tc.argv, err)
		}
		if f := prepare(c, cfg, nil); f != nil {
			t.Fatalf("%v: unexpected prepare failure: %+v", tc.argv, f)
		}
		if c.name != tc.name || c.opcode != opFlash || len(c.operands) == 0 || c.operands[0] != tc.subop {
			t.Fatalf("%v: got name=%q op=0x%02x subop=%v want name=%q subop=%d",
				tc.argv, c.name, c.opcode, c.operands, tc.name, tc.subop)
		}
		if c.wantsFlashLegs() != tc.legs {
			t.Fatalf("%v: wantsFlashLegs()=%v want %v", tc.argv, c.wantsFlashLegs(), tc.legs)
		}
	}

	// Invalid --force combinations must be rejected locally at parse time.
	for _, bad := range [][]string{
		{"flash", "--force"},
		{"flash", "--force", "--check", "eg", "EG.BIN"},
		{"flash", "--check", "--force", "both", "EG.BIN", "LI.BIN"},
		{"flash", "--force", "verify", "PKG.BIN"},
		{"flash", "--force", "scratch-eg", "12345678", "PKG.BIN"},
	} {
		if _, err := parseCommand(bad); err == nil {
			t.Fatalf("%v: expected usage error, got nil", bad)
		}
	}

	// View 3 force bit 3 decoded cleanly.
	v3 := parseView3FieldsForTest(t, encodeView3(view3{Schema: 1, Kind: 5, Mode: 1, Flags: 0x0b}))
	if v3["force"] != true || v3["active"] != true || v3["touched"] != true {
		t.Fatalf("expected force=true in view3 fields, got %+v", v3)
	}
}

func parseView3FieldsForTest(t *testing.T, b []byte) map[string]any {
	t.Helper()
	v, ok := parseView3(b)
	if !ok {
		t.Fatal("parseView3 failed")
	}
	return v.fields()
}

func TestFlashStageLabeledProgressDefaultAndForce(t *testing.T) {
	ep := epoch{gen: 21, nonce: testNonce}
	cfg := &config{progressInterval: time.Second, idleTimeout: 10 * time.Second, timeout: time.Minute}

	parseLines := func(buf *bytes.Buffer) []map[string]any {
		var out []map[string]any
		for _, ln := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			if len(ln) == 0 {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal(ln, &m); err != nil {
				t.Fatalf("bad progress JSON %q: %v", string(ln), err)
			}
			out = append(out, m)
		}
		return out
	}

	// 1) Default flash both: verify -> byte-weighted flashing N% -> flash done -> purge start -> purge done.
	var stderr bytes.Buffer
	s := &session{cfg: cfg, out: &output{stderr: &stderr}, ep: ep, hello: &helloInfo{Version: 1, Model: "Z9"}}
	c, err := parseCommand([]string{"flash", "both", "eg.bi", "li.bi"})
	if err != nil {
		t.Fatal(err)
	}
	if f := prepare(c, cfg, nil); f != nil {
		t.Fatal(f)
	}
	t0 := time.Now()
	st := &reqState{c: c, r: newResult(c), fg: 1, start: t0, last: t0}

	// Verify start + mid-verify whiteboard + verify good
	st.text = append(st.text, []byte("FLASH stage=verify input=li.bi status=start\r\n")...)
	s.consumeFlashText(st, t0.Add(100*time.Millisecond))
	s.onSnapshot(st, encodeView0(21, 21, 1, 1, opFlash, 3, 0, 1, 5000, 10000, 0, 0), "ep0")
	s.progressRecord(st, t0.Add(2*time.Second))
	st.text = append(st.text, []byte("check li.bi valid form=member bytes=10000 units=5 trailer=ok crc32=11223344\r\n")...)
	s.consumeFlashText(st, t0.Add(3*time.Second))
	st.text = append(st.text, []byte("check eg.bi valid form=member bytes=81920000 units=625 trailer=ok crc32=55667788\r\n")...)
	s.consumeFlashText(st, t0.Add(4*time.Second))

	// Flashing progress: LI 8760/8760 (17.9 MB) DONE + EG 0/625 (81.9 MB) -> byte-weighted ~18%, NOT 93%!
	s.onSnapshot(st, encodeView0(21, 21, 1, 1, opFlash, 7, 0, 1, 0, 131072, 8760, 8760+625), "ep0")
	s.onLegSnapshot(st, encodeView3(view3{
		Schema: 1, Kind: 5, Mode: 1, Flags: 0x03, JobSerial: 1, OriginGen: 21, OriginReq: 1, Activity: 7,
		LI: flashLeg{UnitsDone: 8760, UnitsTotal: 8760, StepDone: 2048, StepTotal: 2048, Phase: 6, State: 2, Touched: 1},
		EG: flashLeg{UnitsDone: 0, UnitsTotal: 625, Unit: 11, StepDone: 0, StepTotal: 131072, Phase: 1, State: 1, Touched: 1},
	}), "ep0")
	s.progressRecord(st, t0.Add(6*time.Second))

	// Flash done -> Purge start -> Purge done
	st.text = append(st.text, []byte("FLASH stage=flash status=done verified=000024a9 failures=00000000\r\nFLASH stage=purge status=start\r\nFLASH stage=purge status=done discarded=0000000c\r\n")...)
	s.consumeFlashText(st, t0.Add(8*time.Second))

	recs := parseLines(&stderr)
	wantMsgs := []string{
		"verifying input li.bi",
		"verifying input li.bi",
		"verifying input li.bi -> good",
		"verifying input eg.bi -> good",
		"flashing progress: 17%",
		"flash done",
		"purging revert history",
		"purge done",
	}
	if len(recs) != len(wantMsgs) {
		t.Fatalf("got %d progress lines, want %d:\n%s", len(recs), len(wantMsgs), stderr.String())
	}
	for i, want := range wantMsgs {
		if recs[i]["msg"] != want {
			t.Errorf("line %d: msg=%q want %q (%v)", i, recs[i]["msg"], want, recs[i])
		}
	}
	if recs[7]["discarded"].(float64) != 12 {
		t.Fatalf("expected discarded=12, got %v", recs[7]["discarded"])
	}

	// 2) Default flash verify error stops cleanly with "verifying input <name> -> error: <detail>".
	stderr.Reset()
	c2, _ := parseCommand([]string{"flash", "eg", "bad.bi"})
	prepare(c2, cfg, nil)
	st2 := &reqState{c: c2, r: newResult(c2), fg: 2, start: t0, last: t0}
	st2.text = append(st2.text, []byte("check bad.bi invalid encrypted package\r\n")...)
	s.consumeFlashText(st2, t0.Add(time.Second))
	recs2 := parseLines(&stderr)
	if len(recs2) != 1 || recs2[0]["msg"] != "verifying input bad.bi -> error: encrypted package" ||
		recs2[0]["stage"] != "verify" || recs2[0]["status"] != "error" {
		t.Fatalf("unexpected verify error progress: %s", stderr.String())
	}

	// 3) flash --force: suppresses WB_PLAN & WB_CLEANUP, emits ONLY flashing progress + flash done.
	stderr.Reset()
	c3, _ := parseCommand([]string{"flash", "--force", "eg", "raw.bi"})
	prepare(c3, cfg, nil)
	st3 := &reqState{c: c3, r: newResult(c3), fg: 3, start: t0, last: t0}
	s.onSnapshot(st3, encodeView0(21, 21, 3, 3, opFlash, 3, 0, 1, 1000, 2000, 0, 0), "ep0")
	s.progressRecord(st3, t0.Add(2*time.Second)) // WB_PLAN must be suppressed on --force
	s.onSnapshot(st3, encodeView0(21, 21, 3, 3, opFlash, 7, 0, 1, 65536, 131072, 1, 4), "ep0")
	s.progressRecord(st3, t0.Add(4*time.Second)) // (1*131072 + 65536) / (4*131072) = 37%
	st3.text = append(st3.text, []byte("FLASH stage=flash status=done verified=00000004 failures=00000000\r\n")...)
	s.consumeFlashText(st3, t0.Add(6*time.Second))
	recs3 := parseLines(&stderr)
	if len(recs3) != 2 ||
		recs3[0]["msg"] != "flashing progress: 37%" || recs3[0]["stage"] != "flash" ||
		recs3[1]["msg"] != "flash done" || recs3[1]["stage"] != "flash" {
		t.Fatalf("unexpected --force progress: %s", stderr.String())
	}
}
