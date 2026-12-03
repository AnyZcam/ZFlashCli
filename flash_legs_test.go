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
