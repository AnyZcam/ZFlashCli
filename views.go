package main

// Decoders for the STATUS views (spec "Status wire views and host
// behavior"). Bulk STATUS and EP0 carry identical view bytes. Every value is
// reported as the integer on the wire; enum names are added beside it.

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	view0Len = 48
	view1Len = 416
	view2Len = 200
	view3Len = 96
	view4Len = 112
)

func viewLen(view uint8) int {
	switch view {
	case 0:
		return view0Len
	case 1:
		return view1Len
	case 2:
		return view2Len
	case 3:
		return view3Len
	case 4:
		return view4Len
	}
	return 0
}

var (
	linkNames     = []string{"text", "await_hello", "bound_control", "body_rx", "body_tx", "epoch_fault"}
	activityNames = []string{"idle", "discovery", "mount", "plan_check", "await_consent", "recheck",
		"archive_root_io", "target_io", "verify", "transfer", "cleanup", "stopping"}
	archiveNames = []string{"unknown", "empty", "present", "degraded", "legacy", "orphan"}
	phaseNames   = []string{"unobserved", "INTENT", "PREPARED", "ACTIVE", "REVERTING", "CLEANUP"}
	resultNames  = []string{"unknown_or_running", "success", "failed", "cancelled", "recovery_required"}
	unitNames    = []string{"unknown", "bytes", "pages", "transaction_units", "worker_steps"}
	mountNames   = []string{"UNKNOWN", "MOUNTING", "READY", "NF_UNAVAILABLE", "FAILED", "INVALID",
		"DISABLED", "ARENA_UNAVAILABLE"}
	cardNames          = []string{"unknown", "unsupported", "unavailable", "mount_error", "mounted"}
	flashKindNames     = []string{"none", "scratch_eg", "scratch_li", "file_eg", "file_li", "file_both",
		"plugin_apply", "plugin_revert", "plugin_check"}
	flashModeNames     = []string{"none", "parallel", "sequential"}
	flashPhaseNames    = []string{"none", "erase", "scan", "blank", "program", "compare", "lwrite", "lread",
		"metadata", "precheck", "write", "verify"}
	flashLegStateNames = []string{"idle", "running", "done", "error", "cancelled"}
	buildProfileNames  = []string{"other", "N", "C2", "shell"}
)

func enumName(names []string, v uint8) string {
	if int(v) < len(names) {
		return names[v]
	}
	return fmt.Sprintf("reserved_%d", v)
}

// view0 is the 48-byte summary.
type view0 struct {
	Schema, Link, Operation, Activity        uint8
	Gen, JobGen, JobSerial                   uint32
	OriginID                                 uint16
	Archive, Phase, Result, Unit, B22, B23   uint8
	Error                                    int32
	StepDone, StepTotal, Done, Total, PgErrs uint32
}

func parseView0(b []byte) (view0, bool) {
	if len(b) != view0Len {
		return view0{}, false
	}
	return view0{Schema: b[0], Link: b[1], Operation: b[2], Activity: b[3],
		Gen: le.Uint32(b[4:8]), JobGen: le.Uint32(b[8:12]), JobSerial: le.Uint32(b[12:16]),
		OriginID: le.Uint16(b[16:18]), Archive: b[18], Phase: b[19], Result: b[20], Unit: b[21],
		B22: b[22], B23: b[23], Error: int32(le.Uint32(b[24:28])),
		StepDone: le.Uint32(b[28:32]), StepTotal: le.Uint32(b[32:36]), Done: le.Uint32(b[36:40]),
		Total: le.Uint32(b[40:44]), PgErrs: le.Uint32(b[44:48])}, true
}

func (v view0) fields() map[string]any {
	mount := v.B22 >> 4
	return map[string]any{
		"schema": v.Schema, "link": v.Link, "link_name": enumName(linkNames, v.Link),
		"operation": fmt.Sprintf("0x%02x", v.Operation),
		"activity":  v.Activity, "activity_name": enumName(activityNames, v.Activity),
		"generation": v.Gen, "job_generation": v.JobGen, "job_serial": v.JobSerial, "origin_id": v.OriginID,
		"archive": v.Archive, "archive_name": enumName(archiveNames, v.Archive),
		"durable_phase": v.Phase, "durable_phase_name": enumName(phaseNames, v.Phase),
		"result": v.Result, "result_name": enumName(resultNames, v.Result),
		"progress_unit": v.Unit, "progress_unit_name": enumName(unitNames, v.Unit),
		"rx_leases_held": v.B22 & 3, "rx_leases_quarantined": (v.B22 >> 2) & 3,
		"mount_state": mount, "mount_state_name": enumName(mountNames, mount), "mount_reason": v.B23 >> 2,
		"cancel_requested": v.B23&1 != 0, "detached": v.B23&2 != 0,
		"error": v.Error, "step_done": v.StepDone, "step_total": v.StepTotal,
		"done": v.Done, "total": v.Total, "page_errors": v.PgErrs,
	}
}

// view1Fields: section C's 416-byte transaction record. The spec gives the
// layout by offset but not every member name, so members are reported as
// positional arrays in declaration order, verbatim.
func view1Fields(b []byte) map[string]any {
	u64 := make([]uint64, 3)
	for i := range u64 {
		u64[i] = le.Uint64(b[8*i:])
	}
	u32 := make([]uint32, 14) // offsets 24..79; one of them is the signed error
	for i := range u32 {
		u32[i] = le.Uint32(b[24+4*i:])
	}
	u8 := make([]int, 8) // not []uint8: encoding/json would emit base64
	for i := range u8 {
		u8[i] = int(b[80+i])
	}
	regions := make([][2]uint32, 3)
	for i := range regions {
		regions[i] = [2]uint32{le.Uint32(b[136+8*i:]), le.Uint32(b[140+8*i:])}
	}
	m := map[string]any{
		"u64": u64, "u32": u32, "u8": u8,
		"transaction":    hex.EncodeToString(b[88:104]),
		"forward_sha256": hex.EncodeToString(b[104:136]),
		"regions":        regions,
		"name":           cstr(b[160:416]),
	}
	if p := lookupModelCompatID(u32[10]); p != nil {
		m["model_name"] = p.Name
	}
	return m
}

// view2Fields: the 200-byte INFO view.
func view2Fields(b []byte) map[string]any {
	u64 := func(o int) uint64 { return le.Uint64(b[o:]) }
	cpu := map[string]any{}
	for i, n := range []string{"current_el", "sctlr", "scr", "spsel", "daif", "vbar"} {
		cpu[n] = fmt.Sprintf("0x%016x", u64(152+8*i))
	}
	return map[string]any{
		"schema": b[0], "known_mask": b[1], "stale_mask": b[2],
		"card_status": b[3], "card_status_name": enumName(cardNames, b[3]),
		"nf_state": b[4], "nf_reason": b[5],
		"boot_mount_state": b[6], "boot_mount_state_name": enumName(mountNames, b[6]), "boot_mount_reason": b[7],
		"firmware": cstr(b[8:21]), "serial": cstr(b[21:30]),
		"mount_state": b[30], "mount_state_name": enumName(mountNames, b[30]), "mount_reason": b[31],
		"boot_sample_ms": u64(32), "card_sectors": u64(40), "fs_bytes": u64(48), "fs_free": u64(56),
		"dev_known_mask": le.Uint32(b[64:]), "strap": fmt.Sprintf("0x%08x", le.Uint32(b[68:])),
		"fatfs_result": int32(le.Uint32(b[72:])),
		"card_model": cstr(b[76:116]), "card_serial": cstr(b[116:136]), "card_firmware": cstr(b[136:144]),
		"battery_reason": b[144], "fatfs_type": b[145], "nor_poison": b[146], "crc_hw": b[147],
		"probe_ready": b[148], "nvme_ready": b[149], "usb_speed": b[150],
		"cpu": cpu,
	}
}

// flashLeg is one 40-byte leg record inside STATUS view 3.
type flashLeg struct {
	UnitsDone, UnitsTotal, Unit, StepDone, StepTotal uint32
	Attempt, Failures                                uint32
	Result, MediaError                               int32
	Phase, State, Touched, Reserved                  uint8
}

// progressLeg is the compact, key-ordered JSON object emitted per leg on
// stderr progress records during `flash both`.
type progressLeg struct {
	State      string `json:"state"`
	UnitsDone  uint32 `json:"units_done"`
	UnitsTotal uint32 `json:"units_total"`
	Unit       uint32 `json:"unit"`
	Phase      string `json:"phase"`
	StepDone   uint32 `json:"step_done"`
	StepTotal  uint32 `json:"step_total"`
	Attempt    uint32 `json:"attempt"`
	Failures   uint32 `json:"failures"`
	Touched    bool   `json:"touched,omitempty"`
	Result     int32  `json:"result,omitempty"`
	MediaError int32  `json:"media_error,omitempty"`
}

// view3 is the 96-byte flash per-leg progress view.
type view3 struct {
	Schema, Kind, Mode, Flags uint8
	JobSerial, OriginGen      uint32
	OriginReq                 uint16
	Activity, Result          uint8
	LI, EG                    flashLeg
}

func parseFlashLeg(b []byte) flashLeg {
	return flashLeg{
		UnitsDone:  le.Uint32(b[0:4]),
		UnitsTotal: le.Uint32(b[4:8]),
		Unit:       le.Uint32(b[8:12]),
		StepDone:   le.Uint32(b[12:16]),
		StepTotal:  le.Uint32(b[16:20]),
		Attempt:    le.Uint32(b[20:24]),
		Failures:   le.Uint32(b[24:28]),
		Result:     int32(le.Uint32(b[28:32])),
		MediaError: int32(le.Uint32(b[32:36])),
		Phase:      b[36],
		State:      b[37],
		Touched:    b[38],
		Reserved:   b[39],
	}
}

func parseView3(b []byte) (view3, bool) {
	if len(b) != view3Len {
		return view3{}, false
	}
	return view3{
		Schema:    b[0],
		Kind:      b[1],
		Mode:      b[2],
		Flags:     b[3],
		JobSerial: le.Uint32(b[4:8]),
		OriginGen: le.Uint32(b[8:12]),
		OriginReq: le.Uint16(b[12:14]),
		Activity:  b[14],
		Result:    b[15],
		LI:        parseFlashLeg(b[16:56]),
		EG:        parseFlashLeg(b[56:96]),
	}, true
}

func (l flashLeg) progress() progressLeg {
	return progressLeg{
		State:      enumName(flashLegStateNames, l.State),
		UnitsDone:  l.UnitsDone,
		UnitsTotal: l.UnitsTotal,
		Unit:       l.Unit,
		Phase:      enumName(flashPhaseNames, l.Phase),
		StepDone:   l.StepDone,
		StepTotal:  l.StepTotal,
		Attempt:    l.Attempt,
		Failures:   l.Failures,
		Touched:    l.Touched != 0,
		Result:     l.Result,
		MediaError: l.MediaError,
	}
}

func (l flashLeg) fields() map[string]any {
	return map[string]any{
		"units_done":  l.UnitsDone,
		"units_total": l.UnitsTotal,
		"unit":        l.Unit,
		"step_done":   l.StepDone,
		"step_total":  l.StepTotal,
		"attempt":     l.Attempt,
		"failures":    l.Failures,
		"result":      l.Result,
		"media_error": l.MediaError,
		"phase":       l.Phase,
		"phase_name":  enumName(flashPhaseNames, l.Phase),
		"state":       l.State,
		"state_name":  enumName(flashLegStateNames, l.State),
		"touched":     l.Touched != 0,
	}
}

func (v view3) fields() map[string]any {
	return map[string]any{
		"schema":           v.Schema,
		"kind":             v.Kind,
		"kind_name":        enumName(flashKindNames, v.Kind),
		"mode":             v.Mode,
		"mode_name":        enumName(flashModeNames, v.Mode),
		"active":           v.Flags&1 != 0,
		"touched":          v.Flags&2 != 0,
		"cancel_requested": v.Flags&4 != 0,
		"force":            v.Flags&8 != 0,
		"job_serial":       v.JobSerial,
		"job_generation":   v.OriginGen,
		"origin_id":        v.OriginReq,
		"activity":         v.Activity,
		"activity_name":    enumName(activityNames, v.Activity),
		"result":           v.Result,
		"result_name":      enumName(resultNames, v.Result),
		"li":               v.LI.fields(),
		"eg":               v.EG.fields(),
	}
}

// view4 is the 112-byte baked build-identity view published at boot.
type view4 struct {
	Schema, Flags, Profile uint8
	UTCEpoch               uint64
	GitSHA1                [20]byte
	InputsSHA256           [32]byte
	UTCISO                 string
	Model                  string
}

func parseView4(b []byte) (view4, bool) {
	if len(b) != view4Len {
		return view4{}, false
	}
	v := view4{
		Schema:   b[0],
		Flags:    b[1],
		Profile:  b[2],
		UTCEpoch: le.Uint64(b[8:16]),
		UTCISO:   cstr(b[68:92]),
		Model:    cstr(b[92:108]),
	}
	copy(v.GitSHA1[:], b[16:36])
	copy(v.InputsSHA256[:], b[36:68])
	return v, true
}

func (v view4) fields() map[string]any {
	dirty := v.Flags&1 != 0
	gitValid := v.Flags&2 != 0
	inputsValid := v.Flags&4 != 0
	release := v.Flags&64 != 0
	gitHash, gitShort := "", ""
	product, version := "", ""
	if release && !gitValid {
		releaseLabel := cstr(v.GitSHA1[:])
		if p, ver, ok := strings.Cut(releaseLabel, " "); ok {
			product, version = p, ver
		} else {
			product = releaseLabel
		}
	} else if gitValid {
		gitHash = hex.EncodeToString(v.GitSHA1[:])
		gitShort = gitHash[:8]
		if dirty {
			gitShort += "+dirty"
		}
	} else {
		gitShort = "unknown"
	}
	inputsHash, inputsShort := "", ""
	if inputsValid {
		inputsHash = hex.EncodeToString(v.InputsSHA256[:])
		inputsShort = inputsHash[:8]
	}
	buildUTC := v.UTCISO
	if buildUTC == "" && v.UTCEpoch > 0 {
		buildUTC = time.Unix(int64(v.UTCEpoch), 0).UTC().Format(time.RFC3339)
	}
	m := map[string]any{
		"schema":          v.Schema,
		"flags":           v.Flags,
		"dirty":           dirty,
		"git_valid":       gitValid,
		"inputs_valid":    inputsValid,
		"dev_extract":     v.Flags&8 != 0,
		"text_shell":      v.Flags&16 != 0,
		"wcid":            v.Flags&32 != 0,
		"profile":         v.Profile,
		"profile_name":    enumName(buildProfileNames, v.Profile),
		"model":           v.Model,
		"git_hash":        gitHash,
		"git_short":       gitShort,
		"inputs_hash":     inputsHash,
		"inputs_short":    inputsShort,
		"build_utc":       buildUTC,
		"build_utc_epoch": v.UTCEpoch,
	}
	if release {
		m["release"] = true
		if product != "" {
			m["product"] = product
		}
		if version != "" {
			m["version"] = version
		}
		if len(buildUTC) >= 10 {
			m["build_date"] = buildUTC[:10]
		}
	}
	return m
}

// viewFields validates a view's length and decodes it. The raw bytes are
// always included as "hex", so nothing is lost if a name is wrong.
func viewFields(view uint8, b []byte) (map[string]any, error) {
	want := viewLen(view)
	if want == 0 {
		return nil, protoErr("unknown STATUS view %d", view)
	}
	if len(b) != want {
		return nil, protoErr("STATUS view %d is %d bytes, need %d", view, len(b), want)
	}
	var m map[string]any
	switch view {
	case 0:
		v, _ := parseView0(b)
		m = v.fields()
	case 1:
		m = view1Fields(b)
	case 2:
		m = view2Fields(b)
	case 3:
		v, _ := parseView3(b)
		m = v.fields()
	default:
		v, _ := parseView4(b)
		m = v.fields()
	}
	m["view"] = view
	m["hex"] = hex.EncodeToString(b)
	return m, nil
}

// cstr returns the bytes before the first NUL, with trailing spaces removed.
func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimRight(string(b), " ")
}
