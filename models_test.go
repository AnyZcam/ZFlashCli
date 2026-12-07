package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestModelProfileLookupAndGeometry(t *testing.T) {
	zr := lookupModel("ZR")
	if zr == nil {
		t.Fatal("ZR model missing")
	}
	if m1 := lookupModel("M1"); m1 != zr {
		t.Fatalf("M1 publish alias did not resolve to ZR: %+v", m1)
	}
	z8 := lookupModel("Z8")
	if z8 == nil {
		t.Fatal("Z8 model missing")
	}
	if m2 := lookupModel("M2"); m2 != z8 {
		t.Fatalf("M2 publish alias did not resolve to Z8: %+v", m2)
	}
	z6iii := lookupModel("Z6III")
	if z6iii == nil {
		t.Fatal("Z6III model missing")
	}
	if m3 := lookupModel("M3"); m3 != z6iii {
		t.Fatalf("M3 publish alias did not resolve to Z6III: %+v", m3)
	}
	zfModel := lookupModel("Zf")
	if zfModel == nil {
		t.Fatal("Zf model missing")
	}
	if m4 := lookupModel("M4"); m4 != zfModel {
		t.Fatalf("M4 publish alias did not resolve to Zf: %+v", m4)
	}
	z5ii := lookupModel("Z5II")
	if z5ii == nil {
		t.Fatal("Z5II model missing")
	}
	if m5 := lookupModel("M5"); m5 != z5ii {
		t.Fatalf("M5 publish alias did not resolve to Z5II: %+v", m5)
	}
	z9 := lookupModel("Z9")
	if z9 == nil {
		t.Fatal("Z9 model missing")
	}
	if m7 := lookupModel("M7"); m7 != z9 {
		t.Fatalf("M7 publish alias did not resolve to Z9: %+v", m7)
	}

	// Unknown and wrong-case model strings must return nil (never silently assume ZR).
	for _, unknown := range []string{"", "zr", "z8", "z6iii", "zf", "ZF", "z5ii", "Z5_2", "z9", "M6", "M8", "UNKNOWN"} {
		if got := lookupModel(unknown); got != nil {
			t.Errorf("lookupModel(%q) = %+v, want nil", unknown, got)
		}
	}

	// Compat IDs match payload/sappatch.c patch_model_compat_id().
	if lookupModelCompatID(1) != zr || lookupModelCompatID(2) != z8 ||
		lookupModelCompatID(3) != z6iii || lookupModelCompatID(4) != zfModel ||
		lookupModelCompatID(5) != z5ii || lookupModelCompatID(7) != z9 {
		t.Fatal("compat ID lookup mismatch for ZR/Z8/Z6III/Zf/Z5II/Z9")
	}
	for _, id := range []uint32{0, 6, 8, 99} {
		if got := lookupModelCompatID(id); got != nil {
			t.Errorf("lookupModelCompatID(%d) = %+v, want nil", id, got)
		}
	}

	// Verify ZR, Z8, Z6III, and Zf table geometry against firmware definitions.
	if zr.NORUnitBytes != 0x20000 || zr.norUnitCount() != 1024 || zr.norEGBaseUnit() != 11 ||
		zr.norTailStartUnit() != 800 || zr.norEGMaxBytes() != 0x062a0000 ||
		zr.norUnitsForBytes(0x5412ca5) != 673 ||
		zr.nandPagesForBytes(0x1a1c000) != 13368 || zr.historyPages() != 0x3000 {
		t.Fatalf("unexpected ZR geometry: %+v", zr)
	}
	if z8.NORUnitBytes != 0x10000 || z8.norUnitCount() != 2048 || z8.norEGBaseUnit() != 22 ||
		z8.norTailStartUnit() != 1432 || z8.norEGMaxBytes() != 0x05820000 ||
		z8.norUnitsForBytes(0x4e0495d) != 1249 ||
		z8.nandPagesForBytes(0xf17000) != 7726 || z8.historyPages() != 0x3000 {
		t.Fatalf("unexpected Z8 geometry: %+v", z8)
	}
	if z6iii.NORUnitBytes != 0x20000 || z6iii.norUnitCount() != 1024 || z6iii.norEGBaseUnit() != 11 ||
		z6iii.norTailStartUnit() != 716 || z6iii.norEGMaxBytes() != 0x05820000 ||
		z6iii.norUnitsForBytes(0x54b719d) != 678 ||
		z6iii.nandPagesForBytes(0x1a1f000) != 13374 || z6iii.historyPages() != 0x3000 {
		t.Fatalf("unexpected Z6III geometry: %+v", z6iii)
	}
	if zfModel.NORUnitBytes != 0x10000 || zfModel.norUnitCount() != 2048 || zfModel.norEGBaseUnit() != 22 ||
		zfModel.norTailStartUnit() != 1432 || zfModel.norEGMaxBytes() != 0x05820000 ||
		zfModel.norUnitsForBytes(0x4b7a595) != 1208 ||
		zfModel.nandPagesForBytes(0x19fe000) != 13308 || zfModel.historyPages() != 0x3000 {
		t.Fatalf("unexpected Zf geometry: %+v", zfModel)
	}
	if z5ii.NORUnitBytes != 0x10000 || z5ii.norUnitCount() != 2048 || z5ii.norEGBaseUnit() != 22 ||
		z5ii.norTailStartUnit() != 1432 || z5ii.norEGMaxBytes() != 0x05820000 ||
		z5ii.norUnitsForBytes(0x4c57975) != 1222 ||
		z5ii.nandPagesForBytes(0x1a1c800) != 13369 || z5ii.historyPages() != 0x3000 {
		t.Fatalf("unexpected Z5II geometry: %+v", z5ii)
	}
	if z9.NORUnitBytes != 0x20000 || z9.norUnitCount() != 1024 || z9.norEGBaseUnit() != 11 ||
		z9.norTailStartUnit() != 716 || z9.norEGMaxBytes() != 0x05820000 ||
		z9.norUnitsForBytes(0x4e0878d) != 625 ||
		z9.nandPagesForBytes(0x111c000) != 8760 || z9.historyPages() != 0x3000 {
		t.Fatalf("unexpected Z9 geometry: %+v", z9)
	}

	// Verify fields() reports consistent model-specific keys.
	zf := z8.fields()
	if zf["canonical"] != "Z8" || zf["compat_id"] != uint32(2) ||
		zf["nor_unit_bytes"] != uint32(65536) || zf["nor_units"] != uint32(2048) ||
		zf["nor_eg_base_unit"] != uint32(22) || zf["nor_danger_units"] != uint32(22) ||
		zf["nor_tail_start_unit"] != uint32(1432) || zf["nor_eg_end_bytes"] != uint32(0x05980000) ||
		zf["nand_page_bytes"] != uint32(2048) || zf["nand_managed_pages"] != uint32(65536) ||
		zf["history_first_lpn"] != uint32(0xa740) || zf["history_end_lpn"] != uint32(0xd740) {
		t.Fatalf("unexpected Z8 fields: %+v", zf)
	}
	z6f := z6iii.fields()
	if z6f["canonical"] != "Z6III" || z6f["compat_id"] != uint32(3) ||
		z6f["nor_unit_bytes"] != uint32(131072) || z6f["nor_units"] != uint32(1024) ||
		z6f["nor_eg_base_unit"] != uint32(11) || z6f["nor_danger_units"] != uint32(11) ||
		z6f["nor_tail_start_unit"] != uint32(716) || z6f["nor_eg_end_bytes"] != uint32(0x05980000) ||
		z6f["nor_eg_max_bytes"] != uint32(0x05820000) ||
		z6f["nand_page_bytes"] != uint32(2048) || z6f["nand_managed_pages"] != uint32(65536) ||
		z6f["history_first_lpn"] != uint32(0xa740) || z6f["history_end_lpn"] != uint32(0xd740) {
		t.Fatalf("unexpected Z6III fields: %+v", z6f)
	}
	zff := zfModel.fields()
	if zff["canonical"] != "Zf" || zff["compat_id"] != uint32(4) ||
		zff["nor_unit_bytes"] != uint32(65536) || zff["nor_units"] != uint32(2048) ||
		zff["nor_eg_base_unit"] != uint32(22) || zff["nor_danger_units"] != uint32(22) ||
		zff["nor_tail_start_unit"] != uint32(1432) || zff["nor_eg_end_bytes"] != uint32(0x05980000) ||
		zff["nor_eg_max_bytes"] != uint32(0x05820000) ||
		zff["nand_page_bytes"] != uint32(2048) || zff["nand_managed_pages"] != uint32(65536) ||
		zff["history_first_lpn"] != uint32(0xa740) || zff["history_end_lpn"] != uint32(0xd740) {
		t.Fatalf("unexpected Zf fields: %+v", zff)
	}
	z5f := z5ii.fields()
	if z5f["canonical"] != "Z5II" || z5f["compat_id"] != uint32(5) ||
		z5f["nor_unit_bytes"] != uint32(65536) || z5f["nor_units"] != uint32(2048) ||
		z5f["nor_eg_base_unit"] != uint32(22) || z5f["nor_danger_units"] != uint32(22) ||
		z5f["nor_tail_start_unit"] != uint32(1432) || z5f["nor_eg_end_bytes"] != uint32(0x05980000) ||
		z5f["nor_eg_max_bytes"] != uint32(0x05820000) ||
		z5f["nand_page_bytes"] != uint32(2048) || z5f["nand_managed_pages"] != uint32(65536) ||
		z5f["history_first_lpn"] != uint32(0xa740) || z5f["history_end_lpn"] != uint32(0xd740) {
		t.Fatalf("unexpected Z5II fields: %+v", z5f)
	}
	z9f := z9.fields()
	if z9f["canonical"] != "Z9" || z9f["compat_id"] != uint32(7) ||
		z9f["nor_unit_bytes"] != uint32(131072) || z9f["nor_units"] != uint32(1024) ||
		z9f["nor_eg_base_unit"] != uint32(11) || z9f["nor_danger_units"] != uint32(11) ||
		z9f["nor_tail_start_unit"] != uint32(716) || z9f["nor_eg_end_bytes"] != uint32(0x05980000) ||
		z9f["nor_eg_max_bytes"] != uint32(0x05820000) ||
		z9f["nand_page_bytes"] != uint32(2048) || z9f["nand_managed_pages"] != uint32(65536) ||
		z9f["history_first_lpn"] != uint32(0xa740) || z9f["history_end_lpn"] != uint32(0xd740) {
		t.Fatalf("unexpected Z9 fields: %+v", z9f)
	}
}

func TestNORUnitMathZRvsZ8(t *testing.T) {
	zr := lookupModel("ZR")
	z8 := lookupModel("Z8")

	// Unit 1 offset: 0x20000 on ZR vs 0x10000 on Z8.
	if off, ok := zr.norUnitOffset(1); !ok || off != 0x20000 {
		t.Fatalf("ZR unit 1 offset = 0x%x (%v), want 0x20000", off, ok)
	}
	if off, ok := z8.norUnitOffset(1); !ok || off != 0x10000 {
		t.Fatalf("Z8 unit 1 offset = 0x%x (%v), want 0x10000", off, ok)
	}

	// 0x160000 (NOR_BOOT_END) maps to unit 11 on ZR and unit 22 on Z8.
	if u, ok := zr.norUnitForOffset(0x160000); !ok || u != 11 {
		t.Fatalf("ZR unit(0x160000) = %d (%v), want 11", u, ok)
	}
	if u, ok := z8.norUnitForOffset(0x160000); !ok || u != 22 {
		t.Fatalf("Z8 unit(0x160000) = %d (%v), want 22", u, ok)
	}

	// Danger boundaries: boot + calibration/identity tail per model.
	z6iii := lookupModel("Z6III")
	if !zr.norIsDangerUnit(10) || zr.norIsDangerUnit(11) || zr.norIsDangerUnit(799) || !zr.norIsDangerUnit(800) {
		t.Fatal("ZR danger boundary mismatch")
	}
	if !z8.norIsDangerUnit(11) || !z8.norIsDangerUnit(21) || z8.norIsDangerUnit(22) || z8.norIsDangerUnit(1431) || !z8.norIsDangerUnit(1432) {
		t.Fatal("Z8 danger boundary mismatch")
	}
	if !z6iii.norIsDangerUnit(0) || !z6iii.norIsDangerUnit(10) || z6iii.norIsDangerUnit(11) || z6iii.norIsDangerUnit(715) || !z6iii.norIsDangerUnit(716) {
		t.Fatal("Z6III danger boundary mismatch")
	}

	// Upper unit bounds: 1024 units on ZR vs 2048 on Z8.
	if _, ok := zr.norUnitOffset(1024); ok {
		t.Fatal("ZR accepted unit 1024")
	}
	if off, ok := z8.norUnitOffset(1024); !ok || off != 0x04000000 {
		t.Fatalf("Z8 unit 1024 = 0x%x (%v), want 0x04000000", off, ok)
	}
	if off, ok := z8.norUnitOffset(2047); !ok || off != 0x07ff0000 {
		t.Fatalf("Z8 unit 2047 = 0x%x (%v), want 0x07ff0000", off, ok)
	}
	if _, ok := z8.norUnitOffset(2048); ok {
		t.Fatal("Z8 accepted unit 2048")
	}

	// Single-unit span containment diverges at the 64 KiB boundary.
	if !zr.norSpanInUnit(0, 0x20000) || z8.norSpanInUnit(0, 0x20000) {
		t.Fatal("128 KiB span at 0 must fit ZR unit 0 and reject Z8")
	}
	if !zr.norSpanInUnit(0x08000, 0x10000) || z8.norSpanInUnit(0x08000, 0x10000) {
		t.Fatal("64 KiB span at 0x8000 must fit ZR unit 0 and cross Z8 unit boundary")
	}
	if !z8.norSpanInUnit(0, 0x10000) || !z8.norSpanInUnit(0x10000, 0x10000) {
		t.Fatal("64 KiB aligned spans must fit Z8 units")
	}
	if z8.norSpanInUnit(0x07ff8000, 0x10000) || z8.norSpanInUnit(0, 0) {
		t.Fatal("out-of-window or zero-length span accepted")
	}

	// Private NAND history LPN boundaries.
	if z8.isHistoryLPN(0xa73f) || !z8.isHistoryLPN(0xa740) || !z8.isHistoryLPN(0xd73f) || z8.isHistoryLPN(0xd740) {
		t.Fatal("Z8 history LPN bounds mismatch")
	}
}

func TestView1ModelNameDecode(t *testing.T) {
	makeView1 := func(compatModel uint32) []byte {
		b := make([]byte, view1Len)
		// u32[10] sits at offset 24 + 4*10 = 64 (payload/client_whiteboard.c).
		le.PutUint32(b[24+4*10:], compatModel)
		copy(b[160:], "demo.zplugin")
		return b
	}
	for _, tc := range []struct {
		id       uint32
		wantName string
		hasKey   bool
	}{
		{0, "", false},
		{1, "ZR", true},
		{2, "Z8", true},
		{3, "Z6III", true},
		{4, "Zf", true},
		{5, "Z5II", true},
		{6, "", false},
		{7, "Z9", true},
		{99, "", false},
	} {
		m, err := viewFields(1, makeView1(tc.id))
		if err != nil {
			t.Fatalf("viewFields(1) id=%d: %v", tc.id, err)
		}
		got, ok := m["model_name"]
		if ok != tc.hasKey || (ok && got != tc.wantName) {
			t.Fatalf("view1 model id=%d: got (%v, %v), want (%q, %v)", tc.id, got, ok, tc.wantName, tc.hasKey)
		}
	}
}

func TestReadyAndNativeDrivenByModelProfile(t *testing.T) {
	z8 := lookupModel("Z8")
	// Z8 physical full domain (65536 pages, stride 2088).
	natZ8 := []byte{dirToHost, fmtPhysical, 0x06, 2, 1, 0, 0, 0}
	natZ8 = le.AppendUint64(natZ8, nativeWireBytes(65536, z8.ndpStride(fmtPhysical)))
	natZ8 = le.AppendUint32(natZ8, 0)
	natZ8 = le.AppendUint32(natZ8, 65536)
	natZ8 = le.AppendUint32(natZ8, 1)
	natZ8 = le.AppendUint32(natZ8, 0xabcdef01)
	if r, err := parseReadyForModel(natZ8, z8); err != nil || r.Pages != 65536 {
		t.Fatalf("Z8 parseReadyForModel failed: %+v %v", r, err)
	}

	// Custom synthetic model with smaller managed domain (128 pages) and 4096 B pages
	// proves parseReadyForModel and copyNativeForModel consume table geometry,
	// not hardcoded ZR constants.
	custom := &modelProfile{
		Name:             "SYNTH",
		NANDPageBytes:    4096,
		NANDManagedPages: 128,
	}
	if custom.ndpStride(fmtPhysical) != 4136 || custom.ndpStride(fmtLogical) != 4112 {
		t.Fatalf("custom strides: phys=%d log=%d", custom.ndpStride(fmtPhysical), custom.ndpStride(fmtLogical))
	}
	overCap := []byte{dirToHost, fmtLogical, 0x06, 2, 1, 0, 0, 0}
	overCap = le.AppendUint64(overCap, nativeWireBytes(129, custom.ndpStride(fmtLogical)))
	overCap = le.AppendUint32(overCap, 0)
	overCap = le.AppendUint32(overCap, 129)
	overCap = le.AppendUint32(overCap, 1)
	overCap = le.AppendUint32(overCap, 1)
	if _, err := parseReadyForModel(overCap, custom); err == nil {
		t.Fatal("parseReadyForModel accepted page count above model NANDManagedPages")
	}

	// Copy a synthetic 3-page logical stream with 4096 B page stride (4112 B).
	stride := custom.ndpStride(fmtLogical)
	body := buildNative(3, stride, -1)
	ep := epoch{gen: 5, nonce: testNonce}
	fin := deviceFrame(kindFIN, finOK, 2, ep, make([]byte, 12+32))
	rd := readyInfo{Format: fmtLogical, Pages: 3, WireBytes: nativeWireBytes(3, stride)}
	var sink bytes.Buffer
	br := bufio.NewReaderSize(bytes.NewReader(append(append([]byte(nil), body...), fin...)), 64<<10)
	end := copyNativeForModel(&sink, br, 2, ep, rd, custom)
	if end.err != nil || end.end != 1 || !bytes.Equal(sink.Bytes(), body) {
		t.Fatalf("copyNativeForModel custom stride failed: %+v (%d/%d bytes)", end, sink.Len(), len(body))
	}
}

func TestDevAndReleaseVersionStringsDistinguishable(t *testing.T) {
	devClean := formatVersionString("sapp", "0.1.0", "dev", "7c6e88218f325d6a", false)
	if devClean != "sapp 0.1.0-dev+7c6e8821 (SAP1 v1)" {
		t.Fatalf("devClean = %q", devClean)
	}
	devDirty := formatVersionString("sapp", "0.1.0", "dev", "7c6e88218f325d6a", true)
	if devDirty != "sapp 0.1.0-dev+7c6e8821-dirty (SAP1 v1)" {
		t.Fatalf("devDirty = %q", devDirty)
	}
	devNoVCS := formatVersionString("sapp", "0.1.0", "dev", "", false)
	if devNoVCS != "sapp 0.1.0-dev (SAP1 v1)" {
		t.Fatalf("devNoVCS = %q", devNoVCS)
	}
	rel := formatVersionString("zfc", "0.2.0", "release", "7c6e88218f325d6a", true)
	if rel != "zfc 0.2.0 (SAP1 v1)" {
		t.Fatalf("release = %q", rel)
	}
	if !strings.Contains(versionString(), "-dev") {
		t.Fatalf("default dev build versionString() must be distinguishable: %q", versionString())
	}
}
