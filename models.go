package main

// Table-driven device model profiles keyed off the model string reported in
// SAP1 HELLO. Parameters mirror the firmware compile-time definitions in
// payload/nor.h, payload/nand.h, payload/nand_history.h, and
// payload/patch_regions.c.

const (
	defaultNANDPageBytes    = 2048
	defaultNANDManagedPages = 65536
	ndpMetaBytes            = 24
	ndpRecordBytes          = 16
)

type modelProfile struct {
	Name              string // canonical model name ("ZR", "Z8", "Z6III", "Zf", "Z5II", "Z9")
	PublishAlias      string // release display-model alias ("M1", "M2", "M3", "M4", "M5", "M7")
	CompatID          uint32 // SAPHIST2 / STATUS view 1 model compat ID
	NORWindowBytes    uint32 // NOR_BOUND (mapped NOR byte window)
	NORUnitBytes      uint32 // NOR_UNIT (erase unit size in bytes)
	NORBootEndBytes   uint32 // NOR_BOOT_END (boot/danger boundary in bytes)
	NOREGEndBytes     uint32 // NOR_EG_END (calibration/identity tail start in bytes)
	NANDPageBytes     uint32 // logical / main NAND page size in bytes
	NANDPagesPerBlock uint32 // physical pages per NAND erase block
	NANDManagedBlocks uint32 // managed FTL domain block count
	NANDManagedPages  uint32 // managed FTL domain page count
	HistoryFirstLPN   uint32 // HISTORY_FIRST (private archive start LPN)
	HistoryEndLPN     uint32 // HISTORY_END (private archive exclusive end LPN)
}

var modelProfiles = []modelProfile{
	{
		Name:              "ZR",
		PublishAlias:      "M1",
		CompatID:          1,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x20000,    // 128 KiB
		NORBootEndBytes:   0x160000,   // boot units 0..10, EG base unit 11
		NOREGEndBytes:     0x06400000, // tail units 800..1023
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
	{
		Name:              "Z8",
		PublishAlias:      "M2",
		CompatID:          2,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x10000,    // 64 KiB
		NORBootEndBytes:   0x160000,   // boot units 0..21, EG base unit 22
		NOREGEndBytes:     0x05980000, // tail units 1432..2047
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
	{
		Name:              "Z6III",
		PublishAlias:      "M3",
		CompatID:          3,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x20000,    // 128 KiB
		NORBootEndBytes:   0x160000,   // boot units 0..10, EG base unit 11
		NOREGEndBytes:     0x05980000, // tail units 716..1023
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
	{
		Name:              "Zf",
		PublishAlias:      "M4",
		CompatID:          4,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x10000,    // 64 KiB
		NORBootEndBytes:   0x160000,   // boot units 0..21, EG base unit 22
		NOREGEndBytes:     0x05980000, // tail units 1432..2047
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
	{
		Name:              "Z5II",
		PublishAlias:      "M5",
		CompatID:          5,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x10000,    // 64 KiB (provisional fail-closed; confirmed live via strap 0x0d151058.bit9)
		NORBootEndBytes:   0x160000,   // boot units 0..21, EG base unit 22
		NOREGEndBytes:     0x05980000, // tail units 1432..2047
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
	{
		Name:              "Z9",
		PublishAlias:      "M7",
		CompatID:          7,
		NORWindowBytes:    0x08000000, // 128 MiB
		NORUnitBytes:      0x20000,    // 128 KiB (live-confirmed Micron MT35XU01G 2c:5b:1b, strap 0x0d151058.bit9=1)
		NORBootEndBytes:   0x160000,   // boot units 0..10, EG base unit 11
		NOREGEndBytes:     0x05980000, // tail units 716..1023
		NANDPageBytes:     2048,
		NANDPagesPerBlock: 64,
		NANDManagedBlocks: 1024,
		NANDManagedPages:  65536,
		HistoryFirstLPN:   0xa740,
		HistoryEndLPN:     0xd740,
	},
}

// lookupModel resolves a HELLO-reported model string (dev name or publish
// display alias) to its table entry. Unknown strings return nil rather than
// assuming ZR geometry.
func lookupModel(reported string) *modelProfile {
	for i := range modelProfiles {
		p := &modelProfiles[i]
		if reported == p.Name || (p.PublishAlias != "" && reported == p.PublishAlias) {
			return p
		}
	}
	return nil
}

// lookupModelCompatID resolves the numeric model ID carried in STATUS view 1
// (SAPHIST2 compat ID). Unknown IDs return nil.
func lookupModelCompatID(id uint32) *modelProfile {
	if id == 0 {
		return nil
	}
	for i := range modelProfiles {
		if modelProfiles[i].CompatID == id {
			return &modelProfiles[i]
		}
	}
	return nil
}

func (p *modelProfile) norUnitCount() uint32 {
	if p == nil || p.NORUnitBytes == 0 {
		return 0
	}
	return p.NORWindowBytes / p.NORUnitBytes
}

func (p *modelProfile) norEGBaseUnit() uint32 {
	if p == nil || p.NORUnitBytes == 0 {
		return 0
	}
	return p.NORBootEndBytes / p.NORUnitBytes
}

func (p *modelProfile) norTailStartUnit() uint32 {
	if p == nil || p.NORUnitBytes == 0 {
		return 0
	}
	end := p.NOREGEndBytes
	if end == 0 || end > p.NORWindowBytes {
		end = p.NORWindowBytes
	}
	return end / p.NORUnitBytes
}

func (p *modelProfile) norIsDangerUnit(unit uint32) bool {
	return p != nil && (unit < p.norEGBaseUnit() || unit >= p.norTailStartUnit())
}

func (p *modelProfile) norUnitOffset(unit uint32) (uint32, bool) {
	if p == nil || p.NORUnitBytes == 0 || unit >= p.norUnitCount() {
		return 0, false
	}
	return unit * p.NORUnitBytes, true
}

func (p *modelProfile) norUnitForOffset(off uint32) (uint32, bool) {
	if p == nil || p.NORUnitBytes == 0 || off >= p.NORWindowBytes {
		return 0, false
	}
	return off / p.NORUnitBytes, true
}

func (p *modelProfile) norSpanInUnit(off, length uint32) bool {
	if p == nil || p.NORUnitBytes == 0 || length == 0 || off >= p.NORWindowBytes || length > p.NORWindowBytes-off {
		return false
	}
	return off/p.NORUnitBytes == (off+length-1)/p.NORUnitBytes
}

func (p *modelProfile) norEGMaxBytes() uint32 {
	if p == nil {
		return 0
	}
	end := p.NOREGEndBytes
	if end == 0 || end > p.NORWindowBytes {
		end = p.NORWindowBytes
	}
	if end <= p.NORBootEndBytes {
		return 0
	}
	return end - p.NORBootEndBytes
}

func (p *modelProfile) norUnitsForBytes(n uint64) uint32 {
	if p == nil || p.NORUnitBytes == 0 || n == 0 {
		return 0
	}
	u := uint64(p.NORUnitBytes)
	return uint32((n + u - 1) / u)
}

func (p *modelProfile) nandPageBytes() uint32 {
	if p != nil && p.NANDPageBytes != 0 {
		return p.NANDPageBytes
	}
	return defaultNANDPageBytes
}

func (p *modelProfile) nandManagedPages() uint32 {
	if p != nil && p.NANDManagedPages != 0 {
		return p.NANDManagedPages
	}
	return defaultNANDManagedPages
}

func (p *modelProfile) nandLIMaxBytes() uint64 {
	if p == nil {
		return 0
	}
	return uint64(p.HistoryFirstLPN) * uint64(p.nandPageBytes())
}

func (p *modelProfile) nandPagesForBytes(n uint64) uint32 {
	if n == 0 {
		return 0
	}
	pg := uint64(p.nandPageBytes())
	return uint32((n + pg - 1) / pg)
}

func (p *modelProfile) historyPages() uint32 {
	if p == nil || p.HistoryEndLPN <= p.HistoryFirstLPN {
		return 0
	}
	return p.HistoryEndLPN - p.HistoryFirstLPN
}

func (p *modelProfile) isHistoryLPN(lpn uint32) bool {
	return p != nil && lpn >= p.HistoryFirstLPN && lpn < p.HistoryEndLPN
}

func (p *modelProfile) ndpStride(format uint8) int {
	page := int(p.nandPageBytes())
	if format == fmtPhysical {
		return page + ndpMetaBytes + ndpRecordBytes
	}
	return page + ndpRecordBytes
}

func (p *modelProfile) fields() map[string]any {
	return map[string]any{
		"canonical":            p.Name,
		"compat_id":            p.CompatID,
		"nor_window_bytes":     p.NORWindowBytes,
		"nor_unit_bytes":       p.NORUnitBytes,
		"nor_units":            p.norUnitCount(),
		"nor_boot_end_bytes":   p.NORBootEndBytes,
		"nor_eg_end_bytes":     p.NOREGEndBytes,
		"nor_eg_base_unit":     p.norEGBaseUnit(),
		"nor_danger_units":     p.norEGBaseUnit(),
		"nor_tail_start_unit":  p.norTailStartUnit(),
		"nor_eg_max_bytes":     p.norEGMaxBytes(),
		"nand_page_bytes":      p.NANDPageBytes,
		"nand_pages_per_block": p.NANDPagesPerBlock,
		"nand_managed_blocks":  p.NANDManagedBlocks,
		"nand_managed_pages":   p.NANDManagedPages,
		"nand_li_max_bytes":    p.nandLIMaxBytes(),
		"history_first_lpn":    p.HistoryFirstLPN,
		"history_end_lpn":      p.HistoryEndLPN,
		"history_pages":        p.historyPages(),
	}
}
