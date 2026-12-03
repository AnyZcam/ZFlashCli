package main

// Optional developer extension following the existing raw CARD_PULL FIN CRC32.
func recordPullPerf(device map[string]any, ext []byte) {
	if len(ext) < 4 || string(ext[:4]) != "PUL1" {
		return
	}
	fields := [...]string{
		"tick_hz", "elapsed_ticks", "flags", "card_ticks", "card_usb_ticks",
		"crc32_ticks", "slot_copy_ticks", "slot_wait_ticks", "queued_ticks",
		"submit_ticks", "dma_ticks", "drain_ticks", "usb_ticks", "meta_ticks",
		"reads", "card_usb_calls", "crc_calls", "reserve_misses", "max_slots",
		"retired_chunks", "retired_bytes", "crc_hw",
	}
	if len(ext) != 4*(1+len(fields)) {
		device["perf_error"] = "invalid PUL1 length"
		return
	}
	counters := make(map[string]uint32, len(fields))
	for i, name := range fields {
		counters[name] = le.Uint32(ext[4+i*4:])
	}
	device["perf_pull"] = counters
}
