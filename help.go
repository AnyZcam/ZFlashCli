package main

import (
	"fmt"
	"sort"
	"strings"
)

// A help request ends argument parsing before file preparation or device access.
type helpRequest string

func (h helpRequest) Error() string { return "help requested for " + string(h) }

const numericForms = "Numeric operands accept decimal, 0x hex, 0o octal or 0b binary. A leading zero also selects octal."

func (sp *opSpec) syntax() string {
	s := sp.name
	args := schemaText(sp.schema, false)
	if sp.defaultsToBasename() {
		args = "[" + args + "]"
	}
	if args != "" {
		s += " " + args
	}
	flags := sp.flags()
	if flags["in"] && sp.stageOp == 0 {
		s += " --in PATH"
	}
	if flags["out"] {
		s += " --out PATH"
	}
	return s
}

func (sp *opSpec) uploadSyntax() string {
	s := sp.syntax()
	// Every stageable schema ends in its card basename, which defaults
	// to the local filename in the --upload form.
	i := strings.LastIndexByte(s, ' ')
	return s[:i] + " [" + s[i+1:] + "] --upload --in PATH"
}

func usage() string {
	var b strings.Builder
	b.WriteString(`zfc — SAP1 v1 client

Usage: zfc [GLOBAL FLAGS] COMMAND [FLAGS] [OPERANDS] [+ COMMAND ...]
       zfc help [COMMAND]
       zfc COMMAND --help

Help is local. Run zfc hello to see which operations the connected build advertises.
Use --upload --in PATH on check, install or a named flash subcommand to stage the file first.

Session and host commands
  hello                             Show the negotiated model, build and capabilities.
  status [<view>] [--ep0]           Read device status. Views 0/1/2/3/4 select summary/history/info/flash/build.
  raw <opcode> [<typed_operand>...] Supply explicitly typed wire operands.
  batch COMMAND ... --next ...      Run several commands in one connection.
  help [<command>]                  Show the index or one command's accepted forms.

Operations by wire schema
  Brackets enclose an optional group. N, SHA, BCRC and DATA come from --in.
`)
	groups := make(map[string][]*opSpec)
	for i := range registry {
		sp := &registry[i]
		layout := schemaText(sp.schema, true)
		groups[layout] = append(groups[layout], sp)
	}
	var layouts []string
	for layout := range groups {
		layouts = append(layouts, layout)
	}
	sort.Strings(layouts)
	for _, layout := range layouts {
		label := layout
		if label == "" {
			label = "No operands"
		}
		fmt.Fprintf(&b, "\n  %s\n", label)
		for _, sp := range groups[layout] {
			fmt.Fprintf(&b, "    0x%02x  %s", sp.code, sp.syntax())
			if len(sp.aliases) > 0 {
				fmt.Fprintf(&b, "  (%s)", strings.Join(sp.aliases, ", "))
			}
			if !sp.ro {
				b.WriteString("  [mutating]")
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString(`
Global flags (before the command)
  --tty PATH              Serial port name or path, e.g. COM3 or /dev/tty.usbmodem1234
                          Uses $SAPP_TTY when set. The Linux fallback is ` + linuxDefaultTTY + `
                          On macOS and Windows supply the port name or set SAPP_TTY.
  --lock PATH             $SAPP_LOCK or the per-device lock in the temporary directory
  --connect-timeout D     open, lock and HELLO (default 5s)
  --idle-timeout D        no verified I/O or device progress (default 120s)
  --timeout D             whole request (default 2h)
  --recover-timeout D     HELLO and STATUS after a failure (default 10s)
  --progress-interval D   progress interval (default 1s)
  --poll-interval D       EP0 poll interval (default 500ms)
  --no-progress  --no-recover  --no-ep0  --keep-going  --text  -v
  --help, -h     --version

Command options can come before or after operands. Use -- before a name starting with a dash.
Device commands write JSON results to stdout and diagnostics to stderr.
With --out -, stdout carries only the stream. Each command in a batch waits for
the previous one to finish. Exit codes are 0 success, 1 device/verification,
2 usage/local, 3 transport/protocol, 4 timeout/busy, 5 consent, 130 interrupted.
`)
	return b.String()
}

func helpPage(topic string) (string, error) {
	switch topic {
	case "":
		return usage(), nil
	case "help":
		return "Usage: zfc help [<command>]\n       zfc <command> --help\n\nUse a command name or alias. Omit the name for the full index.\n", nil
	case "batch":
		return `Usage: zfc batch <command> [args...] --next <command> [args...]
       zfc <command> [args...] + <command> [args...]

Run several commands sequentially on one serial connection, one lock acquisition,
and one negotiated SAP1 HELLO epoch.

Flags:
  --next, +              Command separator (must appear immediately after each
                         command's operands).
  --keep-going           Global flag (before "batch"). Continue to remaining
                         commands after a device/consent refusal (exit 1 or 5)
                         while the session remains alive. Transport/timeout
                         failures always stop the batch.

Greedy-operand trap:
  Place --next (or +) immediately after every command's own operands. Commands
  with optional operands consume following tokens until --next / +. For example:
    WRONG:   zfc batch ver info --next history
             ("info" is parsed as ver's optional u32:echo_nonce -> usage error)
    CORRECT: zfc batch ver --next info --next history

Device behavior:
  Each command receives the next sequential 16-bit request ID (1, 2, 3, ...) on
  the same CDC epoch and waits for the previous command's FIN before sending
  the next request. At most one command per invocation may use --in - and at
  most one may use --out -.

Output:
  stdout emits one NDJSON result object per executed command (in order).
  stderr emits one "hello" record at connect, progress records per command, and
  an "exit" record listing "not_sent" command names if the batch stops early.

Errors:
  Host usage/local-file validation runs for ALL commands in the batch before
  opening the tty (exit=2 on stderr, sent=false, nothing reaches the device).
  Without --keep-going, the first non-zero command terminates the batch and
  its exit code becomes the process exit code.

Timing:
  Saves one tty open + DTR epoch reset + HELLO handshake (~50-200 ms) per
  subsequent command. A 3-command refresh (ver + info + history) finishes in
  <200 ms on an idle device.

Examples:
  zfc batch ver --next info --next history
  zfc status 0 + status 1 + history
  zfc --keep-going batch check a.zplugin --next check b.zplugin
`, nil
	case "hello":
		return "Usage: zfc hello\n\nNo operands. Show the negotiated build, model and supported opcodes.\n", nil
	case "status":
		return `Usage: zfc status [<view>] [--ep0]
       zfc status --view <view> [--ep0]

Read a live snapshot from the device RAM whiteboard (SAP1 STATUS, opcode 0x02).
` + numericForms + `

Views:
  0  summary (48 B, default): link state, active operation/activity, generation,
     job_serial, archive state, durable_phase, result, progress counters
     (done/total, step_done/step_total, page_errors), mount_state/mount_reason,
     cancel_requested, detached, error.
  1  history (416 B): cached SAPHIST2 transaction record as positional arrays
     u64[3] (root_generation, applied_generation, applied_utc), u32[14]
     (job_serial, done, total, step_done, step_total, error, last_verified
     region/unit, in_flight region/unit, model, firmware, file_version,
     root_version), u8[8] (operation, activity, archive, durable_phase, result,
     member_count, verified_copies, durable_direction), transaction hex,
     forward_sha256, regions[3], and plugin name.
  2  boot info (200 B): firmware, card_status, nf_state, boot_mount_state,
     mount_state/mount_reason (dev builds also populate card geometry/CPU regs).
  3  flash/plugin legs (96 B): dual-leg progress for LI (NAND) and EG (NOR),
     mode (parallel/sequential), active/touched/cancel_requested flags, per-leg
     units_done/units_total/unit/phase/step_done/step_total/failures/state.
  4  build identity (112 B): baked git_hash/git_short, inputs_hash/inputs_short,
     build_utc, dirty, profile_name, model, dev_extract, text_shell, wcid.

Flags:
  --view <0..4>          Select view (alternative to positional <view>).
  --ep0                  Read via USB vendor control transfer (EP0, bmRequestType
                         0xc0, bRequest 0x53, wValue 1, wIndex <view>) without
                         opening or locking the serial tty.

Device behavior:
  Pure RAM snapshot; touches neither NOR, NAND, nor the CFexpress card. Safe to
  poll while another job is running. On Linux, a lone "zfc status" automatically
  falls back to EP0 when another process holds the tty lock (unless --no-ep0 is
  set). On Windows, --ep0 reads the WinUSB MI_02 status interface (supply
  --tty COMn when several devices are attached).

Output:
  stdout JSON result with decoded fields in data.* plus data.view and raw
  data.hex. Over CDC: result="OK", id>=1. Over EP0: result="EP0", id=0,
  data.source="ep0", retry_safe=true.

Errors:
  Invalid view (>4) or extra operands: host usage error (exit=2, sent=false).
  Missing Windows WinUSB binding or macOS (no EP0 support) with --ep0:
  result="UNAVAILABLE", data.available=false, exit=0.
  Linux usbfs permission error with --ep0: exit=2 (install 99-zfc-usb.rules).
  Older firmware lacking a view returns BAD_ARGS (code=1, exit=1) over CDC.

Timing:
  <5 ms over EP0 or an open CDC session; ~50-150 ms for a fresh CDC connect.

Examples:
  zfc status
  zfc status --view 1 --ep0
  zfc status 3 --ep0
  zfc status 4
`, nil
	case "raw":
		return `Usage: zfc raw <opcode> [<typed_operand>...] [--in PATH] [--out PATH]

The opcode is a u8. Operands are u8:V, u16:V, u32:V, i32:V, u64:V,
hex:HEX (byte pairs) or str:TEXT. N, SHA, BCRC and DATA take their values
from --in. The client handles HELLO and CONFIRM itself.
` + numericForms + `

  --in, -i PATH          Local input file, or - for stdin.
  --out, -o PATH         Save the received stream, or use - for stdout.
  --force                Replace an existing output file.
  --read-only            Classify this request as read-only for failure reporting.
`, nil
	}
	sp := lookupOp(topic)
	if mode, ok := strings.CutPrefix(topic, "flash --check "); ok {
		sp = lookupFlashCheck(mode)
	} else if mode, ok := strings.CutPrefix(topic, "flash "); ok {
		sp = lookupFlash(mode)
	}
	if sp == nil {
		return "", fmt.Errorf("unknown command %q (zfc help lists commands and aliases)", topic)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: zfc %s\n", sp.syntax())
	if sp.stageOp != 0 {
		fmt.Fprintf(&b, "       zfc %s\n", sp.uploadSyntax())
	}
	if sp.code == opFlash && sp.subop == 0 {
		for _, mode := range flashModes {
			fmt.Fprintf(&b, "       zfc %s\n       zfc %s\n", mode.syntax(), mode.uploadSyntax())
		}
		for _, mode := range flashCheckModes {
			fmt.Fprintf(&b, "       zfc %s\n", mode.syntax())
		}
	}
	if sp.name == "ver" {
		b.WriteString("       zfc ver [--ep0]\n")
	}
	if sp.name == "revert" {
		b.WriteString("       zfc revert ls [--ep0]\n       zfc revert status [--ep0]\n")
	}
	fmt.Fprintf(&b, "\n%s\n", sp.help)
	if sp.code == opFlash && sp.subop < 7 {
		b.WriteString("Use verify, scratch-eg, scratch-li, eg, li, both, or --check <eg|li|both>.\nScratch modes take the current target CRC-32 as 1–8 hexadecimal digits (optional 0x).\n")
	}
	if sp.schema == "" && sp.name != "revert" && sp.code != opFlash {
		b.WriteString("No operands.\n")
	}
	if sp.defaultsToBasename() {
		b.WriteString("The remote name defaults to the input file's basename. With --in -, supply the remote name explicitly.\n")
	}
	if sp.stageOp != 0 || (sp.code == opFlash && sp.subop == 0) {
		b.WriteString("With --upload, give a local file via --in PATH. The optional card basename defaults to the filename.\n")
		if sp.code == opFlash {
			b.WriteString("The client verifies the push stream CRC-32 before sending the flash request on the same connection.\n")
		} else {
			b.WriteString("The client verifies the upload stream digest and uses the canonical card basename returned in its FIN.\n")
		}
	}
	switch sp.name {
	case "nor-read", "nor-hash", "nor-pull":
		b.WriteString("flash_off counts bytes from the start of NOR. For example, unit 1 on a device with 128 KiB erase units starts at 0x20000.\nlen is a positive byte count. The range ends just before flash_off + len.\n")
		if sp.name == "nor-pull" {
			b.WriteString("Example: zfc nor-pull 0x20000 4096 --out range.bin\n")
		}
	case "nand-lpull":
		b.WriteString("The page count is last_lpn - first_lpn + 1. Pages 20 through 22 give three pages.\nExample: zfc nand-lpull 20 22 --out pages.ndp2\n")
	}
	var types []string
	var numeric, hasName bool
	for _, tok := range schemaTokens(sp.schema) {
		if kind, label, named := strings.Cut(tok, ":"); named {
			types = append(types, label+" ("+kind+")")
			numeric = numeric || (kind != "name" && kind != "crc32")
			hasName = hasName || kind == "name"
		}
	}
	if len(types) > 0 {
		fmt.Fprintf(&b, "\nOperand types: %s.\n", strings.Join(types, ", "))
	}
	if numeric {
		fmt.Fprintln(&b, numericForms)
	}
	if hasName {
		b.WriteString("The client accepts UTF-8 names of 1–255 bytes with no NUL. Device filename rules also apply.\n")
	}
	if len(sp.aliases) > 0 {
		fmt.Fprintf(&b, "Aliases: %s.\n", strings.Join(sp.aliases, ", "))
	}
	flags := sp.flags()
	for _, f := range []struct{ name, usage string }{
		{"upload", "--upload               Stage and verify the local file before this command."},
		{"in", "--in, -i PATH          Read a regular file, or use - for stdin."},
		{"out", "--out, -o PATH         Write to PATH.part and publish after verification, or use - for stdout."},
		{"force", "--force                Replace an existing output file."},
		{"no-verify", "--no-verify            Legacy no-op (push verifies inline stream CRC-32 without post-write card-hash)."},
		{"no-confirm", "--no-confirm           Skip live target hash/confirmation check on this dev write (danger units still require confirmation)."},
		{"allow-unmapped", "--allow-unmapped       Permit publication of a capture containing unmapped pages."},
	} {
		if flags[f.name] {
			if f.name == "in" && sp.stageOp != 0 {
				b.WriteString("  --in, -i PATH          Local file to stage with --upload.\n")
			} else {
				fmt.Fprintf(&b, "  %s\n", f.usage)
			}
		}
	}
	if extra := verbManual(sp.name); extra != "" {
		b.WriteByte('\n')
		b.WriteString(extra)
	}
	return b.String(), nil
}

func verbManual(name string) string {
	switch name {
	case "upload":
		return `Device behavior:
  Requires a mounted CFexpress card and a .zplugin or .spt root basename.
  Streams the file directly to 0:/<plugin_name> (overwriting any existing file
  of the same case-insensitive name) using zero-copy CDC/NVMe DMA while
  accumulating a streaming SHA-256. No temporary staging file, no upload-time
  content parsing, and no post-write card re-read occur. At EOF the device
  flushes and closes the file, compares the streaming SHA-256 against the
  host-declared digest, and returns the canonical FatFs basename in FIN.

Output:
  stdout JSON result with result="OK", stream.{dir:"push", format:1, announced,
  bytes, crc32, device}, data.sha256, and data.name (canonical on-card name).
  stderr emits progress lines with activity="transfer" and host_bytes.

Errors:
  Missing --in, missing/unreadable local file, or --in - without <plugin_name>:
    host error (exit=2, sent=false, emitted to stderr only).
  Bad extension or empty input: device BAD_ARGS (code=1, exit=1).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  Directory name conflict: ENGINE_ERROR (code=4, detail=10, text="ERR name_conflict").
  Stream SHA-256 mismatch: ENGINE_ERROR (code=4, detail=5, text="ERR upload_integrity").
  Card write error or idle timeout: ENGINE_ERROR (code=4, detail=1).
  Local file modified mid-transfer or FIN digest/name mismatch: exit=1,
    error="verify_failed".

Timing:
  ~0.85-1.4 s for a ~1.4 MB v6 plugin (~1.6-1.8 MB/s sustained).

Examples:
  zfc upload --in ./m1-example.zplugin
  zfc upload custom.zplugin --in ./build/out.zplugin
  cat plugin.zplugin | zfc upload streamed.zplugin --in -
`
	case "check":
		return `Device behavior (read-only; touches neither NOR writes nor NAND archive):
  1. Resolve canonical basename on card root (0:/<plugin_name>).
  2. Metadata gate (Gate 0, activity=plan_check): validate SAPLUGIN v6 header
     (or v7 envelope wrapping v6 members) with "ZPLUGIN\0" magic and
     vendor/model/firmware strings. Emits "PLUGIN metadata=ok ...". Rejects
     legacy v1-v5 / old-magic files immediately.
  3. Validate: check region catalog geometry and authenticate the file body
     (record table + literals) with ONE streaming SHA-256 pass.
  4. Unit check: read each touched NOR erase unit (128 KiB on M1) or logical
     NAND page (2 KiB), verify per-record live preimages with hardware CRC-32,
     overlay literals in RAM, and compute expected post-apply unit SHA-256.

Output:
  stdout JSON result with result="OK" and text containing:
    PLUGIN metadata=ok vendor="..." model="..." firmware=... members=...
    PLUGIN unit=0xXXXXXXXX current_crc32=XXXXXXXX expected_unit_sha256=...
    PLUGIN declared_region_sha256=...
    DONE PLUGIN CHECK
  With --upload, staging holds the upload receipt (even if check is refused).

Errors:
  --upload without --in PATH (must be a regular file, not -), or missing name:
    host usage error (exit=2, sent=false, stderr only; never reaches device).
  Filename without .zplugin/.spt suffix: device BAD_ARGS (code=1, exit=1).
  Valid basename missing on card: ENGINE_ERROR (code=4, detail=1,
    text="ERR plugin_file").
  Legacy v1-v5, old magic, or malformed header: ENGINE_ERROR (code=4, phase=3,
    detail=2, text="ERR PLUGIN format").
  Wrong vendor/model/firmware: ENGINE_ERROR (code=4, phase=3, detail=3).
  Corrupt file body SHA-256: ENGINE_ERROR (code=4, phase=3, detail=5).
  Live flash preimage mismatch (e.g. already applied): ENGINE_ERROR (code=4,
    phase=3, detail=6, text="ERR PLUGIN record preimage").

Timing:
  ~5.8 s for a 33-unit v6 33-unit plugin (33 NOR reads + body SHA-256 +
  hardware CRC-32 preimages + 33 expected-unit SHA-256s).

Examples:
  zfc check m1-example.zplugin
  zfc check --upload --in ./m1-example.zplugin
`
	case "install":
		return `Device behavior (mutating; no in-band consent challenge):
  1. Metadata gate (activity=plan_check): open private NAND SAPHIST2 roots;
     refuse immediately if archive is occupied. Validate SAPLUGIN v6 header (or
     v7 bundle of v6 members) with "ZPLUGIN\0" magic and vendor/model/firmware
     strings.
  2. Validate: single-pass body SHA-256, record ordering, archive capacity.
  3. Phase 1 precheck (activity=plan_check): grouped read of every touched NOR
     unit and NISI page, verifying all per-record live preimage CRC-32s (runs
     dual-core SMP when both NOR and NAND are touched). Emits "PLUGIN plan=apply".
  4. Begin transaction (activity=archive_root_io): write inverse archive (stock
     extents + unit stock/result SHA-256 directory) to private NAND via batched
     FTL writes and publish dual-copy HIST_PREPARED roots. Once committed here,
     the job continues locally even if USB disconnects (detached=true).
  5. Phase 2 write (activity=target_io): for each touched NOR unit, read stock,
     overlay forward literals, write 128 KiB stock backup to NAND SCRATCH, arm
     in_flight in dual-copy roots, erase + program NOR (zero cold remounts,
     coalesced root commits). NISI pages use batched FTL writes.
  6. Phase 3 verify (activity=verify): re-read every touched unit and verify
     SHA-256 == expected result digest; publish HIST_ACTIVE roots.
  7. Finalize: emit "DONE PLUGIN active".

Output:
  stdout JSON result with result="OK", text containing metadata verdict,
  per-unit precheck lines, "PLUGIN plan=apply", "PLUGIN verify_unit ... status=ok"
  lines, and "DONE PLUGIN active". With --upload, staging carries the upload
  receipt. stderr emits view 0 progress plus view 3 per-leg (li/eg) progress.

Errors:
  --upload without --in PATH (regular file) or missing name: host usage error
    (exit=2, sent=false, stderr only).
  Card or FTL unavailable: UNAVAILABLE (code=9).
  Archive already occupied (active, partial, legacy, or orphaned):
    ENGINE_ERROR (code=4, phase=3, detail=10, text="ERR PLUGIN history state").
  Target already applied (empty archive): ENGINE_ERROR (code=4, phase=3,
    detail=6, text="ERR PLUGIN record preimage").
  Legacy v1-v5 / old-magic file: ENGINE_ERROR (code=4, phase=3, detail=2, text="ERR PLUGIN format").
  Archive exceeds private NAND arena: ENGINE_ERROR (code=4, phase=3, detail=11).
  Post-write readback mismatch: ENGINE_ERROR (code=4, phase=8, detail=13).
  Link loss mid-write: exit=3, in_doubt=true, retry_safe=false. Inspect
    "zfc status" and "zfc history" before taking action; do not blind-retry.

Timing:
  ~32 s for a 33-unit v6 33-unit plugin (precheck + inverse archive +
  33 SCRATCH/NOR erase+program units + 33-unit SHA-256 readback verify).

Examples:
  zfc install m1-example.zplugin
  zfc install --upload --in ./m1-example.zplugin
  zfc install example.zplugin --upload --in ./build/out.zplugin
`
	case "revert":
		return `Subcommands and flags:
  zfc revert               Restore stock flash from the private NAND SAPHIST2
                            archive (mutating; takes no flags and needs no card).
  zfc revert ls [--ep0]    Read cached transaction history (alias: status 1).
  zfc revert status [--ep0] Read live job summary (alias: status 0).
  Note: --ep0 applies only to "revert ls" and "revert status", not bare "revert".

Device behavior (mutating; no in-band consent challenge):
  1. Metadata gate (activity=plan_check): open dual-copy SAPHIST2 roots
     (accepts present or 1-copy degraded roots) and verify device identity.
  2. Validate: verify full inverse archive SHA-256 against root.archive.
  3. Phase 1 precheck (activity=plan_check): classify every touched unit in
     strict 3-state order:
       (a) live SHA-256 == stock  -> already stock (skipped in Phase 2).
       (b) live SHA-256 == result -> cleanly applied (reverted via inverse).
       (c) matches neither and matches root.inflight -> verifies SCRATCH
           SHA-256 == stock and emits:
             PLUGIN torn_unit region=XXXXXXXX unit=XXXXXXXX ordinal=XXXXXXXX scratch=ok
  4. Begin transaction (activity=archive_root_io): if a torn unit was found,
     erases and reprograms it from SCRATCH and emits:
       PLUGIN scratch_restore region=XXXXXXXX unit=XXXXXXXX ordinal=XXXXXXXX status=ok
     Publishes dual-copy HIST_REVERTING roots with inflight=none. Committed
     revert survives USB disconnect (detached=true).
  5. Phase 2 write (activity=target_io): applies inverse overlay from NAND for
     still-applied units (skipping already-stock and SCRATCH-restored units).
  6. Phase 3 verify (activity=verify): SHA-256 verifies ALL touched units
     against stock ("PLUGIN verify_unit ... status=ok"); publishes HIST_CLEANUP.
  7. Finalize (activity=cleanup): discards archive/SCRATCH/roots, proves zero
     mapped history pages, sets archive=empty, emits "DONE PLUGIN REVERT stock".

Crash recovery (power cut mid-write):
  Reboot with the service chord into SAPPLED.BIN (never normal-boot MAIN while
  EG is torn). Boot auto-discovers archive=present|degraded, phase=PREPARED or
  REVERTING, done=N, and non-none in_flight. Run "zfc revert" to restore the
  torn unit from SCRATCH, skip already-stock units, verify every unit bit-exact,
  and return to state=empty.

Output:
  stdout JSON result with result="OK", text containing metadata verdict,
  per-unit precheck (and torn_unit / scratch_restore lines on crash recovery),
  "PLUGIN verify_unit ... status=ok" lines, and "DONE PLUGIN REVERT stock".

Errors:
  --ep0 on bare revert or unknown operand: host usage error (exit=2, sent=false).
  FTL unavailable: UNAVAILABLE (code=9).
  Empty, legacy, or orphaned archive: ENGINE_ERROR (code=4, phase=3, detail=10,
    text="ERR PLUGIN history state").
  Corrupt archive digest: ENGINE_ERROR (code=4, phase=3, detail=13).
  Unrecoverable live flash mismatch: ENGINE_ERROR (code=4, phase=3, detail=6).

Timing:
  ~24 s for a full 33-unit 33-unit revert (23.7 s live). Partial/crash-recovery
  reverts are faster because already-stock units are skipped.

Examples:
  zfc revert
  zfc revert ls --ep0
  zfc revert status --ep0
`
	case "list":
		return `Device behavior (read-only):
  Enumerates regular files in the CFexpress card root directory (0:/,
  non-recursive) and reads up to the first 32 bytes of each file to classify
  its kind:
    zplugin starts with 8-byte "ZPLUGIN\0" wire magic
    spt     starts with "ZPLUGIN\0" wire magic and ends with .spt
    image   starts with the Vendor update-package magic (encrypted or decoded)
    data    any other readable file (e.g. SAPPLED.BIN, raw EG/LI images)
    unknown entry name FatFs cannot represent as a valid openable basename

Output:
  stdout JSON result with result="OK" and text containing one row per file:
    FILE name="<filename>" bytes=<decimal> kind=<kind>
  terminated by:
    DONE LIST

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  FatFs directory/read error: ENGINE_ERROR (code=4, detail=1, text="ERR card").

Timing:
  <100 ms for a typical card root (10-50 files).

Examples:
  zfc list
  zfc plugin-list
`
	case "history":
		return `Device behavior (read-only; needs no CFexpress card):
  Reads the dual-copy SAPHIST2 roots directly from private NAND and reports
  the current transaction state, identity metadata, resume cursors, per-member
  region digests, and whether this build can revert the recorded bundle.

Output:
  stdout JSON result with result="OK" and text containing:
    Empty archive:
      HISTORY state=empty entry_count=00000000 last_tag=none pending_tag=none revertable=no
    Occupied archive (state=present or degraded):
      HISTORY state=<present|degraded> name="<name>" vendor="<v>" model="<m>"
        firmware=<hex8> format=<hex8> members=<hex8> entry_count=<hex8>
        phase=<INTENT|PREPARED|ACTIVE|REVERTING|CLEANUP>
        last_tag=<none|reg/unit> pending_tag=<none|reg/unit> revertable=<yes|no>
      MEMBER index=<hex8> region=<hex8> units=<hex8>
        stock_sha256=<64hex> result_sha256=<64hex> revertable=<yes|no>
    Special states:
      HISTORY state=legacy history_version=<hex8> revertable=no
      HISTORY state=orphaned revertable=no
      HISTORY state=unavailable revertable=no
  All numeric fields in HISTORY/MEMBER rows are 8-digit lowercase hex. Tags
  use <region_hex8>/<relative_unit_hex8> or "none".

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).
  FTL mount unavailable: UNAVAILABLE (code=9, text="HISTORY state=unavailable ...").
  Orphaned or corrupt NAND roots: ENGINE_ERROR (code=4, detail=10).

Timing:
  ~50-150 ms (reads two 2 KiB NAND root pages).

Examples:
  zfc history
  zfc plugin-status
`
	case "info":
		return `Device behavior (read-only):
  Reads boot-cached device identity and subsystem readiness from the RAM
  whiteboard without performing NOR, NAND, or card I/O at call time.

Output:
  stdout JSON result with result="OK" and text containing a single line of
  space-separated key=value fields:
    model=<MODEL> fw_stock=<Ver.XX.XX.XX|stale|unknown>
    card=<mounted|unavailable|unknown> nf_state=<hex8|unknown>
    plugin_check=1 mutation=<nor+nisi|nor|unqualified>
  Dev builds append extra fields (card model/size, battery, CPU regs).
  Note: fw_stock reports "stale" after any NOR mutation in the same boot. For
  structured machine-readable boot info, use "zfc status 2 [--ep0]".

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).

Timing:
  <5 ms on an open session; ~50-150 ms with a fresh CDC connect.

Examples:
  zfc info
`
	case "flash":
		return `Subcommands (positional or --flag form, e.g. "flash verify F" or "flash --verify F"):
  flash verify <image_name>
      Read-only verification of a DECODED Vendor update package (e.g. PKG_EG.BIN,
      TESTPKG) on the CFexpress card using its exact card-root filename. Checks
      member CRC-16s and aggregate CRC-16, then prints PLAN rows in stock
      dispatch order.
      IMPORTANT: Raw component binaries (e.g. EG1100.BIN) are NOT packages and
      fail with "ERR flash_verify directory". Use "flash --check" for raw files.
  flash --check <eg|li|both> <file> [<li_file>]
      Read-only validation of raw or member component files (EG*.BIN / LI*.BIN)
      without writing. Checks non-empty, <128 MiB, rejects encrypted Vendor
      packages, checks NISI header (LI) vs AArch64 entry word (EG; catches LI
      in EG slot), verifies region size/alignment, and checks optional 2-byte
      big-endian CRC-16 member trailer.
  flash eg <image_name>
      Mutating: flash raw/member EG (MAIN) binary from card to NOR (0x160000+).
  flash li <image_name>
      Mutating: flash raw/member LI (NISI) binary from card to logical NAND.
  flash both <eg_name> <li_name>
      Mutating: flash EG (CPU1) and LI (CPU0) in parallel in one job (falls
      back to sequential if SMP is unavailable).
  flash scratch-eg <target_crc32> <image_name>
  flash scratch-li <target_crc32> <image_name>
      Qualification scratch trials (only on builds with --flash-scratch-trial).
  Bare "flash" (no subcommand): returns UNAVAILABLE (ERR unavailable).

Flags:
  --upload --in PATH     Stage a single local file via card push (0x25) before
                         verify, eg, li, scratch-eg, or scratch-li on the same
                         connection (supported on production builds). For
                         "flash both", stage both files with "zfc push" first
                         or select files already on the CFexpress card.

Device behavior:
  - verify: streams package from card, emits "PLAN <ROLE> <name> file_offset=...
    bytes=... crc16=..." rows and "DONE FLASH VERIFY members=... aggregate_crc16=...".
  - --check: runs synchronously, emitting one line per file:
      check <name> valid form=<member|raw> bytes=<N> units=<U> trailer=<ok|none> crc32=<hex8>
    or "check <name> invalid <reason>". "--check both" validates both files
    before returning ENGINE_ERROR if either fails.
  - eg/li/both: scans source file(s), prints "FLASH FILE ..." summary, commits
    (survives USB disconnect), erases/programs/verifies NOR (128 KiB units)
    and/or NAND FTL pages (2 KiB pages with readback verification), and emits
    "DONE FLASH FILE unit=... verified=... failures=...". stderr emits view 3
    dual-leg (li/eg) progress during "flash both".

Errors:
  Unknown subcommand, missing operands, or invalid --check mode: host usage
    error (exit=2, sent=false, stderr only).
  Card unmounted or unsupported mode: UNAVAILABLE (code=9).
  Invalid card basename: BAD_ARGS (code=1).
  Missing file / card read error: ENGINE_ERROR (code=4, detail=1).
  Raw file passed to "flash verify": ENGINE_ERROR (code=4, phase=8, detail=2,
    text="ERR flash_verify directory").
  Corrupt member/aggregate CRC-16: ENGINE_ERROR (code=4, detail=5).
  Media erase/program/verify failure: ENGINE_ERROR (code=4, detail=1 or 13,
    text includes changed_possible=1 if media was touched).

Timing:
  flash verify / --check: ~3-15 s depending on file size (NVMe read speed).
  flash both (full M1 EG ~88 MB + LI ~27 MB): ~290 s live (silicon-bound).

Examples:
  zfc flash verify PKG_EG.BIN
  zfc flash --check eg EG1100.BIN
  zfc flash --check both EG1100.BIN LI1100.BIN
  zfc flash eg EG1100.BIN
  zfc flash both EG1100.BIN LI1100.BIN
`
	case "flash verify":
		return `Note: "flash verify" validates DECODED Vendor update packages (e.g. PKG_EG.BIN,
TESTPKG) using the exact card-root filename (including .BIN if present) and prints PLAN rows. Raw component files (e.g. EG1100.BIN) fail with
"ERR flash_verify directory"; use "zfc flash --check <eg|li|both>" for raw
component images. With --upload --in PATH, the file is staged via production
card push (0x25) before verification. Run "zfc help flash" for full details.
`
	case "card-list":
		return `Flags:
  None (takes no operands).

Device behavior (read-only):
  Enumerates the CFexpress card root directory (0:/, non-recursive) via FatFs
  directory entries without opening or reading file contents. Unlike "list"
  (0x12), card-list includes subdirectories and does not sniff 32-byte file
  headers for kind tags.

Output:
  stdout JSON result with result="OK" and text containing one line per root
  entry:
    d <decimal_bytes> <name>    (directory)
    - <decimal_bytes> <name>    (regular file)
  Control characters in filenames are sanitized to '?'.

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  FatFs directory read error: ENGINE_ERROR (code=4, detail=<FRESULT>).

Timing:
  <50 ms for a typical card root (metadata scan only).

Examples:
  zfc card-list
  zfc ls
`
	case "card-read":
		return `Flags:
  None.

Device behavior (read-only):
  Opens 0:/<card_name> on the CFexpress card and streams its raw bytes back as
  SAP1 TEXT frames (512 bytes per worker turn), appending a trailing CRLF.
  Intended for inspecting small text or diagnostic files; for binary transfers
  with CRC-32 verification and file output, use "zfc pull" (0x24) instead.

Output:
  stdout JSON result with result="OK" and text holding the file contents plus
  trailing CRLF (client caps buffered text at 1 MiB and reports any overflow in
  data.text_truncated_bytes; non-UTF-8 content also emits data.text_hex).

Errors:
  Missing/extra operands: host usage error (exit=2, sent=false, stderr only).
  Invalid root basename (path separator, NUL, >255 B): device BAD_ARGS (code=1).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  File not found or read error: ENGINE_ERROR (code=4, detail=<FRESULT>,
    text="ERR open" or "ERR read file").

Timing:
  <100 ms for small text/log files (<=64 KiB).

Examples:
  zfc card-read NOTES.TXT
  zfc cat README.TXT
`
	case "pull":
		return `Device behavior (read-only):
  Opens 0:/<card_name> (up to 128 MiB / 134,217,728 bytes) and streams raw file
  bytes from the CFexpress card to the host via zero-copy NVMe -> USB TX DMA
  while accumulating a hardware IEEE CRC-32. On completion, the device sends a
  FIN carrying the 32-byte stream tail plus the 4-byte CRC-32.
  Host writes to PATH.part, verifies exact byte count and CRC-32 against FIN,
  and atomically renames PATH.part -> PATH. With "--out -", stdout carries ONLY
  the raw file bytes and the JSON result record (with t="result") moves to stderr.

Output:
  stdout JSON result with result="OK", output="<PATH>", and stream.{dir:"pull",
  format:1, announced, bytes, crc32, end:"full", device}. stderr emits progress
  with activity="transfer" and host_bytes.

Errors:
  Missing --out, output exists without --force, or local I/O error: host error
    (exit=2, sent=false, stderr only).
  Invalid basename: device BAD_ARGS (code=1).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  Missing file or file >128 MiB: ENGINE_ERROR (code=4, detail=<FRESULT|103>).
  CRC-32 or length mismatch: exit=1, error="verify_failed" (incomplete data
    kept at partial="PATH.part").
  Mid-stream read/link error: exit=3, error="link_lost" or "short_stream".

Timing:
  ~2-3 MB/s sustained over USB CDC (~0.5 s for 1.4 MB; ~30-45 s for 88 MB).

Examples:
  zfc pull SAPPLED.BIN --out ./backup-sappled.bin
  zfc pull LOG.TXT --out ./log.txt --force
  zfc pull SMALL.BIN --out - > small.bin
`
	case "push":
		return `Device behavior (mutating):
  Streams any regular local file (or stdin with "--in -", up to 128 MiB /
  134,217,728 bytes, including 0-byte files) directly to 0:/<card_name> on the
  CFexpress card, overwriting any existing file of that name via zero-copy USB
  RX -> NVMe DMA while computing a hardware IEEE CRC-32. Flushes and closes the
  file and returns the 32-byte stream tail + 4-byte CRC-32 in FIN.
  Primary staging path on production builds for raw firmware files ("flash eg",
  "flash li", "flash both", "flash verify") and field payload updates (followed
  by "zfc activate").

Output:
  stdout JSON result with result="OK" and stream.{dir:"push", format:1,
  announced, bytes, crc32, device}. stderr emits progress with
  activity="transfer" and host_bytes.

Errors:
  Missing --in, unreadable local file, or --in - without <card_name>: host
    error (exit=2, sent=false, stderr only).
  Invalid basename or size >128 MiB: device BAD_ARGS (code=1).
  Card unmounted or RX DMA quarantined: UNAVAILABLE (code=9).
  Target is a directory, existing file >128 MiB, or card write/sync error:
    ENGINE_ERROR (code=4, detail=<FRESULT|103>).
  Stream CRC-32 mismatch or local file modified mid-transfer: exit=1,
    error="verify_failed".

Timing:
  ~1.6-1.8 MB/s sustained (~0.2 s for a ~300 KiB SAPPLED payload, ~50 s for an
  88 MB EG firmware binary).

Examples:
  zfc push --in ./EG1100.BIN
  zfc push IMG-NEW.BIN --in ./SAPPLED-ZFLASHCORE-M1.BIN
  zfc push --in ./PKG_EG.BIN
`
	case "card-hash":
		return `Flags:
  None.

Device behavior (read-only):
  Opens 0:/<card_name> on the CFexpress card (up to 128 MiB / 134,217,728 bytes)
  and reads the entire file on-device in 32 KiB chunks, computing its IEEE
  CRC-32 inside a hardware I-cache window without transmitting file data over
  USB. Useful to verify a staged firmware/payload file on the card independently.

Output:
  stdout JSON result with result="OK", data.byte_count (u32), and data.crc32
  (8-digit lowercase hex).

Errors:
  Missing/extra operands: host usage error (exit=2, sent=false, stderr only).
  Invalid root basename: device BAD_ARGS (code=1).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  Missing file or file >128 MiB: ENGINE_ERROR (code=4, detail=<FRESULT|103>,
    text="ERR open" or "ERR file-too-large").

Timing:
  ~14 MB/s card read rate (<50 ms for <=1 MB; ~6 s for an 88 MB EG image).

Examples:
  zfc card-hash SAPPLED.BIN
  zfc crc EG1100.BIN
`
	case "activate":
		return `Flags:
  None.

Device behavior (mutating; field payload update swap):
  Promotes a staged .bin file in the CFexpress card root to 0:/SAPPLED.BIN for
  the next service-chord boot using FatFs metadata renames only (zero file data
  copied):
    1. Resolves <card_name> case-insensitively on 0:/ and verifies it is a
       regular file with a .bin suffix (and that 0:/SAPPLED.BIN is not a dir).
    2. Parks every existing SAPPLED*.BIN root file other than <card_name> into
       the first free sequential slot: PARK.BIN, PARK1.BIN, PARK2.BIN, ...
    3. Renames <card_name> to 0:/SAPPLED.BIN (if renaming fails after parking
       the previous SAPPLED.BIN, automatically rolls the parked copy back).
    4. Activating SAPPLED.BIN when it is already the sole SAPPLED* root file
       succeeds as a zero-rename no-op.

Output:
  stdout JSON result with result="OK" and text containing:
    ACTIVATE parked=<old_name> -> <PARK*.BIN>   (one line per parked file)
    ACTIVE SAPPLED.BIN parked=<parked|none>

Errors:
  Missing/extra operands: host usage error (exit=2, sent=false, stderr only).
  Empty name, NUL, or invalid basename: device BAD_ARGS (code=1).
  Card unmounted: UNAVAILABLE (code=9, text="ERR card").
  Non-.bin suffix: ENGINE_ERROR (code=4, detail=6 / FR_INVALID_NAME).
  Missing source file: ENGINE_ERROR (code=4, detail=4 / FR_NO_FILE).
  Source or SAPPLED.BIN is a directory: ENGINE_ERROR (code=4, detail=7 / FR_DENIED).
  Link lost before receipt: exit=3, in_doubt=true — inspect with "zfc card-list"
    before retrying.

Timing:
  <100 ms (directory metadata renames only).

Examples:
  zfc push IMG-NEW.BIN --in ./SAPPLED-ZFLASHCORE-M1.BIN
  zfc card-hash IMG-NEW.BIN
  zfc activate IMG-NEW.BIN
`
	case "ver":
		return `Forms and flags:
  zfc ver [--ep0]          Read baked 112-byte build identity from whiteboard
                            view 4 (opcode 0x02; automatic fallback to 0x10 on
                            older firmware). Accepts --ep0 without locking tty.
  zfc ver <echo_nonce>     Send echo ver (opcode 0x10) with a 32-bit nonce.
                            Does NOT accept --ep0 (host usage error, exit=2).

Device behavior (read-only):
  Bare "ver" performs a zero-compute RAM read of build_identity (view 4).
  "ver <echo_nonce>" runs a live CDC round-trip and echoes nonce=<8hex> in the
  text banner.

Output:
  Bare "ver": stdout JSON result with opcode="0x02", result="OK" (or "EP0"
    with data.source="ep0"), and data.{view:4, schema:1, model, profile_name,
    git_hash, git_short, inputs_hash, inputs_short, build_utc, build_utc_epoch,
    dirty, dev_extract, text_shell, wcid, hex}.
  "ver <nonce>": opcode="0x10", result="OK", text contains "ZFlashCore model=...
    protocol=SAP1 ... git=... inputs=... utc=... dirty=... nonce=XXXXXXXX".

Errors:
  Invalid nonce, extra operand, or --ep0 with a nonce: host usage error
    (exit=2, sent=false, stderr only).
  Missing Windows WinUSB binding or macOS with --ep0: result="UNAVAILABLE",
    data.available=false, exit=0.

Timing:
  <5 ms over EP0 or open CDC session; ~50-150 ms for fresh CDC connect.

Examples:
  zfc ver
  zfc ver --ep0
  zfc ver 0xdeadbeef
`
	case "cancel":
		return `Flags:
  None. --ep0 is NOT accepted (host usage error, exit=2, sent=false) because
  EP0 is strictly observe-only.

Design (detached jobs vs live owning client):
  "zfc cancel <job_serial>" is designed for DETACHED jobs. If a client running
  a committed job (install, revert, flash eg/li/both) exits or is killed
  mid-job, the OS releases the host tty lock while the device keeps running
  with detached=true. Reconnect with "zfc status" to observe the active
  nonzero job_serial, then run "zfc cancel <job_serial>".
  While another local zfc process still holds the tty lock, "zfc cancel"
  waits up to --connect-timeout and fails with busy (exit=4). To cancel a job
  owned by a live zfc process, send SIGINT (Ctrl-C) or SIGTERM to that process
  instead; zfc sends an in-session CANCEL automatically at the next boundary.

Device behavior:
  Sets the whiteboard cancel latch iff <job_serial> is nonzero, matches the
  currently active job's serial, and activity != idle. The active worker stops
  gracefully at the next safe unit boundary (never mid-NOR-erase). Cancelling
  an install mid-write commits the last completed unit and leaves the archive
  in phase=PREPARED, revertable=yes so "zfc revert" restores stock cleanly.

Output:
  stdout JSON result with result="OK", code=0, phase=<activity>, job=<serial>.

Errors:
  Missing <job_serial>, 0, non-u32, or --ep0: host usage error (exit=2,
    sent=false, stderr only; never reaches device).
  Job already completed, device idle, or serial mismatch: device STALE
    (code=8, exit=1, job=<last_serial>).
  Another local process holds the tty lock: exit=4, error="busy".

Timing:
  CANCEL FIN returns in <50 ms. The running worker finishes its current storage
  primitive (up to ~0.4 s for an active NOR erase+program) before going idle;
  poll "zfc status --ep0" until activity_name == "idle".

Examples:
  zfc status              # observe detached=true, job_serial=25
  zfc cancel 25
  zfc status --ep0        # wait for activity_name="idle", result_name="cancelled"
`
	}
	return ""
}
