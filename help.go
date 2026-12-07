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
	b.WriteString(`sapp — SAP1 v1 client

Usage: sapp [GLOBAL FLAGS] COMMAND [FLAGS] [OPERANDS] [+ COMMAND ...]
       sapp help [COMMAND]
       sapp COMMAND --help

Help is local. Run sapp hello to see which operations the connected build advertises.
Use --upload --in PATH on check, install, or single-file flash subcommands (verify,
eg, li, --force eg, --force li, scratch-eg, scratch-li) to stage the file first.
Subcommand help works too, e.g. "sapp help flash eg" or "sapp help history purge".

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
		return "Usage: sapp help [<command> [<subcommand>]]\n       sapp <command> [<subcommand>] --help\n\nUse a command name, alias, or subcommand (e.g. \"flash eg\", \"flash --force eg\",\n\"history purge\"). Omit the name for the full index.\n", nil
	case "batch":
		return `Usage: sapp batch <command> [args...] --next <command> [args...]
       sapp <command> [args...] + <command> [args...]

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
    WRONG:   sapp batch ver info --next history
             ("info" is parsed as ver's optional u32:echo_nonce -> usage error)
    CORRECT: sapp batch ver --next info --next history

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
  sapp batch ver --next info --next history
  sapp status 0 + status 1 + history
  sapp --keep-going batch check a.zplugin --next check b.zplugin
`, nil
	case "hello":
		return "Usage: sapp hello\n\nNo operands. Show the negotiated build, model, resolved model geometry (ZR/M1, Z8/M2, Z6III/M3, Zf/M4, Z5II/M5, Z9/M7), and supported opcodes.\n", nil
	case "status":
		return `Usage: sapp status [<view>] [--ep0]
       sapp status --view <view> [--ep0]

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
     mode (parallel/sequential), active/touched/cancel_requested/force flags,
     per-leg units_done/units_total/unit/phase/step_done/step_total/failures/state.
  4  build identity (112 B): baked git_hash/git_short (or release/product/
     version/build_date on release builds), inputs_hash/inputs_short, build_utc,
     dirty, profile_name, model, dev_extract, text_shell, wcid.

Flags:
  --view <0..4>          Select view (alternative to positional <view>).
  --ep0                  Read via USB vendor control transfer (EP0, bmRequestType
                         0xc0, bRequest 0x53, wValue 1, wIndex <view>) without
                         opening or locking the serial tty.

Device behavior:
  Pure RAM snapshot; touches neither NOR, NAND, nor the storage card (CFexpress/SD). Safe to
  poll while another job is running. On Linux, a lone "sapp status" automatically
  falls back to EP0 when another process holds the tty lock (unless --no-ep0 is
  set). On Windows, --ep0 reads the WinUSB MI_02 status interface (supply
  --tty COMn when several cameras are attached).

Output:
  stdout JSON result with decoded fields in data.* plus data.view and raw
  data.hex. Over CDC: result="OK", id>=1. Over EP0: result="EP0", id=0,
  data.source="ep0", retry_safe=true.

Errors:
  Invalid view (>4) or extra operands: host usage error (exit=2, sent=false).
  Missing Windows WinUSB binding or macOS (no EP0 support) with --ep0:
  result="UNAVAILABLE", data.available=false, exit=0.
  Linux usbfs permission error with --ep0: exit=2 (install 99-sapp-usb.rules).
  Older firmware lacking a view returns BAD_ARGS (code=1, exit=1) over CDC.

Timing:
  <5 ms over EP0 or an open CDC session; ~50-150 ms for a fresh CDC connect.

Examples:
  sapp status
  sapp status --view 1 --ep0
  sapp status 3 --ep0
  sapp status 4
`, nil
	case "raw":
		return `Usage: sapp raw <opcode> [<typed_operand>...] [--in PATH] [--out PATH]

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
	if topic == "history purge" || topic == "history clear" {
		sp = &historyPurgeOp
	} else if mode, ok := strings.CutPrefix(topic, "flash --check "); ok {
		sp = lookupFlashCheck(mode)
	} else if mode, ok := strings.CutPrefix(topic, "flash --force "); ok {
		sp = lookupFlashForce(mode)
	} else if mode, ok := strings.CutPrefix(topic, "flash "); ok {
		sp = lookupFlash(mode)
	}
	if sp == nil {
		return "", fmt.Errorf("unknown command %q (sapp help lists commands and aliases)", topic)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: sapp %s\n", sp.syntax())
	if sp.stageOp != 0 {
		fmt.Fprintf(&b, "       sapp %s\n", sp.uploadSyntax())
	}
	if sp.code == opFlash && sp.subop == 0 {
		for _, mode := range flashModes {
			fmt.Fprintf(&b, "       sapp %s\n", mode.syntax())
			if mode.stageOp != 0 {
				fmt.Fprintf(&b, "       sapp %s\n", mode.uploadSyntax())
			}
		}
		for _, mode := range flashCheckModes {
			fmt.Fprintf(&b, "       sapp %s\n", mode.syntax())
		}
		for _, mode := range flashForceModes {
			fmt.Fprintf(&b, "       sapp %s\n", mode.syntax())
			if mode.stageOp != 0 {
				fmt.Fprintf(&b, "       sapp %s\n", mode.uploadSyntax())
			}
		}
	}
	switch sp.code {
	case 0x37, 0x39, 0x3a, 0x3b:
		fmt.Fprintf(&b, "       sapp %s <flash_off> --no-confirm --in PATH\n", sp.name)
	case 0x38:
		fmt.Fprintf(&b, "       sapp %s <unit_index> --no-confirm\n", sp.name)
	case 0x4f:
		fmt.Fprintf(&b, "       sapp %s <block> --no-confirm\n", sp.name)
	}
	if sp.name == "ver" {
		b.WriteString("       sapp ver [--ep0]\n")
	}
	if sp.name == "revert" {
		b.WriteString("       sapp revert ls [--ep0]\n       sapp revert status [--ep0]\n")
	}
	if sp.name == "history" {
		b.WriteString("       sapp history purge\n       sapp history clear\n")
	}
	fmt.Fprintf(&b, "\n%s\n", sp.help)
	if sp.code == opFlash && sp.subop == 0 {
		b.WriteString("Use verify, scratch-eg, scratch-li, eg, li, both, --check <eg|li|both>, or --force <eg|li|both>.\nScratch modes take the current target CRC-32 as 1–8 hexadecimal digits (optional 0x).\n")
	} else if sp.code == opFlash && (sp.subop == 2 || sp.subop == 3) {
		b.WriteString("Scratch modes take the current target CRC-32 as 1–8 hexadecimal digits (optional 0x).\n")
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
		b.WriteString("flash_off counts bytes from the start of NOR. For example, unit 1 starts at 0x20000 on ZR/Z6III/Z9 (128 KiB erase units) or 0x10000 on Z8/Zf/Z5II (64 KiB erase units).\nlen is a positive byte count. The range ends just before flash_off + len.\n")
		if sp.name == "nor-pull" {
			b.WriteString("Example: sapp nor-pull 0x20000 4096 --out range.bin\n")
		}
	case "nand-lpull":
		b.WriteString("The page count is last_lpn - first_lpn + 1. Pages 20 through 22 give three pages.\nExample: sapp nand-lpull 20 22 --out pages.ndp2\n")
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
			} else if f.name == "force" && sp.code == opFlash {
				b.WriteString("  --force                Raw flash: skip pre-flash input validation and post-flash history purge.\n")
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
  Requires a mounted storage card (CFexpress/SD) and a .zplugin or .spt root basename.
  Streams the file directly to 0:/<plugin_name> (overwriting any existing file
  of the same case-insensitive name) using zero-copy CDC/storage DMA while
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
  sapp upload --in ./zr-fenestra-c110.zplugin
  sapp upload custom.zplugin --in ./build/out.zplugin
  cat plugin.zplugin | sapp upload streamed.zplugin --in -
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
  4. Unit check: read each touched NOR erase unit (128 KiB on ZR/Z6III/Z9, 64 KiB on Z8/Zf/Z5II)
     or logical NAND page (2 KiB), verify per-record live preimages with
     hardware CRC-32, overlay literals in RAM, and compute expected post-apply
     unit SHA-256.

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
  ~5.8 s for a 33-unit v6 Fenestra-scale plugin (33 NOR reads + body SHA-256 +
  hardware CRC-32 preimages + 33 expected-unit SHA-256s).

Examples:
  sapp check zr-fenestra-c110.zplugin
  sapp check --upload --in ./zr-fenestra-c110.zplugin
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
     overlay forward literals, write the erase-unit stock backup (128 KiB on ZR/Z6III/Z9,
     64 KiB on Z8/Zf/Z5II) to NAND SCRATCH, arm in_flight in dual-copy roots, erase +
     program NOR (zero cold remounts, coalesced root commits). NISI pages use
     batched FTL writes.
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
    "sapp status" and "sapp history" before taking action; do not blind-retry.

Timing:
  ~32 s for a 33-unit v6 Fenestra-scale plugin (precheck + inverse archive +
  33 SCRATCH/NOR erase+program units + 33-unit SHA-256 readback verify).

Examples:
  sapp install zr-fenestra-c110.zplugin
  sapp install --upload --in ./zr-fenestra-c110.zplugin
  sapp install fenestra.zplugin --upload --in ./build/out.zplugin
`
	case "revert":
		return `Subcommands and flags:
  sapp revert               Restore stock flash from the private NAND SAPHIST2
                            archive (mutating; takes no flags and needs no card).
  sapp revert ls [--ep0]    Read cached transaction history (alias: status 1).
  sapp revert status [--ep0] Read live job summary (alias: status 0).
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
  REVERTING, done=N, and non-none in_flight. Run "sapp revert" to restore the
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
  ~24 s for a full 33-unit Fenestra revert (23.7 s live). Partial/crash-recovery
  reverts are faster because already-stock units are skipped.

Examples:
  sapp revert
  sapp revert ls --ep0
  sapp revert status --ep0
`
	case "list":
		return `Device behavior (read-only):
  Enumerates regular files in the storage card (CFexpress/SD) root directory (0:/,
  non-recursive) and reads up to the first 32 bytes of each file to classify
  its kind:
    zplugin starts with 8-byte "ZPLUGIN\0" wire magic
    spt     starts with "ZPLUGIN\0" wire magic and ends with .spt
    image   starts with the Nikon update-package magic (encrypted or decoded)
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
  sapp list
  sapp plugin-list
`
	case "history":
		return `Subcommands:
  sapp history              Read-only: inspect dual-copy SAPHIST2 roots in private NAND.
  sapp history purge        Mutating (opcode 0x18 subop 1): discard the private NAND
  sapp history clear        SAPHIST2 archive without touching NOR flash (alias: clear).

Device behavior (read-only for bare "history"; needs no storage card):
  Reads the dual-copy SAPHIST2 roots directly from private NAND and reports
  the current transaction state, identity metadata, resume cursors, per-member
  region digests, and whether this build can revert the recorded bundle.
  With "purge" or "clear", discards all mapped private history pages
  (LPNs 0xa740..0xd73f), leaving NOR untouched and archive state=empty.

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
    Purge / clear:
      HISTORY purge=done discarded=<hex8>
  All numeric fields in HISTORY/MEMBER rows are 8-digit lowercase hex. Tags
  use <region_hex8>/<relative_unit_hex8> or "none".

Errors:
  Unknown subcommand or extra operands (only purge/clear accepted): host usage
    error (exit=2, sent=false, stderr only).
  FTL mount unavailable: UNAVAILABLE (code=9, text="HISTORY state=unavailable ...").
  Orphaned or corrupt NAND roots: ENGINE_ERROR (code=4, detail=10).

Timing:
  Bare "history": ~50-150 ms (reads two 2 KiB NAND root pages).
  "history purge": ~0.1-2 s depending on how many private archive pages are mapped.

Examples:
  sapp history
  sapp history purge
  sapp history clear
  sapp plugin-status
`
	case "history purge":
		return `Device behavior (mutating; private NAND only — zero NOR writes):
  Mounts logical NAND FTL (if needed) and discards every mapped page in the
  private SAPHIST2 history arena (LPNs 0xa740..0xd73f), returning the archive
  to state=empty. Succeeds as a no-op (discarded=00000000) if already empty.
  After purging, any previously installed plugin can no longer be reverted via
  "sapp revert" (re-flash stock EG/LI with "sapp flash" instead).
  Both "sapp history purge" and "sapp history clear" send opcode 0x18 subop 1.

Output:
  stdout JSON result with result="OK" and text "HISTORY purge=done discarded=<hex8>".

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).
  FTL mount unavailable: UNAVAILABLE (code=9).
  Another job active: BUSY (code=2).
  NAND FTL discard error: ENGINE_ERROR (code=4).

Examples:
  sapp history purge
  sapp history clear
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
  structured machine-readable boot info, use "sapp status 2 [--ep0]".

Errors:
  Extra operands: host usage error (exit=2, sent=false, stderr only).

Timing:
  <5 ms on an open session; ~50-150 ms with a fresh CDC connect.

Examples:
  sapp info
`
	case "flash":
		return `Subcommands (positional or --flag form, e.g. "flash verify F" or "flash --verify F"):
  flash verify <image_name>
      Read-only verification of a DECODED Nikon update package (e.g. PKG_EG.BIN,
      TESTPKG) on the storage card (CFexpress/SD) using its exact card-root filename. Checks
      member CRC-16s and aggregate CRC-16, then prints PLAN rows in stock
      dispatch order.
      IMPORTANT: Raw component binaries (e.g. EG1100.BIN) are NOT packages and
      fail with "ERR flash_verify directory". Use "flash --check" for raw files.
  flash --check <eg|li|both> <file> [<li_file>]
      Read-only validation of raw or member component files (EG*.BIN / LI*.BIN)
      without writing. Checks non-empty, <128 MiB, rejects encrypted Nikon
      packages, checks NISI header (LI) vs AArch64 entry word (EG; catches LI
      in EG slot), verifies region size/alignment, and checks optional 2-byte
      big-endian CRC-16 member trailer.
  flash eg <image_name>
      Mutating: validate input (reusing --check rules), flash EG (MAIN) binary
      from card to NOR (0x160000+: unit 11+ on ZR/Z6III/Z9, unit 22+ on
      Z8/Zf/Z5II), then purge revert history on success.
  flash li <image_name>
      Mutating: validate input (reusing --check rules), flash LI (NISI) binary
      from card to logical NAND, then purge revert history on success.
  flash both <eg_name> <li_name>
      Mutating: validate both inputs, flash EG (CPU1) and LI (CPU0) in parallel
      in one job (falls back to sequential if SMP is unavailable), then purge
      revert history on success.
  flash --force <eg|li|both> <file> [<li_file>]
      Mutating (raw): skip pre-flash input validation AND skip post-flash revert
      history purge (subops 10/11/12). Cannot be combined with --check.
  flash scratch-eg <target_crc32> <image_name>
  flash scratch-li <target_crc32> <image_name>
      Qualification scratch trials (only on builds with --flash-scratch-trial).
  Bare "flash" (no subcommand): returns UNAVAILABLE (ERR unavailable).

Flags:
  --force                Raw flash mode for eg, li, or both: skip built-in input
                         validation and skip post-flash revert history purge.
  --upload --in PATH     Stage a single local file via card push (0x25) before
                         verify, eg, li, --force eg, --force li, scratch-eg, or
                         scratch-li on the same connection (supported on
                         production builds). For "flash both" or "flash --force both",
                         stage both files with "sapp push" first or select files already
                         on the storage card (CFexpress/SD).

Device behavior:
  - verify: streams package from card, emits "PLAN <ROLE> <name> file_offset=...
    bytes=... crc16=..." rows and "DONE FLASH VERIFY members=... aggregate_crc16=...".
  - --check: runs synchronously, emitting one line per file:
      check <name> valid form=<member|raw> bytes=<N> units=<U> trailer=<ok|none> crc32=<hex8>
    or "check <name> invalid <reason>". "--check both" validates both files
    before returning ENGINE_ERROR if either fails. Strictly read-only.
  - eg/li/both (default): single-pass input validation reusing --check rules
    (invalid -> ENGINE_ERROR with changed_possible=0, no writes, no history
    purge); valid -> prints "FLASH FILE ...", commits (survives USB disconnect),
    erases/programs/verifies NOR and/or NAND FTL pages, emits "FLASH stage=flash
    status=done ...", then purges revert history to WB_EMPTY ("FLASH stage=purge
    status=done ..."). stderr emits stage-labeled progress ("verifying input",
    "flashing progress: N%", "flash done", "purging revert history", "purge done")
    plus view 3 dual-leg (li/eg) progress during "flash both".
  - --force eg/li/both: skips input validation and history purge; stderr emits
    flashing progress and "flash done" only (plus view 3 dual-leg progress for
    "--force both").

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
  flash both (full ZR/Z6III EG ~88 MB + LI ~27 MB): ~290 s live (silicon-bound);
  Z8 full EG (~82 MB in 64 KiB units) + LI (~16 MB): ~247 s live parallel.

Examples:
  sapp flash verify PKG_EG.BIN
  sapp flash --check eg EG1100.BIN
  sapp flash --check both EG1100.BIN LI1100.BIN
  sapp flash eg EG1100.BIN
  sapp flash both EG1100.BIN LI1100.BIN
  sapp flash --force eg EG1100.BIN
  sapp flash --force both EG1100.BIN LI1100.BIN
`
	case "flash verify":
		return `Note: "flash verify" validates DECODED Nikon update packages (e.g. PKG_EG.BIN,
TESTPKG) using the exact card-root filename (including .BIN if present) and prints PLAN rows. Raw component files (e.g. EG1100.BIN) fail with
"ERR flash_verify directory"; use "sapp flash --check <eg|li|both>" for raw
component images. With --upload --in PATH, the file is staged via production
card push (0x25) before verification. Run "sapp help flash" for full details.
`
	case "flash eg", "flash li", "flash both":
		return `Device behavior (mutating; opcode 0x17 subops 4/5/6):
  1. Single-pass input verification reusing "flash --check" rules (non-empty,
     <128 MiB, rejects encrypted Nikon packages, checks AArch64 entry word for
     EG and NISI header for LI, verifies region bounds and optional 2-byte
     big-endian CRC-16 member trailer). Any invalid input returns ENGINE_ERROR
     with changed_possible=0 before touching NOR, NAND, or history.
  2. Commits the job (survives USB disconnect, detached=true) and erases,
     programs, and readback-verifies NOR (EG: 0x160000+) and/or logical NAND
     (LI: LPN 0+). "flash both" runs EG on CPU1 and LI on CPU0 in parallel when
     SMP is available.
  3. On success, purges the private NAND revert history to state=empty so no
     stale pre-flash revert target survives.
  stderr emits stage-labeled progress ("verifying input <name> -> good|error",
  "flashing progress: N%", "flash done", "purging revert history", "purge done").
  To skip verification and history purge, use "sapp flash --force <eg|li|both>".
  Run "sapp help flash" for full details, timing, and error codes.
`
	case "flash --check eg", "flash --check li", "flash --check both":
		return `Device behavior (read-only; opcode 0x17 subops 7/8/9):
  Validates one or both raw/member component files already on the storage card
  without writing NOR, NAND, or history. Emits one status line per file:
    check <name> valid form=<member|raw> bytes=<N> units=<U> trailer=<ok|none> crc32=<hex8>
  or "check <name> invalid <reason>". "--check both" checks both files before
  returning ENGINE_ERROR if either fails. Run "sapp help flash" for full details.
`
	case "flash --force eg", "flash --force li", "flash --force both":
		return `Device behavior (mutating, raw; opcode 0x17 subops 10/11/12):
  Writes EG (NOR 0x160000+), LI (logical NAND LPN 0+), or both directly from
  the card file(s) WITHOUT pre-flash input validation AND WITHOUT post-flash
  revert history purge. Does not combine with --check.
  stderr emits "flashing progress: N%" and "flash done" only (plus view 3
  dual-leg progress for "--force both", with view3.force=true).
  Run "sapp help flash" for full details, timing, and error codes.
`
	case "flash scratch-eg", "flash scratch-li":
		return `Device behavior (qualification scratch trial; opcode 0x17 subops 2/3):
  Runs a single-unit NOR (scratch-eg) or logical NAND (scratch-li) scratch
  qualification trial against the target identified by <target_crc32> (1–8 hex
  digits, optional 0x). Only available on builds compiled with
  --flash-scratch-trial; production builds return UNAVAILABLE (code=9).
`
	case "card-list":
		return `Flags:
  None (takes no operands).

Device behavior (read-only):
  Enumerates the storage card (CFexpress/SD) root directory (0:/, non-recursive) via FatFs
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
  sapp card-list
  sapp ls
`
	case "card-read":
		return `Flags:
  None.

Device behavior (read-only):
  Opens 0:/<card_name> on the storage card (CFexpress/SD) and streams its raw bytes back as
  SAP1 TEXT frames (512 bytes per worker turn), appending a trailing CRLF.
  Intended for inspecting small text or diagnostic files; for binary transfers
  with CRC-32 verification and file output, use "sapp pull" (0x24) instead.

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
  sapp card-read NOTES.TXT
  sapp cat README.TXT
`
	case "pull":
		return `Device behavior (read-only):
  Opens 0:/<card_name> (up to 128 MiB / 134,217,728 bytes) and streams raw file
  bytes from the storage card (CFexpress/SD) to the host via zero-copy storage -> USB TX DMA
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
  ~2-3 MB/s sustained over USB 2.0 HS CDC (~0.5 s for 1.4 MB; ~30-45 s for 88 MB);
  faster on USB 3.0 SuperSpeed models (e.g. Z9).

Examples:
  sapp pull SAPPLED.BIN --out ./backup-sappled.bin
  sapp pull LOG.TXT --out ./log.txt --force
  sapp pull SMALL.BIN --out - > small.bin
`
	case "push":
		return `Device behavior (mutating):
  Streams any regular local file (or stdin with "--in -", up to 128 MiB /
  134,217,728 bytes, including 0-byte files) directly to 0:/<card_name> on the
  storage card (CFexpress/SD), overwriting any existing file of that name via zero-copy USB
  RX -> storage DMA while computing a hardware IEEE CRC-32. Flushes and closes the
  file and returns the 32-byte stream tail + 4-byte CRC-32 in FIN.
  Primary staging path on production builds for raw firmware files ("flash eg",
  "flash li", "flash both", "flash verify") and field payload updates (followed
  by "sapp activate").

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
  ~1.6-1.8 MB/s sustained over USB 2.0 HS (~0.2 s for a ~300 KiB SAPPLED payload,
  ~50 s for an 88 MB EG firmware binary); up to ~7.5 MB/s on USB 3.0 SuperSpeed models (e.g. Z9).

Examples:
  sapp push --in ./EG1100.BIN
  sapp push IMG-NEW.BIN --in ./SAPPLED-ZR-MILESTONE-N-FRAMED.BIN
  sapp push --in ./PKG_EG.BIN
`
	case "card-hash":
		return `Flags:
  None.

Device behavior (read-only):
  Opens 0:/<card_name> on the storage card (CFexpress/SD) (up to 128 MiB / 134,217,728 bytes)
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
  sapp card-hash SAPPLED.BIN
  sapp crc EG1100.BIN
`
	case "activate":
		return `Flags:
  None.

Device behavior (mutating; field payload update swap):
  Promotes a staged .bin file in the storage card (CFexpress/SD) root to 0:/SAPPLED.BIN for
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
  Link lost before receipt: exit=3, in_doubt=true — inspect with "sapp card-list"
    before retrying.

Timing:
  <100 ms (directory metadata renames only).

Examples:
  sapp push IMG-NEW.BIN --in ./SAPPLED-ZR-MILESTONE-N-FRAMED.BIN
  sapp card-hash IMG-NEW.BIN
  sapp activate IMG-NEW.BIN
`
	case "ver":
		return `Forms and flags:
  sapp ver [--ep0]          Read baked 112-byte build identity from whiteboard
                            view 4 (opcode 0x02; automatic fallback to 0x10 on
                            older firmware). Accepts --ep0 without locking tty.
  sapp ver <echo_nonce>     Send echo ver (opcode 0x10) with a 32-bit nonce.
                            Does NOT accept --ep0 (host usage error, exit=2).

Device behavior (read-only):
  Bare "ver" performs a zero-compute RAM read of build_identity (view 4).
  "ver <echo_nonce>" runs a live CDC round-trip and echoes nonce=<8hex> in the
  text banner.

Output:
  Bare "ver": stdout JSON result with opcode="0x02", result="OK" (or "EP0"
    with data.source="ep0"), and data.{view:4, schema:1, model, profile_name,
    git_hash, git_short, inputs_hash, inputs_short, build_utc, build_utc_epoch,
    dirty, dev_extract, text_shell, wcid, hex} (plus release, product, version,
    build_date on release-stamped builds).
  "ver <nonce>": opcode="0x10", result="OK", text contains "sappOS model=...
    protocol=SAP1 ... git=... inputs=... utc=... dirty=... nonce=XXXXXXXX".

Errors:
  Invalid nonce, extra operand, or --ep0 with a nonce: host usage error
    (exit=2, sent=false, stderr only).
  Missing Windows WinUSB binding or macOS with --ep0: result="UNAVAILABLE",
    data.available=false, exit=0.

Timing:
  <5 ms over EP0 or open CDC session; ~50-150 ms for fresh CDC connect.

Examples:
  sapp ver
  sapp ver --ep0
  sapp ver 0xdeadbeef
`
	case "cancel":
		return `Flags:
  None. --ep0 is NOT accepted (host usage error, exit=2, sent=false) because
  EP0 is strictly observe-only.

Design (detached jobs vs live owning client):
  "sapp cancel <job_serial>" is designed for DETACHED jobs. If a client running
  a committed job (install, revert, flash eg/li/both) exits or is killed
  mid-job, the OS releases the host tty lock while the device keeps running
  with detached=true. Reconnect with "sapp status" to observe the active
  nonzero job_serial, then run "sapp cancel <job_serial>".
  While another local sapp process still holds the tty lock, "sapp cancel"
  waits up to --connect-timeout and fails with busy (exit=4). To cancel a job
  owned by a live sapp process, send SIGINT (Ctrl-C) or SIGTERM to that process
  instead; sapp sends an in-session CANCEL automatically at the next boundary.

Device behavior:
  Sets the whiteboard cancel latch iff <job_serial> is nonzero, matches the
  currently active job's serial, and activity != idle. The active worker stops
  gracefully at the next safe unit boundary (never mid-NOR-erase). Cancelling
  an install mid-write commits the last completed unit and leaves the archive
  in phase=PREPARED, revertable=yes so "sapp revert" restores stock cleanly.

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
  poll "sapp status --ep0" until activity_name == "idle".

Examples:
  sapp status              # observe detached=true, job_serial=25
  sapp cancel 25
  sapp status --ep0        # wait for activity_name="idle", result_name="cancelled"
`
	case "mem-read":
		return `Availability:
  Dev-extract builds only (opcode 0x20; not advertised on production builds).

Device behavior (read-only; fault-guarded):
  Reads <len> bytes (default 256 / 0x100 when omitted; must be 4-byte aligned,
  4 to 1024 bytes, no 64-bit wrap) from 4-byte-aligned <address> using 32-bit
  fault-guarded loads (probe_load32). Any address in DRAM, NOR DAC window
  (0x40000000+), or MMIO is accepted; a bus/data abort is trapped cleanly by
  the EL3 exception vector and reported with ESR/FAR/ELR instead of hanging.

Output:
  stdout JSON result with result="OK" and text containing 16-byte hex+ASCII rows:
    <16hex_addr>  <16 byte pairs>  <ASCII>
  Note: bytes are shown in address order (word0 little-endian = bytes 0..3).

Errors:
  Misaligned address/len, len==0, or len>1024: device BAD_ARGS (code=1).
  Probe vectors not installed: UNAVAILABLE (code=9).
  Bus/data abort on read: ENGINE_ERROR with ESR/FAR/ELR in text.

Examples:
  sapp mem-read 0x40000000 64
  sapp peek 0x0d151058 4
  sapp mem-read 0x800200000
`
	case "mem-write":
		return `Availability:
  Dev-extract builds only (opcode 0x21; not advertised on production builds).

Device behavior (mutating; fault-guarded; NO address protection):
  Writes a single 32-bit word <value> to 4-byte-aligned <address> via
  probe_store32, then immediately reads the word back via probe_read32.
  Writing to NOR window (0x40000000+) or OSPI MMIO (0x0e007000..0x0e007fff)
  marks boot fw_stock stale; writing to NAND controller MMIO (0x17800000+ /
  0x17a00000+) or the NAND arena invalidates cached FTL state.
  HAZARD: No address whitelist exists — writing to live clock, power, DRAM, or
  peripheral registers can wedge or reset the SoC.

Output:
  stdout JSON result with result="OK" and text:
    OK 0x<16hex_addr> wrote=0x<8hex> read=0x<8hex>
  or "ERR readback mismatch ..." (note: write-only/W1C registers may legitimately
  read back a different value).

Errors:
  Misaligned address or non-u32 value: device BAD_ARGS (code=1) or host exit=2.
  Bus/data abort on store or readback: ENGINE_ERROR with ESR/FAR/ELR in text.

Examples:
  sapp mem-write 0x0e007090 0xcbbb0801
  sapp poke 0x800240000 0x12345678
`
	case "sector-dump":
		return `Availability:
  Dev-extract builds only (opcode 0x27; not advertised on production builds).

Device behavior (read-only):
  Reads one raw 512-byte sector at logical block address <lba> directly from
  the underlying block device (NVMe/SD), bypassing FatFs, and formats it as
  32 rows of 16-byte hex+ASCII lines. Useful for inspecting MBR/GPT tables
  (LBA 0 / LBA 1) and partition boot sectors.

Errors:
  Card/block device not ready or LBA >= card_sectors: ENGINE_ERROR (code=4).

Examples:
  sapp sector-dump 0
  sapp sector-dump 1
`
	case "shutdown":
		return `Availability:
  Dev-extract builds compiled with SAPP_ZR_POWEROFF only (currently ZR).
  Returns UNAVAILABLE (code=9) on production builds and other models.

Device behavior (mutating; cuts camera power):
  Checks that probe vectors are healthy and all USB RX leases and block DMA are
  retired, flushes the storage card (blk_sync), replies with
  "SHUTDOWN stock=loader-gpio" in FIN, and after USB confirms FIN delivery
  executes the stock loader's GPIO shutdown sequence.

Errors:
  Unsupported build or probe fault active: UNAVAILABLE (code=9).
  Active DMA or USB RX leases held: BUSY (code=2).
  Card sync failure: ENGINE_ERROR (code=4).

Examples:
  sapp shutdown
`
	case "nor-id":
		return `Availability:
  Dev-extract builds only (opcode 0x30; not advertised on production builds).

Device behavior (read-only):
  Reads the 3-byte JEDEC ID from the OSPI NOR flash (e.g. "JEDEC 2c:5b:1b" on
  Micron MT35XU01G). Does not modify flash contents or controller training.

Examples:
  sapp nor-id
`
	case "nor-stat":
		return `Availability:
  Dev-extract builds only (opcode 0x31; not advertised on production builds).

Device behavior (read-only):
  Reports the NOR driver's last command/transfer, OSPI geometry register,
  sticky poison latch (poisoned=0|1 and cause if set), and live flash status
  registers status05 (SR) and status70 (Flag Status Register; stale if poisoned).
  Once poisoned=1, ALL NOR erase/program operations on EVERY unit require live
  whole-unit CRC-32 confirmation (and refuse --no-confirm) until reboot.

Examples:
  sapp nor-stat
`
	case "nor-read":
		return `Availability:
  Dev-extract builds only (opcode 0x32; not advertised on production builds).

Device behavior (read-only):
  Reads 1 to 1024 bytes starting at <flash_off> within the 128 MiB NOR window
  (0x00000000..0x07ffffff) and returns 16-byte hex lines in text.

Errors:
  len==0, len>1024, or flash_off+len > 0x08000000: device BAD_ARGS (code=1).

Examples:
  sapp nor-read 0x0 64
  sapp nor-read 0x160000 16
`
	case "nor-hash":
		return `Availability:
  Dev-extract builds only (opcode 0x33; not advertised on production builds).

Device behavior (read-only):
  Streams 1 B to 128 MiB of NOR flash on-device inside an I-cache burst window
  and returns the IEEE CRC-32 and byte_count in data.{byte_count, crc32} without
  transmitting flash bytes over USB. Used to obtain the live whole-unit CRC-32
  required by NOR write/erase verbs and to perform the mandatory post-write
  boot-integrity sweep over boot units and neighbors before power-off.

Examples:
  sapp nor-hash 0x0 0x160000
  sapp nor-hash 0x20000 0x20000
`
	case "nor-pull":
		return `Availability:
  Dev-extract builds only (opcode 0x34; not advertised on production builds).

Device behavior (read-only):
  Streams 1 B to 128 MiB of NOR flash to the host over USB CDC while computing
  a hardware IEEE CRC-32. Writes atomically via PATH.part -> PATH (or raw bytes
  to stdout with --out -). For a full 128 MiB backup, pass 0 0x08000000.

Examples:
  sapp nor-pull 0 0x08000000 --out ./nor-full.bin
  sapp nor-pull 0x0 0x160000 --out ./nor-boot.bin
`
	case "nor-dump":
		return `Availability:
  Dev-extract builds only (opcode 0x35; not advertised on production builds).

Device behavior (mutating on card; read-only on NOR):
  Copies NOR flash directly to a card-root file 0:/<card_name> (overwriting any
  existing regular file <=128 MiB) while reporting progress every 4 MiB and
  returning final byte count and IEEE CRC-32 in text.
  Forms:
    sapp nor-dump 0 <card_name>                     Full 128 MiB NOR window.
    sapp nor-dump 1 <flash_off> <len> <card_name>   4-byte-aligned byte span.

Errors:
  Unaligned offset/len, zero len, or out-of-window span: BAD_ARGS (code=1).
  Card unmounted or target is a directory: ENGINE_ERROR (code=4).

Examples:
  sapp nor-dump 0 NOR_FULL.BIN
  sapp nor-dump 1 0x0 0x160000 NOR_BOOT.BIN
`
	case "nor-sfdp":
		return `Availability:
  Dev-extract builds compiled with PAYLOAD_NOR_RW265 only (opcode 0x36).

Device behavior (read-only):
  Probes the NOR flash Serial Flash Discoverable Parameters (SFDP) table using
  framing mode 0 (octal-DDR), 1 (SDR 3-byte address), or 2 (SDR 4-byte address)
  and prints header, burst, parameter, density, vcr0, id9f, and mode verdict.

Examples:
  sapp nor-sfdp 0
  sapp nor-sfdp 2
`
	case "nor-program":
		return `Availability:
  Dev-extract writable-NOR builds only (opcode 0x37).

Device behavior (mutating; 1->0 bit clearing ONLY — NO erase):
  Programs 4 to 32 inline bytes from --in PATH at a 4-byte-aligned <flash_off>
  contained within a single NOR erase unit, then verifies readback. Does NOT
  erase the unit first; bits can only transition 1 -> 0 (attempting 0 -> 1 fails).
  Confirmation contract:
    - Standard form: pass has_hash=1 and the live whole-unit CRC-32 from
      "sapp nor-hash <unit_off> <unit_size>". Passing has_hash=0 WITHOUT
      --no-confirm is ALWAYS rejected with BAD_ARGS (code=1).
    - Bypass form: pass --no-confirm with ONLY <flash_off> (omit has_hash and
      unit_crc32). Refused on danger units (boot + calibration tail) and whenever
      nor_stat shows poisoned=1.
  Post-write rule: re-hash boot units and neighbors with "sapp nor-hash" before
  powering off or rebooting.

Examples:
  sapp nor-program 0x160000 1 0xdeadbeef --in ./patch4.bin
  sapp nor-program 0x160000 --no-confirm --in ./patch4.bin
`
	case "nor-erase":
		return `Availability:
  Dev-extract writable-NOR builds only (opcode 0x38).

Device behavior (mutating; erases one whole erase unit to all-0xFF):
  Erases unit <unit_index>:
    - 128 KiB models (ZR, Z6III, Z9): units 0..1023 (danger: 0..10 and tail
      800..1023 on ZR or 716..1023 on Z6III/Z9).
    - 64 KiB models (Z8, Zf, Z5II): units 0..2047 (danger: 0..21 and tail
      1432..2047).
  Supply the live whole-unit CRC-32 from "sapp nor-hash", or pass --no-confirm
  with ONLY <unit_index> on ordinary units (danger and poisoned units ALWAYS
  refuse --no-confirm).
  Post-write rule: re-hash boot units and neighbors with "sapp nor-hash" before
  powering off or rebooting.

Examples:
  sapp nor-erase 11 0xd5cc7319
  sapp nor-erase 11 --no-confirm
`
	case "nor-write-inline":
		return `Availability:
  Dev-extract writable-NOR builds only (opcode 0x39).

HAZARD — WHOLE-UNIT ERASE:
  This verb ERASES THE ENTIRE NOR ERASE UNIT (128 KiB or 64 KiB) before
  programming the 4 to 32 inline bytes from --in PATH! Every byte in the unit
  outside [flash_off, flash_off+len) becomes 0xFF. To preserve the rest of a
  unit, use "sapp nor-push" with a full erase-unit image (or "sapp nor-program"
  for 1->0 bit clearing only).

Device behavior (mutating):
  Requires 4-byte-aligned <flash_off>, 4..32 bytes inside one unit, and either
  the live whole-unit CRC-32 or --no-confirm with ONLY <flash_off> (ordinary
  units only; danger and poisoned units refuse --no-confirm).
  Post-write rule: re-hash boot units and neighbors with "sapp nor-hash" before
  powering off or rebooting.

Examples:
  sapp nor-write-inline 0x160000 0xd5cc7319 --in ./four.bin
  sapp nor-write-inline 0x160000 --no-confirm --in ./four.bin
`
	case "nor-push":
		return `Availability:
  Dev-extract writable-NOR builds only (opcode 0x3a).

Device behavior (mutating; whole-unit erase + program):
  Streams an exact whole erase-unit image from --in PATH (131,072 B on
  ZR/Z6III/Z9; 65,536 B on Z8/Zf/Z5II) to a unit-aligned <flash_off>, verifies
  the transfer CRC-32 in RAM, erases the target unit, programs it in 512 B
  chunks, and verifies readback.
  Supply the live whole-unit CRC-32 from "sapp nor-hash", or pass --no-confirm
  with ONLY <flash_off> on ordinary units (danger units — boot and calibration
  tail — and poisoned NOR ALWAYS refuse --no-confirm).
  MANDATORY post-write rule: re-hash all boot units (0..10 or 0..21) and the
  touched unit's neighbors with "sapp nor-hash" BEFORE powering off or rebooting.

Examples:
  sapp nor-push 0x160000 0xd5cc7319 --in ./unit11.bin
  sapp nor-push 0x160000 --no-confirm --in ./unit11.bin
`
	case "nor-write-stream":
		return `Availability:
  Dev-extract writable-NOR builds only (opcode 0x3b).

HAZARD — WHOLE-UNIT ERASE:
  This verb ERASES THE ENTIRE NOR ERASE UNIT (128 KiB or 64 KiB) before
  programming the streamed range [flash_off, flash_off+len)! Every byte in the
  unit outside that range becomes 0xFF. To preserve untouched bytes in the unit,
  use "sapp nor-push" with a complete erase-unit image instead.

Device behavior (mutating):
  Streams a 4-byte-aligned range (up to 1 erase unit, contained in a single
  unit) from --in PATH, verifies stream CRC-32, erases the entire unit, and
  programs the streamed bytes. Supply the live whole-unit CRC-32 or --no-confirm
  with ONLY <flash_off> (ordinary units only; danger/poisoned units refuse).
  Post-write rule: re-hash boot units and neighbors before power-off/reboot.

Examples:
  sapp nor-write-stream 0x160000 0xd5cc7319 --in ./prefix4k.bin
  sapp nor-write-stream 0x160000 --no-confirm --in ./prefix4k.bin
`
	case "nor-plugin-check", "nand-plugin-check":
		return `Availability:
  Dev-extract builds with SAPPATCH support (opcodes 0x3c NOR / 0x55 NAND).
  Production builds use "sapp check <plugin_name>" (opcode 0x14) instead.

Device behavior (read-only):
  Runs the single-media scoped plugin validator against NOR (0x3c) or logical
  NAND (0x55). Pass full=0 for range-only preimage check or full=1 for full
  unit check. Requires the plugin file to exist in the storage card root.

Examples:
  sapp nor-plugin-check 1 example.zplugin
  sapp nand-plugin-check 1 example.zplugin
`
	case "nor-plugin-apply", "nand-plugin-apply":
		return `Availability:
  Dev-extract builds with SAPPATCH support (opcodes 0x3d NOR / 0x56 NAND).
  Production builds use "sapp install <plugin_name>" (opcode 0x15) instead.

Device behavior (mutating):
  Applies a card-root plugin scoped to NOR only (0x3d) or logical NAND only
  (0x56), recording an inverse archive in private NAND SAPHIST2 history.
  Refuses if the history archive is already occupied.

Examples:
  sapp nor-plugin-apply example.zplugin
  sapp nand-plugin-apply example.zplugin
`
	case "nor-revert":
		return `Availability:
  Dev-extract builds with SAPPATCH support (opcode 0x3e).
  Production builds use "sapp revert" (opcode 0x16) instead.

Device behavior (mutating):
  Invokes the dev-extract scoped revert opcode against the active SAPHIST2
  archive in private NAND (equivalent transaction engine to "sapp revert").

Examples:
  sapp nor-revert
`
	case "nf-init":
		return `Availability:
  Dev-extract builds only (opcode 0x40; not advertised on production builds).

Device behavior (controller state mutation; read-only on NAND media):
  Runs the 9-store cold NAND flash controller initialization prefix. Run
  "sapp nf-init" followed by "sapp nf-configure" if NAND was not already
  configured at boot (check nf_state via "sapp status 2").

Examples:
  sapp nf-init
`
	case "nf-configure":
		return `Availability:
  Dev-extract builds only (opcode 0x41; not advertised on production builds).

Device behavior (controller state mutation; read-only on NAND media):
  Runs the 41-store NAND controller timing and DMA configuration sequence.
  Prerequisite for physical and logical NAND operations.

Examples:
  sapp nf-configure
`
	case "nand-read":
		return `Availability:
  Dev-extract builds only (opcode 0x42; not advertised on production builds).

Device behavior (read-only):
  Reads one physical NAND page (block 0..1023, page 0..63; 2048 B main + 24 B
  spare metadata) under ordinary ECC mode and prints status, CRC-32, and preview.
  Requires configured NF controller and cannot run after a RAW24 op (nand-raw,
  nand-scout, nand-scan) without rebooting.

Examples:
  sapp nand-read 10 0
  sapp nand-read 616 1
`
	case "nand-pin", "nand-unpin":
		return `Availability:
  Dev-extract builds only (opcodes 0x43 / 0x44).

Device behavior (session state):
  Pins or releases a candidate physical NAND block (0..1023) for legacy
  qualification-ladder reads. Ordinary nand-read/nand-pull/nand-dump work
  directly after nf-configure without pinning on current builds. Unpinning is
  only allowed before qualification reads begin.
`
	case "nand-raw":
		return `Availability:
  Dev-extract builds only (opcode 0x45).

Device behavior (controller profile change — one-way until reboot):
  Executes a single RAW24 (no-ECC) observation of physical block 1 page 0 using
  a nonzero 32-bit <native_nonce>. Must run on a freshly configured controller
  before any ordinary read. Switching to RAW24 locks out ordinary reads, FTL,
  and nand-pull/nand-dump for the remainder of the boot.

Examples:
  sapp nand-raw 0x10000001
`
	case "nand-scan":
		return `Availability:
  Dev-extract builds only (opcode 0x46).

Device behavior (RAW24 sweep — one-way until reboot):
  Sweeps page 0 of physical blocks 0..1023 under RAW24 with a nonzero
  <native_nonce>, emitting one SCAN_REC line per block (errors are recorded as
  data and do not stop the sweep). mode=0 sweeps all 1024 blocks; mode=1 applies
  stock MAIN stop rules (10 nonzero blocks, 2 ANAND signatures, or block 1023).
  Invalidates FTL cache and switches controller to RAW24 until reboot.

Examples:
  sapp nand-scan 0xb3800001 0
  sapp nand-scan 0xb3800002 1
`
	case "nand-scout", "nand-scout-status", "nand-scout-record":
		return `Availability:
  Dev-extract builds only (opcodes 0x47 / 0x48 / 0x49).

Device behavior:
  "nand-scout <native_nonce> <block>" runs a RAW24 page-0 scout on physical
  block 0..1023 and records full controller diagnostics + observation into one
  of 4 sequential RAM slots (0..3). Locks out ordinary NAND reads until reboot.
  "nand-scout-status" inspects scout ownership, state, and published count.
  "nand-scout-record <slot>" reads back published slot 0..3.

Examples:
  sapp nand-scout 0xa0000001 0
  sapp nand-scout-status
  sapp nand-scout-record 0
`
	case "nand-dump":
		return `Availability:
  Dev-extract builds only (opcode 0x4a; not advertised on production builds).

Device behavior (mutating on card; read-only on NAND):
  Captures physical NAND pages (2048 B main + 24 B meta + per-page record) to
  card-root files. Omit all four bounds for the full managed domain
  (0 0 1023 63 = 65,536 pages / 128 MiB main data), or pass inclusive endpoints.
  Refused with busy/error if the private plugin history archive is occupied.
  Per-page read errors are recorded as data (VALID=0) rather than aborting.
  Follow with "sapp nand-verify" in the same boot to re-hash the card files.

Examples:
  sapp nand-dump
  sapp nand-dump 616 0 619 63
`
	case "nand-pull":
		return `Availability:
  Dev-extract builds only (opcode 0x4b; not advertised on production builds).

Device behavior (read-only):
  Streams physical NAND pages directly to the host as an NDP2 framed capture
  (2048 B main + 24 B meta + 16 B record = 2088 B per page) using a nonzero
  <native_nonce>. Omit all four bounds for the full 1024-block managed domain
  (0 0 1023 63), or pass inclusive endpoints. Refused if plugin history is
  occupied. Writes atomically to PATH.part -> PATH and verifies every frame CRC.

Examples:
  sapp nand-pull 0x00000001 --out ./nand-phys-full.ndp2
  sapp nand-pull 0x00000002 616 0 619 63 --out ./nand-map.ndp2
`
	case "nand-verify":
		return `Availability:
  Dev-extract builds only (opcode 0x4c).

Device behavior (read-only; card-only, zero NAND access):
  Re-reads the card-root files written by the last completed "sapp nand-dump"
  of this boot and checks their byte counts and CRC-32s against the capture CRCs.
  Fails if no nand-dump has completed since boot.

Examples:
  sapp nand-verify
`
	case "nand-stage":
		return `Availability:
  Dev-extract builds only (opcode 0x4d).

Device behavior (RAM staging only; does not write NAND):
  Reads an exact 2072-byte (2048 B main + 24 B meta) physical page image from
  0:/<card_name> into RAM and returns its byte_count and IEEE CRC-32. Cleared on
  session loss or disconnect.

Examples:
  sapp nand-stage PAGE2072.BIN
`
	case "nand-write", "nand-erase", "nand-lwrite", "nand-ldiscard":
		return `Availability:
  UNROUTED on current Milestone N builds (opcodes 0x4e, 0x4f, 0x52, 0x53 are
  omitted from sapp_framed_ops and sap1_dev_execute; check "sapp hello" bitmap).
  Attempting them on an unrouted build returns UNSUPPORTED / not advertised.
  For supported logical NAND firmware updates, use "sapp flash li" or "sapp install".
`
	case "nand-lstat":
		return `Availability:
  Dev-extract builds only (opcode 0x50; not advertised on production builds).

Device behavior (read-only):
  Mounts the logical NAND ANAND FTL (if not already mounted) and prints volume
  geometry, checkpoint/map block locations, logical page count (65,536), and
  mapping statistics.

Examples:
  sapp nand-lstat
`
	case "nand-lread":
		return `Availability:
  Dev-extract builds only (opcode 0x51; not advertised on production builds).

Device behavior (read-only):
  Mounts logical NAND FTL (if needed) and reads one 2048-byte logical page at
  <lpn> (0..65535), displaying its CRC-32 and hex dump (or reporting unmapped).
  LPN 0 is the NISI volume header; LPNs 0xa740..0xd73f are the private history
  arena.

Examples:
  sapp nand-lread 0
  sapp nand-lread 0xa740
`
	case "nand-lpull":
		return `Availability:
  Dev-extract builds only (opcode 0x54; not advertised on production builds).

Device behavior (read-only):
  Mounts logical NAND FTL (if needed) and streams inclusive logical pages
  [<first_lpn>..<last_lpn>] to the host as an NDP2 capture (2048 B data + 16 B
  record = 2064 B per page). By default, refuses to publish if any requested LPN
  is unmapped (leaving PATH.part intact); pass --allow-unmapped to permit
  unmapped pages in the saved output.

Examples:
  sapp nand-lpull 0 13373 --out ./nisi-logical.ndp2
  sapp nand-lpull 0 13373 --allow-unmapped --out ./nisi-sparse.ndp2
`
	case "inp-init", "inp-once", "inp-regs", "noc-replay":
		return `Availability:
  Milestone C2 research builds only (opcodes 0x60..0x63; noc-replay is ZR-only).
  Unrouted on Milestone N production and dev-extract builds — check "sapp hello"
  before use.
`
	}
	return ""
}
