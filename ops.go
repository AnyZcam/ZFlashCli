package main

// Typed operation registry (spec "Typed operation registry and byte
// encoding") and the per-command argv parser. One table row per opcode; the
// schema gives the operand encoding after E and names each positional argument.
//
// Schema tokens (all little-endian):
//   u8 u16 u32 i32 u64   numeric operand from argv (decimal, 0x.., 0o.., 0b..)
//   type:label           CLI name for a numeric or string operand
//   name                 UTF-8 string from argv, the rest of the payload, no NUL
//   N                    u32 byte length of --in        (computed locally)
//   SHA                  32-byte SHA-256 of --in        (computed locally)
//   BCRC                 u32 CRC-32/ISO-HDLC of --in    (computed locally)
//   DATA                 the bytes of --in, inline      (at most 291 bytes)
//   [ ... ]              optional group, present iff enough argv operands remain

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

type tailKind uint8

const (
	tailNone   tailKind = iota
	tailStatus          // view u8, view bytes
	tailHash            // byte_count u32, crc32 u32
	tailRawCRC          // stream tail, then u32 CRC32 on success
	tailUpload          // stream tail, then SHA-256[32] and canonical basename on success
	tailNative          // stream tail
	tailAny             // raw escape: decode a stream tail if a stream ran, else hex
)

type opSpec struct {
	name    string
	code    uint8
	schema  string
	help    string
	ro      bool  // read-only: a missing FIN does not leave a mutation in doubt
	stream  uint8 // 0, 'o' device->host, 'i' host->device
	format  uint8 // expected stream format
	tail    tailKind
	aliases []string
	stageOp uint8 // optional --upload prerequisite
	subop   uint8 // wire selector before the ordinary operands
}

var registry = []opSpec{
	{name: "cancel", code: opCANCEL, schema: "u32:job_serial", help: "Request cancellation of the nonzero job serial observed in status."},
	{name: "ver", code: 0x10, schema: "[u32:echo_nonce]", ro: true, help: "Show the baked build identity from whiteboard view 4 (git hash, inputs hash, UTC timestamp, dirty flag). Supply an optional number to run echo ver."},
	{name: "info", code: 0x11, ro: true, help: "Show device identity and boot information."},
	{name: "list", code: 0x12, ro: true, aliases: []string{"plugin-list"}, help: "List files on the card and show their kinds when the device reports them."},
	{name: "upload", code: opPatchUpload, schema: "N SHA name:plugin_name", stream: 'i', format: fmtRaw, tail: tailUpload, aliases: []string{"plugin-upload"}, help: "Upload a local plugin using its card basename (.zplugin or .spt). The client supplies its size and SHA-256."},
	{name: "check", code: 0x14, schema: "name:plugin_name", stageOp: opPatchUpload, ro: true, aliases: []string{"plugin-check"}, help: "Check a plugin by its card basename (.zplugin or .spt)."},
	{name: "install", code: 0x15, schema: "name:plugin_name", stageOp: opPatchUpload, aliases: []string{"plugin-apply"}, help: "Apply the plugin identified by its card basename (.zplugin or .spt)."},
	{name: "revert", code: 0x16, help: "Revert the active plugin. The ls and status forms read cached history and current status."},
	{name: "flash", code: opFlash, help: "Verify a decoded update package or run a supported scratch trial. Bare flash requests the device's default action."},
	{name: "history", code: 0x18, ro: true, aliases: []string{"plugin-history", "plugin-status"}, help: "Show the plugin journal: installed plugin name, per-member region/units/stock+result digests, resume cursors, revertable state."},

	{name: "mem-read", code: 0x20, schema: "u64:address [u32:len]", ro: true, aliases: []string{"peek"}, help: "Read from a device byte address. The optional length is in bytes."},
	{name: "mem-write", code: 0x21, schema: "u64:address u32:value", aliases: []string{"poke"}, help: "Write a 32-bit value at a device byte address."},
	{name: "card-list", code: 0x22, ro: true, aliases: []string{"ls"}, help: "List the card root directory."},
	{name: "card-read", code: 0x23, schema: "name:card_name", ro: true, aliases: []string{"cat"}, help: "Read a card-root file as diagnostic output."},
	{name: "pull", code: opCardPull, schema: "name:card_name", ro: true, stream: 'o', format: fmtRaw, tail: tailRawCRC, aliases: []string{"card-pull", "get"}, help: "Copy a card-root file to the host and verify its size and CRC-32."},
	{name: "push", code: 0x25, schema: "N name:card_name", stream: 'i', format: fmtRaw, tail: tailRawCRC, aliases: []string{"card-push", "recv"}, help: "Send a local file to the card root. The client checks the remote size and CRC-32 after transfer."},
	{name: "card-hash", code: 0x26, schema: "name:card_name", ro: true, tail: tailHash, aliases: []string{"crc"}, help: "Return the byte count and CRC-32 of a card-root file."},
	{name: "sector-dump", code: 0x27, schema: "u64:lba", ro: true, help: "Read a sector at the given logical block address (LBA)."},
	{name: "shutdown", code: 0x28, subop: 1, aliases: []string{"poweroff"}, help: "Flush the card and shut down a supported M1 developer build. The poweroff alias is deprecated."},
	{name: "activate", code: 0x29, schema: "name:card_name", aliases: []string{"card-activate"}, help: "Make a staged card-root file SAPPLED.BIN for the next boot. Parks the current image in the first free PARK.BIN, PARK1.BIN, or PARK2.BIN."},

	{name: "nor-id", code: 0x30, ro: true, help: "Read the NOR flash identification."},
	{name: "nor-stat", code: 0x31, ro: true, help: "Read NOR controller and flash status."},
	{name: "nor-read", code: 0x32, schema: "u32:flash_off u32:len", ro: true, help: "Read 1 to 1024 bytes and display the data."},
	{name: "nor-hash", code: 0x33, schema: "u32:flash_off u32:len", ro: true, tail: tailHash, help: "Return the byte count and CRC-32 of a NOR range."},
	{name: "nor-pull", code: 0x34, schema: "u32:flash_off u32:len", ro: true, stream: 'o', format: fmtRaw, tail: tailRawCRC, help: "Copy the requested NOR bytes to the host and verify the count and CRC-32."},
	{name: "nor-dump", code: 0x35, schema: "u8:has_extent [u32:flash_off u32:len] name:card_name", help: "Write a NOR dump to a card-root file. Use 0 <card_name> for the full flash, or 1 <flash_off> <len> <card_name> for a 4-byte-aligned byte range."},
	{name: "nor-sfdp", code: 0x36, schema: "u8:mode", ro: true, help: "Read NOR SFDP parameters. Mode 0 uses DDR, 1 uses SDR with 3 address bytes, and 2 uses SDR with 4 address bytes."},
	{name: "nor-program", code: 0x37, schema: "u32:flash_off N u8:has_hash [u32:unit_crc32] DATA", help: "Program 4 to 32 inline bytes at a 4-byte-aligned flash byte offset. Use 0 to omit the unit hash or 1 <unit_crc32> when the device requires it."},
	{name: "nor-erase", code: 0x38, schema: "u32:unit_index u32:unit_crc32", help: "Erase the numbered NOR erase unit. Supply its current whole-unit CRC-32."},
	{name: "nor-write-inline", code: 0x39, schema: "u32:flash_off N u32:unit_crc32 DATA", help: "Write 4 to 32 inline bytes at a 4-byte-aligned flash byte offset. Supply the current whole-unit CRC-32."},
	{name: "nor-push", code: 0x3a, schema: "u32:flash_off N u32:unit_crc32 BCRC", stream: 'i', format: fmtRaw, tail: tailRawCRC, help: "Transfer a whole erase unit at its starting flash byte offset. Supply the current whole-unit CRC-32."},
	{name: "nor-write-stream", code: 0x3b, schema: "u32:flash_off N u32:unit_crc32 BCRC", stream: 'i', format: fmtRaw, tail: tailRawCRC, help: "Transfer a 4-byte-aligned byte range within one NOR unit. Supply the flash byte offset and current whole-unit CRC-32."},
	{name: "nor-plugin-check", code: 0x3c, schema: "u8:full name:plugin_name", ro: true, help: "Check a card plugin against NOR. Select 0 for a range check or 1 for a full check."},
	{name: "nor-plugin-apply", code: 0x3d, schema: "name:plugin_name", help: "Apply a card plugin to its NOR target."},
	{name: "nor-revert", code: 0x3e, help: "Revert the saved NOR plugin."},

	{name: "nf-init", code: 0x40, help: "Initialize the NAND controller."},
	{name: "nf-configure", code: 0x41, help: "Configure the NAND controller."},
	{name: "nand-read", code: 0x42, schema: "u32:block u32:page", ro: true, help: "Read a physical NAND page by block number and page within the block."},
	{name: "nand-pin", code: 0x43, schema: "u32:block", help: "Pin a physical NAND block for subsequent observations."},
	{name: "nand-unpin", code: 0x44, help: "Release the pinned NAND block."},
	{name: "nand-raw", code: 0x45, schema: "u32:native_nonce", help: "Request a raw NAND observation with a nonzero native job nonce."},
	{name: "nand-scan", code: 0x46, schema: "u32:native_nonce u8:main_mode", help: "Start a NAND scan with a nonzero native nonce. Use mode 0 for a normal scan or 1 for MAIN scan rules."},
	{name: "nand-scout", code: 0x47, schema: "u32:native_nonce u32:block", help: "Scout a physical block (0 through 1023) with a nonzero native job nonce."},
	{name: "nand-scout-status", code: 0x48, ro: true, help: "Show the current NAND scout state."},
	{name: "nand-scout-record", code: 0x49, schema: "u32:slot", ro: true, help: "Read a NAND scout record from slot 0 through 3."},
	{name: "nand-dump", code: 0x4a, schema: "[u32:first_block u32:first_page u32:last_block u32:last_page]", help: "Capture physical NAND to card files. Omit all four bounds for the full domain, or give both inclusive endpoints (blocks 0–1023, pages 0–63)."},
	{name: "nand-pull", code: 0x4b, schema: "u32:native_nonce [u32:first_block u32:first_page u32:last_block u32:last_page]", ro: true, stream: 'o', format: fmtPhysical, tail: tailNative, help: "Stream physical NAND as NDP2 with a nonzero native nonce. Omit all four bounds for the full domain, or give both inclusive endpoints (blocks 0–1023, pages 0–63)."},
	{name: "nand-verify", code: 0x4c, ro: true, help: "Verify the card files from the last completed NAND dump against its capture CRCs."},
	{name: "nand-stage", code: 0x4d, schema: "name:card_name", tail: tailHash, help: "Stage a 2072-byte page image from the named card-root file."},
	{name: "nand-write", code: 0x4e, schema: "u32:block u32:page", help: "Write the staged page image to a physical NAND block and page."},
	{name: "nand-erase", code: 0x4f, schema: "u32:block u32:block_crc32", help: "Erase the physical NAND block after checking its current block CRC-32."},

	{name: "nand-lstat", code: 0x50, ro: true, help: "Show logical NAND mount and mapping statistics."},
	{name: "nand-lread", code: 0x51, schema: "u32:lpn", ro: true, help: "Read one logical NAND page. Supply exactly one logical page number (LPN)."},
	{name: "nand-lwrite", code: 0x52, schema: "u32:lpn name:card_name", help: "Write one logical NAND page using the 2048-byte card-root file."},
	{name: "nand-ldiscard", code: 0x53, schema: "u32:lpn", help: "Discard one logical NAND page by its logical page number."},
	{name: "nand-lpull", code: 0x54, schema: "u32:first_lpn u32:last_lpn", ro: true, stream: 'o', format: fmtLogical, tail: tailNative, help: "Stream logical NAND as NDP2. Both logical page numbers are inclusive. Use equal endpoints for one page."},
	{name: "nand-plugin-check", code: 0x55, schema: "u8:full name:plugin_name", ro: true, help: "Check a card plugin against logical NAND. Select 0 for a range check or 1 for a full check."},
	{name: "nand-plugin-apply", code: 0x56, schema: "name:plugin_name", help: "Apply a card plugin to its logical NAND target."},

	{name: "inp-init", code: 0x60, help: "Initialize the device input driver."},
	{name: "inp-once", code: 0x61, help: "Poll the device inputs once."},
	{name: "inp-regs", code: 0x62, ro: true, help: "Read the input driver registers."},
	{name: "noc-replay", code: 0x63, help: "Request the device NoC replay sequence."},
}

const opPatchUpload, opFlash, opCardPull, opCardPush, opCardHash uint8 = 0x13, 0x17, 0x24, 0x25, 0x26

// Per-invocation override flag appended to dev write requests (0x37..0x3b, 0x4e, 0x4f, 0x52, 0x53).
const devFlagNoConfirm uint8 = 0x80

// Selectors and operands from payload/client_framed_dispatch.c.
var flashModes = []opSpec{
	{name: "flash verify", code: opFlash, subop: 1, stageOp: opCardPush, schema: "name:image_name", ro: true, help: "Verify the decoded update package on the card."},
	{name: "flash scratch-eg", code: opFlash, subop: 2, stageOp: opCardPush, schema: "crc32:target_crc32 name:image_name", help: "Run the EG scratch trial on a build that supports it."},
	{name: "flash scratch-li", code: opFlash, subop: 3, stageOp: opCardPush, schema: "crc32:target_crc32 name:image_name", help: "Run the LI scratch trial on a build that supports it."},
	{name: "flash eg", code: opFlash, subop: 4, stageOp: opCardPush, schema: "name:image_name", help: "Flash a raw EG/MAIN component file from the card to its NOR region."},
	{name: "flash li", code: opFlash, subop: 5, stageOp: opCardPush, schema: "name:image_name", help: "Flash a raw LI/NISI volume file from the card to its NAND pages."},
	{name: "flash both", code: opFlash, subop: 6, schema: "name8:eg_name name:li_name", help: "Flash EG and LI card files in one job."},
}

var flashCheckModes = []opSpec{
	{name: "flash --check eg", code: opFlash, subop: 7, schema: "name:image_name", ro: true, help: "Validate an EG/MAIN card file without writing."},
	{name: "flash --check li", code: opFlash, subop: 8, schema: "name:image_name", ro: true, help: "Validate an LI/NISI card file without writing."},
	{name: "flash --check both", code: opFlash, subop: 9, schema: "name8:eg_name name:li_name", ro: true, help: "Validate EG and LI card files without writing."},
}

func lookupFlash(mode string) *opSpec {
	for i := range flashModes {
		if flashModes[i].name == "flash "+mode {
			return &flashModes[i]
		}
	}
	return nil
}

func lookupFlashCheck(mode string) *opSpec {
	for i := range flashCheckModes {
		if flashCheckModes[i].name == "flash --check "+mode {
			return &flashCheckModes[i]
		}
	}
	return nil
}

func selectFlashMode(pos []string, flags map[string]*bool, check bool) (*opSpec, []string, error) {
	var choice *opSpec
	var choiceName string
	for name, enabled := range flags {
		if *enabled {
			if choice != nil {
				return nil, nil, errors.New("flash: choose a single subcommand")
			}
			choice = lookupFlash(name)
			choiceName = name
		}
	}
	if check {
		if choice == nil {
			if len(pos) == 0 {
				return nil, nil, errors.New("flash --check: choose eg, li, or both")
			}
			choiceName, pos = pos[0], pos[1:]
		}
		if cm := lookupFlashCheck(choiceName); cm != nil {
			return cm, pos, nil
		}
		return nil, nil, fmt.Errorf("flash --check: mode %q not supported (use eg, li, or both)", choiceName)
	}
	if choice != nil {
		return choice, pos, nil
	}
	if len(pos) == 0 {
		return lookupOp("flash"), pos, nil
	}
	if mode := lookupFlash(pos[0]); mode != nil {
		return mode, pos[1:], nil
	}
	return nil, nil, fmt.Errorf("flash: unknown subcommand %q (see zfc help flash)", pos[0])
}

func (sp *opSpec) defaultsToBasename() bool {
	return sp.code == opPatchUpload || sp.code == opCardPush
}

func (sp *opSpec) supportsDevNoConfirm() bool {
	switch sp.code {
	case 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x4e, 0x4f, 0x52, 0x53:
		return true
	}
	return false
}

// Both the parser and the help page use these options.
func (sp *opSpec) flags() map[string]bool {
	return map[string]bool{
		"in":             sp.stream == 'i' || schemaNeedsLocal(sp.schema) || sp.stageOp != 0,
		"upload":         sp.stageOp != 0,
		"out":            sp.stream == 'o',
		"force":          sp.stream == 'o',
		"no-verify":      sp.code == opCardPush,
		"no-confirm":     sp.supportsDevNoConfirm(),
		"allow-unmapped": sp.format == fmtLogical,
	}
}

func lookupOp(name string) *opSpec {
	for i := range registry {
		sp := &registry[i]
		if sp.name == name {
			return sp
		}
		for _, a := range sp.aliases {
			if a == name {
				return sp
			}
		}
	}
	return nil
}

func lookupCode(code uint8) *opSpec {
	for i := range registry {
		if registry[i].code == code {
			return &registry[i]
		}
	}
	return nil
}

type cmdKind uint8

const (
	ckOp cmdKind = iota
	ckHello
	ckStatus
	ckRaw
)

type command struct {
	name          string
	kind          cmdKind
	spec          *opSpec // ckOp only
	opcode        uint8
	pos           []string
	in, out       string
	force         bool
	noVerify      bool
	noConfirm     bool
	allowUnmapped bool
	view          uint8
	ep0           bool
	readOnly      bool
	stream        uint8 // 'i', 'o' or 0; ckRaw decides at run time
	format        uint8 // expected stream format; 0 = any
	src           *source
	operands      []byte   // after E
	stage         *command // verified prerequisite, in the same session
}

func (c *command) wantsPull() bool { return c.stream == 'o' || (c.kind == ckRaw && c.out != "") }

func (c *command) wantsFlashLegs() bool {
	if c == nil {
		return false
	}
	switch c.opcode {
	case opFlash:
		return (len(c.operands) > 0 && c.operands[0] == 6) || c.name == "flash both"
	case 0x15, 0x16, 0x3d, 0x3e, 0x56:
		return true
	}
	return false
}

// parseCommand parses one command's argv (argv[0] is the command name).
// Flags may stand before or after operands; "--" ends flag parsing.
func parseCommand(argv []string) (*command, error) {
	c := &command{name: argv[0]}
	if c.name == "help" {
		switch len(argv) {
		case 1:
			return nil, helpRequest("")
		case 2:
			if argv[1] == "--help" || argv[1] == "-h" {
				return nil, helpRequest("help")
			}
			return nil, helpRequest(argv[1])
		case 3:
			if argv[1] == "flash" {
				return nil, helpRequest("flash " + strings.TrimPrefix(argv[2], "--"))
			}
			return nil, errors.New("usage: zfc help [command]")
		default:
			return nil, errors.New("usage: zfc help [command]")
		}
	}
	fset := flag.NewFlagSet(c.name, flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	fset.StringVar(&c.in, "in", "", "")
	fset.StringVar(&c.in, "i", "", "")
	fset.StringVar(&c.out, "out", "", "")
	fset.StringVar(&c.out, "o", "", "")
	fset.BoolVar(&c.force, "force", false, "")
	fset.BoolVar(&c.noVerify, "no-verify", false, "")
	fset.BoolVar(&c.noConfirm, "no-confirm", false, "")
	fset.BoolVar(&c.allowUnmapped, "allow-unmapped", false, "")
	fset.BoolVar(&c.ep0, "ep0", false, "")
	upload := fset.Bool("upload", false, "")
	flashFlags := make(map[string]*bool)
	var flashCheck *bool
	if c.name == "flash" {
		for _, mode := range flashModes {
			name := strings.TrimPrefix(mode.name, "flash ")
			flashFlags[name] = fset.Bool(name, false, "")
		}
		flashCheck = fset.Bool("check", false, "")
	}
	view := fset.Uint("view", 0, "")
	readOnly := fset.Bool("read-only", false, "")

	args := argv[1:]
	var tail []string
	for i, a := range args {
		if a == "--" {
			tail = args[i+1:]
			args = args[:i]
			break
		}
	}
	for {
		if err := fset.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				if c.name == "flash" {
					if mode, _, err := selectFlashMode(c.pos, flashFlags, flashCheck != nil && *flashCheck); err == nil {
						return nil, helpRequest(mode.name)
					}
				}
				return nil, helpRequest(c.name)
			}
			return nil, fmt.Errorf("%s: %v", c.name, err)
		}
		args = fset.Args()
		if len(args) == 0 {
			break
		}
		c.pos = append(c.pos, args[0])
		args = args[1:]
	}
	c.pos = append(c.pos, tail...)
	set := map[string]bool{}
	fset.Visit(func(f *flag.Flag) {
		n := f.Name
		if flashFlags[n] != nil || (c.name == "flash" && n == "check") {
			return // handled by selectFlashMode
		}
		switch n {
		case "i":
			n = "in"
		case "o":
			n = "out"
		}
		set[n] = true
	})

	allowed := map[string]bool{}
	switch {
	case c.name == "hello":
		c.kind, c.opcode, c.readOnly = ckHello, opHELLO, true
		if len(c.pos) != 0 {
			return nil, errors.New("hello: takes no operands")
		}
	case c.name == "ver" && len(c.pos) == 0:
		c.kind, c.opcode, c.view, c.readOnly = ckStatus, opSTATUS, 4, true
		allowed["ep0"] = true
	case c.name == "status" || (c.name == "revert" && len(c.pos) == 1 && (c.pos[0] == "ls" || c.pos[0] == "status")):
		c.kind, c.opcode, c.readOnly = ckStatus, opSTATUS, true
		allowed["view"], allowed["ep0"] = true, true
		v := *view
		switch {
		case c.name == "revert" && c.pos[0] == "ls":
			v = 1 // The "revert ls" alias reads the cached history.
		case c.name == "revert":
			v = 0
		case len(c.pos) == 1:
			n, err := strconv.ParseUint(c.pos[0], 0, 8)
			if err != nil {
				return nil, fmt.Errorf("status: view %q: %v", c.pos[0], err)
			}
			v = uint(n)
		case len(c.pos) > 1:
			return nil, errors.New("status: at most one operand (the view)")
		}
		if v > 4 {
			return nil, fmt.Errorf("status: view %d (0 summary, 1 history, 2 info, 3 flash, 4 build)", v)
		}
		c.view = uint8(v)
		c.pos = nil
	case c.name == "raw":
		c.kind = ckRaw
		allowed["in"], allowed["out"], allowed["force"], allowed["read-only"] = true, true, true, true
		if len(c.pos) == 0 {
			return nil, errors.New("raw: missing OPCODE")
		}
		n, err := strconv.ParseUint(c.pos[0], 0, 8)
		if err != nil {
			return nil, fmt.Errorf("raw: opcode %q: %v", c.pos[0], err)
		}
		c.opcode = uint8(n)
		if c.opcode == opHELLO || c.opcode == opCONFIRM {
			return nil, errors.New("raw: HELLO and CONFIRM are sent only by the client itself")
		}
		c.pos = c.pos[1:]
		c.readOnly = *readOnly
	default:
		sp := lookupOp(c.name)
		if sp == nil {
			return nil, fmt.Errorf("unknown command %q (zfc --help lists them)", c.name)
		}
		if sp.code == opFlash {
			var err error
			sp, c.pos, err = selectFlashMode(c.pos, flashFlags, flashCheck != nil && *flashCheck)
			if err != nil {
				return nil, err
			}
			c.name = sp.name
		}
		c.kind, c.spec, c.opcode, c.readOnly = ckOp, sp, sp.code, sp.ro
		c.stream, c.format = sp.stream, sp.format
		allowed = sp.flags()
		// upload/push NAME defaults to the basename of --in.
		if sp.defaultsToBasename() && len(c.pos) == 0 && c.in != "" && c.in != "-" {
			c.pos = []string{filepath.Base(c.in)}
		}
	}
	for n := range set {
		if !allowed[n] {
			return nil, fmt.Errorf("%s: flag --%s does not apply to this command", c.name, n)
		}
	}
	if c.kind == ckOp {
		if *upload {
			if err := c.stageFile(); err != nil {
				return nil, err
			}
		} else if c.spec.stageOp != 0 {
			if set["in"] {
				return nil, fmt.Errorf("%s: --in requires --upload", c.name)
			}
		} else if allowed["in"] && c.in == "" {
			return nil, fmt.Errorf("%s: --in PATH|- is required", c.name)
		}
		if allowed["out"] && c.out == "" {
			return nil, fmt.Errorf("%s: --out PATH|- is required", c.name)
		}
	}
	return c, nil
}

func (c *command) stageFile() error {
	if c.in == "" || c.in == "-" {
		return fmt.Errorf("%s: --upload requires --in PATH to a local file", c.name)
	}
	// Only the last operand, the card basename, becomes optional.
	count := len(strings.Fields(c.spec.schema))
	if len(c.pos) == count-1 {
		c.pos = append(c.pos, filepath.Base(c.in))
	}
	if len(c.pos) != count {
		return fmt.Errorf("%s: expected %s", c.name, c.spec.uploadSyntax())
	}
	name := c.pos[count-1]
	stager := lookupCode(c.spec.stageOp)
	if !validCardBasename(name, stager.code == opPatchUpload) {
		return fmt.Errorf("%s: invalid card basename %q for %s", c.name, name, stager.name)
	}
	stage, err := parseCommand([]string{stager.name, "--in", c.in, "--", name})
	if err == nil {
		c.stage, c.in = stage, ""
	}
	return err
}

func parseHexCRC(s string) (uint32, error) {
	h := strings.TrimPrefix(strings.ToLower(s), "0x")
	if len(h) == 0 || len(h) > 8 {
		return 0, errors.New("expected 1 to 8 hex digits")
	}
	v, err := strconv.ParseUint(h, 16, 32)
	return uint32(v), err
}

// The product accepts a UTF-8 FatFs basename and a plugin-specific suffix.
// Generic CARD_PUSH can impose a smaller limit on the connected build.
func validCardBasename(name string, patch bool) bool {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) || name[0] == ' ' ||
		strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") || strings.ContainsAny(name, `/\:*?"<>|`) {
		return false
	}
	for _, r := range name {
		if r < 32 || r == 127 {
			return false
		}
	}
	ext := filepath.Ext(name)
	return !patch || strings.EqualFold(ext, ".zplugin") || strings.EqualFold(ext, ".spt")
}

func schemaNeedsLocal(schema string) bool {
	for _, t := range strings.Fields(schema) {
		switch strings.Trim(t, "[]") {
		case "N", "SHA", "BCRC", "DATA":
			return true
		}
	}
	return false
}

func schemaHas(schema, tok string) bool {
	for _, t := range strings.Fields(strings.NewReplacer("[", " ", "]", " ").Replace(schema)) {
		if t == tok {
			return true
		}
	}
	return false
}

func isUserTok(t string) bool {
	switch t {
	case "N", "SHA", "BCRC", "DATA":
		return false
	}
	return true
}

// encodeOperands encodes argv operands against a registry schema.
func encodeOperands(schema string, pos []string, src *source) ([]byte, error) {
	toks := schemaTokens(schema)
	type item struct {
		toks []string
		opt  bool
	}
	var items []item
	for i := 0; i < len(toks); i++ {
		if toks[i] != "[" {
			items = append(items, item{toks: toks[i : i+1]})
			continue
		}
		j := i + 1
		for j < len(toks) && toks[j] != "]" {
			j++
		}
		items = append(items, item{toks: toks[i+1 : j], opt: true})
		i = j
	}
	users := func(ts []string) int {
		n := 0
		for _, t := range ts {
			if isUserTok(t) {
				n++
			}
		}
		return n
	}
	required := 0
	for _, it := range items {
		if !it.opt {
			required += users(it.toks)
		}
	}
	spare := len(pos) - required
	var out []byte
	k := 0
	for _, it := range items {
		if it.opt {
			n := users(it.toks)
			if spare < n {
				continue
			}
			spare -= n
		}
		for _, t := range it.toks {
			kind, label, named := strings.Cut(t, ":")
			var err error
			if out, k, err = encodeTok(out, kind, pos, k, src); err != nil {
				if named {
					return nil, fmt.Errorf("<%s>: %w", label, err)
				}
				return nil, err
			}
		}
	}
	if k < len(pos) {
		if schema == "" {
			return nil, errors.New("takes no operands")
		}
		return nil, fmt.Errorf("too many operands (expected %s)", schemaText(schema, false))
	}
	return out, nil
}

// encodeRaw encodes the raw escape's typed tokens: u8:V u16:V u32:V i32:V
// u64:V hex:HEX str:TEXT, or the bare local tokens N SHA BCRC DATA.
func encodeRaw(pos []string, src *source) ([]byte, error) {
	var out []byte
	for _, p := range pos {
		typ, val, ok := strings.Cut(p, ":")
		var err error
		switch {
		case !ok && !isUserTok(p):
			out, _, err = encodeTok(out, p, nil, 0, src)
		case !ok:
			err = fmt.Errorf("raw operand %q: want TYPE:VALUE (u8 u16 u32 i32 u64 hex str) or N SHA BCRC DATA", p)
		case typ == "hex":
			var b []byte
			if b, err = decodeHex(val); err == nil {
				out = append(out, b...)
			}
		case typ == "str":
			out = append(out, val...)
		default:
			out, _, err = encodeTok(out, typ, []string{val}, 0, src)
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func encodeTok(out []byte, t string, pos []string, k int, src *source) ([]byte, int, error) {
	if !isUserTok(t) {
		if src == nil {
			return nil, k, fmt.Errorf("operand %s needs --in", t)
		}
		switch t {
		case "N":
			out = le.AppendUint32(out, uint32(src.size))
		case "SHA":
			out = append(out, src.sha[:]...)
		case "BCRC":
			out = le.AppendUint32(out, src.crc)
		case "DATA":
			if src.data == nil && src.size != 0 {
				return nil, k, errors.New("inline DATA not loaded")
			}
			out = append(out, src.data...)
		}
		return out, k, nil
	}
	if k >= len(pos) {
		return nil, k, fmt.Errorf("missing operand (%s)", t)
	}
	s := pos[k]
	var err error
	switch t {
	case "crc32":
		var v uint32
		if v, err = parseHexCRC(s); err == nil {
			out = le.AppendUint32(out, v)
		}
	case "u8", "u16", "u32", "u64":
		bits, _ := strconv.Atoi(t[1:])
		var v uint64
		if v, err = strconv.ParseUint(s, 0, bits); err == nil {
			switch bits {
			case 8:
				out = append(out, uint8(v))
			case 16:
				out = le.AppendUint16(out, uint16(v))
			case 32:
				out = le.AppendUint32(out, uint32(v))
			default:
				out = le.AppendUint64(out, v)
			}
		}
	case "i32":
		var v int64
		if v, err = strconv.ParseInt(s, 0, 32); err == nil {
			out = le.AppendUint32(out, uint32(int32(v)))
		}
	case "name", "name8":
		switch {
		case s == "":
			err = errors.New("empty name")
		case strings.IndexByte(s, 0) >= 0:
			err = errors.New("name contains a NUL byte")
		case !utf8.ValidString(s):
			err = errors.New("name is not valid UTF-8")
		case len(s) > 255:
			err = fmt.Errorf("name is %d bytes, at most 255", len(s))
		default:
			if t == "name8" {
				out = append(out, uint8(len(s)))
			}
			out = append(out, s...)
		}
	default:
		err = fmt.Errorf("unknown operand type %q", t)
	}
	if err != nil {
		return nil, k, fmt.Errorf("operand %q (%s): %v", s, t, err)
	}
	return out, k + 1, nil
}

func decodeHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("hex %q has an odd number of digits", s)
	}
	b := make([]byte, len(s)/2)
	for i := range b {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("hex %q: %v", s, err)
		}
		b[i] = uint8(v)
	}
	return b, nil
}

func schemaTokens(schema string) []string {
	return strings.Fields(strings.NewReplacer("[", " [ ", "]", " ] ").Replace(schema))
}

// schemaText renders the wire layout for the index or the named positional
// arguments for a usage line. Square brackets keep optional groups together.
func schemaText(schema string, wire bool) string {
	var parts []string
	for _, t := range schemaTokens(schema) {
		kind, label, named := strings.Cut(t, ":")
		switch {
		case wire:
			t = kind
		case named:
			t = "<" + label + ">"
		case !isUserTok(kind):
			continue
		}
		parts = append(parts, t)
	}
	s := strings.Join(parts, " ")
	s = strings.ReplaceAll(s, "[ ", "[")
	return strings.ReplaceAll(s, " ]", "]")
}
