package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func requestedPage(t *testing.T, args ...string) string {
	t.Helper()
	_, cmds, err := parseArgv(args)
	var topic helpRequest
	if len(cmds) != 0 || !errors.As(err, &topic) {
		t.Fatalf("%q did not request local help: commands=%v, error=%v", args, cmds, err)
	}
	page, err := helpPage(string(topic))
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func TestHelpIndexAndTopics(t *testing.T) {
	index := requestedPage(t, "help")
	if index != requestedPage(t, "--help") {
		t.Fatal("global help differs from the index")
	}
	for _, sp := range registry {
		t.Run(sp.name, func(t *testing.T) {
			group := schemaText(sp.schema, true)
			if group == "" {
				group = "No operands"
			}
			_, body, found := strings.Cut(index, "\n  "+group+"\n")
			body, _, _ = strings.Cut(body, "\n\n")
			entry := fmt.Sprintf("    0x%02x  %s", sp.code, sp.syntax())
			if !found || !strings.Contains(body, entry) || strings.Count(index, entry) != 1 {
				t.Fatalf("missing or duplicate %q in group %q", entry, group)
			}
			for _, tok := range schemaTokens(sp.schema) {
				if tok == "[" || tok == "]" || !isUserTok(tok) {
					continue
				}
				_, label, named := strings.Cut(tok, ":")
				if !named || label == "" {
					t.Fatalf("positional operand %q has no name", tok)
				}
			}
			detail := requestedPage(t, "help", sp.name)
			if sp.help == "" || !strings.Contains(detail, sp.help) {
				t.Fatal("missing command description")
			}
			for _, name := range append([]string{sp.name}, sp.aliases...) {
				if detail != requestedPage(t, name, "--help") || detail != requestedPage(t, "help", name) {
					t.Fatalf("%s does not show the canonical page", name)
				}
			}
		})
	}
	for _, name := range []string{"help", "hello", "status", "raw", "batch"} {
		if requestedPage(t, "help", name) != requestedPage(t, name, "--help") {
			t.Errorf("local forms differ for %s", name)
		}
	}
	if _, err := helpPage("typo"); err == nil {
		t.Error("unknown help topic accepted")
	}
}

func TestHelpForStorageOperands(t *testing.T) {
	for _, tc := range []struct {
		name  string
		usage string
		terms []string
	}{
		{"history", "history", []string{"No operands.", "installed plugin name", "resume cursors", "plugin-history", "plugin-status"}},
		{"nor-pull", "nor-pull <flash_off> <len> --out PATH", []string{"bytes from the start of NOR", "byte count", "0x20000", "--force"}},
		{"nor-hash", "nor-hash <flash_off> <len>", []string{"bytes from the start of NOR", "byte count"}},
		{"nor-read", "nor-read <flash_off> <len>", []string{"bytes from the start of NOR", "byte count", "1024"}},
		{"nor-erase", "nor-erase <unit_index> <unit_crc32>", []string{"erase unit"}},
		{"nand-lstat", "nand-lstat", []string{"No operands."}},
		{"nand-lread", "nand-lread <lpn>", []string{"one logical page number"}},
		{"nand-lpull", "nand-lpull <first_lpn> <last_lpn> --out PATH", []string{"inclusive", "three pages", "--allow-unmapped"}},
		{"upload", "upload [<plugin_name>] --in PATH", []string{"basename", "--in -"}},
		{"nor-dump", "nor-dump <has_extent> [<flash_off> <len>] <card_name>", []string{"0 <card_name>", "1 <flash_off> <len> <card_name>"}},
	} {
		page := requestedPage(t, "help", tc.name)
		if !strings.HasPrefix(page, "Usage: sapp "+tc.usage+"\n") {
			t.Errorf("%s: unexpected usage line %q", tc.name, strings.SplitN(page, "\n", 2)[0])
		}
		for _, term := range tc.terms {
			if !strings.Contains(page, term) {
				t.Errorf("%s: missing %q", tc.name, term)
			}
		}
	}
}

func TestHelpRespectsArguments(t *testing.T) {
	// File option values and names following -- can look like help flags.
	c, err := parseCommand([]string{"pull", "--out", "--help", "--", "--help"})
	if err != nil || c.out != "--help" || len(c.pos) != 1 || c.pos[0] != "--help" {
		t.Fatalf("lost literal --help: %+v %v", c, err)
	}
	if got := requestedPage(t, "--tty", "/nonexistent", "ver", "+", "nor-pull", "0", "--help"); got != requestedPage(t, "help", "nor-pull") {
		t.Fatal("help after a positional operand in a batch chose the wrong page")
	}
}

func TestTTYPathSelection(t *testing.T) {
	const darwinPort = "/dev/tty.usbmodem1234"
	for _, tc := range []struct{ env, flag, want string }{
		{"", "", defaultTTY},
		{darwinPort, "", darwinPort},
		{darwinPort, "COM3", "COM3"},
		{"COM3", darwinPort, darwinPort},
	} {
		t.Setenv("SAPP_TTY", tc.env)
		var args []string
		if tc.flag != "" {
			args = []string{"--tty", tc.flag}
		}
		cfg, _, err := parseArgv(append(args, "ver"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.tty != tc.want {
			t.Errorf("SAPP_TTY=%q --tty=%q: got %q, want %q", tc.env, tc.flag, cfg.tty, tc.want)
		}
	}
}

func TestNamedOperandWireVectors(t *testing.T) {
	for _, tc := range []struct{ op, pos, wire string }{
		{"nor-pull", "0x20000 4096", "0000020000100000"},
		{"nor-hash", "0x20000 4096", "0000020000100000"},
		{"nor-read", "0x20000 16", "0000020010000000"},
		{"nand-lstat", "", ""},
		{"nand-lread", "0x1234", "34120000"},
		{"nand-lpull", "20 22", "1400000016000000"},
		{"nor-dump", "0 A", "0041"},
		{"nor-dump", "1 0x20000 0x10 A", "01000002001000000041"},
		{"nor-program", "0x10 0", "100000000200000000aabb"},
		{"nor-program", "0x10 1 0x12345678", "10000000020000000178563412aabb"},
		{"nor-push", "0x10 0x12345678", "100000000200000078563412efbeadde"},
	} {
		src := &source{size: 2, crc: 0xdeadbeef, data: []byte{0xaa, 0xbb}}
		body, err := encodeOperands(lookupOp(tc.op).schema, strings.Fields(tc.pos), src)
		if err != nil || hex.EncodeToString(body) != tc.wire {
			t.Errorf("%s %s: got %x (%v), want %s", tc.op, tc.pos, body, err, tc.wire)
		}
	}
}

func TestProductionVerbManuals(t *testing.T) {
	cases := []struct {
		verb  string
		terms []string
	}{
		{"upload", []string{"Usage: sapp upload", "Device behavior:", "Output:", "Errors:", "Timing:", "Examples:", "sent=false", "ENGINE_ERROR", "ERR upload_integrity"}},
		{"check", []string{"Usage: sapp check", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "--upload", "PLUGIN metadata=ok", "DONE PLUGIN CHECK", "detail=6"}},
		{"install", []string{"Usage: sapp install", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "--upload", "ERR PLUGIN history state", "detail=10", "detail=6", "detached=true", "DONE PLUGIN active"}},
		{"revert", []string{"Usage: sapp revert", "Device behavior", "Crash recovery", "Output:", "Errors:", "Timing:", "Examples:", "PLUGIN torn_unit", "PLUGIN scratch_restore", "DONE PLUGIN REVERT stock", "revert ls [--ep0]"}},
		{"list", []string{"Usage: sapp list", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "zplugin", "image", "DONE LIST"}},
		{"history", []string{"Usage: sapp history", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "HISTORY state=empty", "MEMBER index=", "revertable="}},
		{"info", []string{"Usage: sapp info", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "fw_stock", "status 2"}},
		{"flash", []string{"Usage: sapp flash", "Subcommands", "Device behavior:", "Errors:", "Timing:", "Examples:", "DECODED Nikon update package", "ERR flash_verify directory", "flash --check", "flash --force", "PLAN", "290 s", "production builds"}},
		{"card-list", []string{"Usage: sapp card-list", "Flags:", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "Aliases: ls."}},
		{"card-read", []string{"Usage: sapp card-read", "Flags:", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "Aliases: cat.", "sapp pull"}},
		{"pull", []string{"Usage: sapp pull", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "PATH.part", "128 MiB", "Aliases: card-pull, get."}},
		{"push", []string{"Usage: sapp push", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "128 MiB", "sapp activate", "Aliases: card-push, recv."}},
		{"card-hash", []string{"Usage: sapp card-hash", "Flags:", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "byte_count", "Aliases: crc."}},
		{"activate", []string{"Usage: sapp activate", "Flags:", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "SAPPLED.BIN", "PARK.BIN", "FR_INVALID_NAME", "Aliases: card-activate."}},
		{"status", []string{"Usage: sapp status", "Views:", "Flags:", "Device behavior:", "Output:", "Errors:", "Timing:", "Examples:", "--ep0", "build identity"}},
		{"ver", []string{"Usage: sapp ver", "Forms and flags:", "Device behavior", "Output:", "Errors:", "Timing:", "Examples:", "view 4", "--ep0", "echo_nonce"}},
		{"cancel", []string{"Usage: sapp cancel", "Flags:", "DETACHED", "Device behavior:", "Output:", "Errors:", "Timing:", "Examples:", "STALE", "--ep0 is NOT accepted", "job_serial"}},
		{"batch", []string{"Usage: sapp batch", "Flags:", "Greedy-operand trap:", "Device behavior:", "Output:", "Errors:", "Timing:", "Examples:", "--next", "batch ver info --next", "batch ver --next info --next history"}},
	}
	for _, tc := range cases {
		t.Run(tc.verb, func(t *testing.T) {
			page := requestedPage(t, "help", tc.verb)
			if page != requestedPage(t, tc.verb, "--help") {
				t.Fatalf("%s: help and --help differ", tc.verb)
			}
			for _, term := range tc.terms {
				if !strings.Contains(page, term) {
					t.Errorf("%s manual missing %q", tc.verb, term)
				}
			}
		})
	}
}

func TestEveryRegistryVerbHasDetailedManual(t *testing.T) {
	for _, sp := range registry {
		t.Run(sp.name, func(t *testing.T) {
			if extra := verbManual(sp.name); extra == "" {
				t.Fatalf("registry verb %q has no verbManual entry", sp.name)
			}
		})
	}
}

func TestSubcommandHelpAndCriticalAuditFixes(t *testing.T) {
	// Subcommand help pages resolve identically via `help ...` and `... --help`.
	for _, tc := range []struct {
		helpArgs []string
		flagArgs []string
		terms    []string
	}{
		{
			[]string{"help", "history", "purge"},
			[]string{"history", "purge", "--help"},
			[]string{"Usage: sapp history purge", "SAPHIST2", "zero NOR writes", "discarded="},
		},
		{
			[]string{"help", "history", "clear"},
			[]string{"history", "clear", "--help"},
			[]string{"Usage: sapp history purge", "history clear"},
		},
		{
			[]string{"help", "flash", "eg"},
			[]string{"flash", "eg", "--help"},
			[]string{"Usage: sapp flash eg <image_name>", "--upload --in PATH", "purges the private NAND revert history"},
		},
		{
			[]string{"help", "flash", "--check", "eg"},
			[]string{"flash", "--check", "eg", "--help"},
			[]string{"Usage: sapp flash --check eg <image_name>", "subops 7/8/9", "without writing"},
		},
		{
			[]string{"help", "flash", "--force", "eg"},
			[]string{"flash", "--force", "eg", "--help"},
			[]string{"Usage: sapp flash --force eg <image_name>", "--upload --in PATH", "subops 10/11/12", "WITHOUT pre-flash input validation"},
		},
		{
			[]string{"help", "flash", "--force", "both"},
			[]string{"flash", "--force", "both", "--help"},
			[]string{"Usage: sapp flash --force both <eg_name> <li_name>", "view3.force=true"},
		},
	} {
		hPage := requestedPage(t, tc.helpArgs...)
		fPage := requestedPage(t, tc.flagArgs...)
		if hPage != fPage {
			t.Fatalf("%v vs %v: help pages differ", tc.helpArgs, tc.flagArgs)
		}
		for _, term := range tc.terms {
			if !strings.Contains(hPage, term) {
				t.Errorf("%v missing %q", tc.helpArgs, term)
			}
		}
	}

	// flash top-level help must NOT advertise --upload for `flash both` and MUST advertise it for `flash --force eg/li`.
	flashPage := requestedPage(t, "help", "flash")
	if strings.Contains(flashPage, "sapp flash both <eg_name> [<li_name>] --upload") {
		t.Error("flash help falsely advertises --upload for flash both")
	}
	for _, want := range []string{
		"sapp flash --force eg [<image_name>] --upload --in PATH",
		"sapp flash --force li [<image_name>] --upload --in PATH",
		"sapp flash --force both <eg_name> <li_name>",
	} {
		if !strings.Contains(flashPage, want) {
			t.Errorf("flash help missing %q", want)
		}
	}

	// Critical dev-verb audit fixes must remain documented.
	for _, tc := range []struct {
		verb  string
		terms []string
	}{
		{"mem-read", []string{"default 256", "4 to 1024", "4-byte-aligned"}},
		{"mem-write", []string{"4-byte-aligned", "readback", "NO address protection"}},
		{"nor-program", []string{"1->0 bit clearing", "ALWAYS rejected", "--no-confirm", "sapp nor-program <flash_off> --no-confirm --in PATH"}},
		{"nor-write-inline", []string{"ERASES THE ENTIRE NOR ERASE UNIT", "0xFF", "sapp nor-write-inline <flash_off> --no-confirm --in PATH"}},
		{"nor-write-stream", []string{"ERASES THE ENTIRE NOR ERASE UNIT", "0xFF", "sapp nor-write-stream <flash_off> --no-confirm --in PATH"}},
		{"nor-push", []string{"MANDATORY post-write rule", "sapp nor-push <flash_off> --no-confirm --in PATH"}},
		{"nor-erase", []string{"0..1023", "0..2047", "sapp nor-erase <unit_index> --no-confirm"}},
		{"nand-write", []string{"UNROUTED on current Milestone N builds"}},
		{"nand-erase", []string{"UNROUTED on current Milestone N builds"}},
		{"nand-lwrite", []string{"UNROUTED on current Milestone N builds"}},
		{"nand-ldiscard", []string{"UNROUTED on current Milestone N builds"}},
		{"inp-init", []string{"Milestone C2 research builds only"}},
		{"history", []string{"sapp history purge", "sapp history clear", "only purge/clear accepted"}},
	} {
		page := requestedPage(t, "help", tc.verb)
		for _, term := range tc.terms {
			if !strings.Contains(page, term) {
				t.Errorf("%s help missing %q", tc.verb, term)
			}
		}
	}
}
