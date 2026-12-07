// Command sapp is the agent-facing host client for the SAP1 v1 framed
// protocol over a USB CDC tty.
//
//	sapp [GLOBAL FLAGS] COMMAND [FLAGS] [OPERANDS] [+ COMMAND ...]
//
// One invocation is one tty open, one fresh epoch, one HELLO; `+` (or
// `--next`) runs further commands on the same session after each FIN.
// stdout carries one JSON result per command (NDJSON), or only the stream
// body when a command uses `--out -`. stderr carries JSON-lines progress and
// diagnostics. The exit code is the outcome; no prose needs parsing.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"
)

// Build identity metadata. Release builds override these via -ldflags, e.g.:
//
//	-X main.buildProduct=zfc -X main.buildVersion=0.2.0 -X main.buildChannel=release
//
// Unstamped `go build` binaries default to the "dev" channel and append Go's
// embedded VCS revision (and -dirty when modified) so dev builds are always
// distinguishable from published releases.
var (
	buildProduct = "ZFlashCli"
	buildVersion = "0.2.0"
	buildChannel = "dev"
	buildCommit  = ""
	buildDirty   = ""
)

func versionString() string {
	commit, dirty := buildCommit, buildDirty
	if commit == "" || dirty == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					if commit == "" {
						commit = s.Value
					}
				case "vcs.modified":
					if dirty == "" {
						dirty = s.Value
					}
				}
			}
		}
	}
	return formatVersionString(buildProduct, buildVersion, buildChannel, commit, dirty == "true")
}

func formatVersionString(product, version, channel, commit string, dirty bool) string {
	ver := version
	if channel != "" && channel != "release" {
		ver += "-" + channel
		short := commit
		if len(short) > 8 {
			short = short[:8]
		}
		if short != "" {
			ver += "+" + short
			if dirty {
				ver += "-dirty"
			}
		} else if dirty {
			ver += "+dirty"
		}
	}
	return fmt.Sprintf("%s %s (SAP1 v1)", product, ver)
}

const linuxDefaultTTY = "/dev/serial/by-id/usb-1209_0001-if00"

var errNoEP0 = errors.New("EP0 status interface unavailable")

// WinUSB serves individual observer requests. Keep a Windows CDC session
// from holding MI_02 while another process wants to observe it.
const pollEP0InSession = supportsEP0 && runtime.GOOS != "windows"

// Exit codes. 0-5 are the documented classes; 130 is an explicit interrupt.
const (
	exitOK          = 0 // successful operation or local capability result
	exitDevice      = 1 // device refusal/failure, or a response rejected by verification
	exitUsage       = 2 // usage, local file, permission or local I/O error
	exitTransport   = 3 // link, framing or protocol failure, missing FIN
	exitTimeout     = 4 // a bounded wait expired (connect, busy lock, idle, total)
	exitConsent     = 5 // confirmation required, declined or mismatched
	exitInterrupted = 130
)

type config struct {
	tty              string
	lock             string
	connectTimeout   time.Duration
	idleTimeout      time.Duration
	timeout          time.Duration
	recoverTimeout   time.Duration
	progressInterval time.Duration
	pollInterval     time.Duration
	noProgress       bool
	keepGoing        bool
	noRecover        bool
	text             bool
	noEP0            bool
	verbose          bool
}

// result is the one stdout record per started command. Field order is the
// key order; nothing in it depends on time, so equal device state gives
// equal bytes.
type result struct {
	T             string         `json:"t,omitempty"` // "result" only when written to stderr
	Op            string         `json:"op"`
	Opcode        string         `json:"opcode"`
	ID            uint16         `json:"id"`
	Result        string         `json:"result"` // FIN name, NO_FIN, NOT_SENT or local UNAVAILABLE
	Code          *uint8         `json:"code"`
	Phase         *uint8         `json:"phase"`
	Detail        *int32         `json:"detail"`
	Job           *uint32        `json:"job"`
	Exit          int            `json:"exit"`
	Error         string         `json:"error,omitempty"`
	Stage         string         `json:"stage,omitempty"`
	Msg           string         `json:"msg,omitempty"`
	Sent          bool           `json:"sent"`
	InDoubt       bool           `json:"in_doubt"`
	RetrySafe     *bool          `json:"retry_safe"`
	WindowAborted bool           `json:"window_aborted,omitempty"`
	Text          *string        `json:"text,omitempty"`
	Data          map[string]any `json:"data,omitempty"`
	Stream        *streamResult  `json:"stream,omitempty"`
	Staging       *result        `json:"staging,omitempty"` // verified prerequisite or its failure
	Output        string         `json:"output,omitempty"`
	Partial       string         `json:"partial,omitempty"`
	Recovered     map[string]any `json:"recovered,omitempty"`
}

type streamResult struct {
	Dir          string         `json:"dir"`
	Format       uint8          `json:"format"`
	Announced    uint64         `json:"announced"`
	Bytes        int64          `json:"bytes"`
	MissingBytes uint64         `json:"missing_bytes,omitempty"`
	CRC32        string         `json:"crc32,omitempty"`
	End          string         `json:"end,omitempty"`
	Native       map[string]any `json:"native,omitempty"`
	Device       map[string]any `json:"device,omitempty"`
}

type output struct {
	stdout, stderr  io.Writer
	resultsToStderr bool
	verbose         bool
}

func (o *output) result(r *result) {
	w := o.stdout
	if o.resultsToStderr {
		r.T, w = "result", o.stderr
	}
	b, err := json.Marshal(r)
	if err != nil {
		b = []byte(fmt.Sprintf(`{"op":%q,"exit":%d,"error":"internal","msg":%q}`, r.Op, r.Exit, err.Error()))
	}
	w.Write(append(b, '\n'))
}

// diag writes one JSON line to stderr with keys in the given order.
func (o *output) diag(t string, kv ...any) {
	b := []byte(`{"t":`)
	b = appendJSON(b, t)
	for i := 0; i+1 < len(kv); i += 2 {
		k, _ := kv[i].(string)
		b = append(b, ',')
		b = appendJSON(b, k)
		b = append(b, ':')
		b = appendJSON(b, kv[i+1])
	}
	o.stderr.Write(append(b, '}', '\n'))
}

func (o *output) debug(t string, kv ...any) {
	if o.verbose {
		o.diag("debug", append([]any{"event", t}, kv...)...)
	}
}

func appendJSON(b []byte, v any) []byte {
	j, err := json.Marshal(v)
	if err != nil {
		j, _ = json.Marshal(fmt.Sprint(v))
	}
	return append(b, j...)
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	signal.Ignore(syscall.SIGPIPE) // a closed stdout becomes EPIPE, handled like any sink failure
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	out := &output{stdout: os.Stdout, stderr: os.Stderr}

	cfg, cmds, err := parseArgv(args)
	var help helpRequest
	if errors.As(err, &help) {
		var page string
		page, err = helpPage(string(help))
		if err == nil {
			fmt.Fprint(os.Stdout, page)
			return exitOK
		}
	}
	switch {
	case err == errVersion:
		fmt.Fprintln(os.Stdout, versionString())
		return exitOK
	case err != nil:
		out.diag("error", "exit", exitUsage, "error", "usage", "sent", false, "msg", err.Error())
		return exitUsage
	}
	out.verbose = cfg.verbose
	for _, c := range cmds {
		if c.out == "-" {
			out.resultsToStderr = true // stdout carries only the body
		}
	}

	// Everything local is resolved before the tty is opened.
	for i, c := range cmds {
		if f := prepare(c, cfg, sigs); f != nil {
			out.diag("error", "exit", f.exit, "error", f.err, "op", c.name, "sent", false,
				"msg", f.msg, "not_sent", names(cmds[i:]))
			return f.exit
		}
	}

	for len(cmds) > 0 && cmds[0].directEP0() {
		r := ep0Status(cfg, out, cmds[0], true)
		out.result(r)
		if r.Exit != exitOK {
			return r.Exit
		}
		cmds = cmds[1:]
	}
	if len(cmds) == 0 {
		return exitOK
	}
	if cfg.tty == "" {
		out.diag("error", "exit", exitUsage, "error", "usage", "sent", false, "msg", "specify a serial port with --tty PATH or SAPP_TTY")
		return exitUsage
	}

	// An observer never opens an owned tty: a lone status uses EP0. If EP0 is
	// not usable and was not asked for explicitly, the normal path waits for
	// the lock (bounded by --connect-timeout).
	if c := cmds[0]; supportsEP0 && len(cmds) == 1 && c.kind == ckStatus && (c.ep0 || (!cfg.noEP0 && lockHeld(cfg))) {
		if r := ep0Status(cfg, out, c, c.ep0); r != nil {
			out.result(r)
			return r.Exit
		}
	}

	s, f := connect(cfg, out, sigs)
	if f != nil {
		out.diag("error", "exit", f.exit, "error", f.err, "stage", "connect", "sent", false,
			"retry_safe", true, "msg", f.msg, "not_sent", names(cmds))
		return f.exit
	}
	defer s.close()

	exit := exitOK
	for i, c := range cmds {
		r := s.run(c)
		out.result(r)
		if r.Exit == exitOK {
			continue
		}
		if exit == exitOK {
			exit = r.Exit
		}
		goOn := cfg.keepGoing && !s.dead && (r.Exit == exitDevice || r.Exit == exitConsent)
		if !goOn {
			if rest := cmds[i+1:]; len(rest) > 0 {
				out.diag("exit", "exit", exit, "not_sent", names(rest))
			}
			return exit
		}
	}
	return exit
}

func names(cmds []*command) []string {
	l := make([]string, len(cmds))
	for i, c := range cmds {
		l[i] = c.name
	}
	return l
}

// prepare loads and hashes --in, checks --out and encodes the operands.
func prepare(c *command, cfg *config, sigs <-chan os.Signal) *failure {
	if c.in != "" {
		needData := (c.spec != nil && schemaHas(c.spec.schema, "DATA")) || (c.kind == ckRaw && rawHas(c.pos, "DATA"))
		src, err := loadSource(c.in, needData, cfg.idleTimeout, sigs)
		switch {
		case errors.Is(err, errInterrupted):
			return fail(exitInterrupted, "interrupted", "interrupted while reading stdin")
		case errors.Is(err, errTimeout):
			return fail(exitTimeout, "timeout", "%v", err)
		case err != nil:
			return fail(exitUsage, "local_file", "--in: %v", err)
		}
		c.src = src
	}
	if c.out != "" && c.out != "-" && !c.force {
		if _, err := os.Lstat(c.out); err == nil {
			return fail(exitUsage, "local_file", "%s exists (use --force to replace it)", c.out)
		}
	}
	var err error
	switch c.kind {
	case ckOp:
		pos := c.pos
		if c.noConfirm {
			switch c.opcode {
			case 0x37:
				if len(pos) != 1 {
					err = errors.New("--no-confirm takes only <flash_off> (omit has_hash and unit_crc32)")
				} else {
					pos = []string{pos[0], "0"}
				}
			case 0x38, 0x39, 0x3a, 0x3b, 0x4f:
				if len(pos) != 1 {
					err = errors.New("--no-confirm takes only the target address/index (omit live CRC-32)")
				} else {
					pos = []string{pos[0], "0"}
				}
			}
		}
		if err == nil {
			c.operands, err = encodeOperands(c.spec.schema, pos, c.src)
		}
		if err == nil && c.noConfirm {
			if c.opcode == 0x52 {
				c.operands = append(c.operands, 0x00, devFlagNoConfirm)
			} else {
				c.operands = append(c.operands, devFlagNoConfirm)
			}
		}
		if err == nil && c.spec.subop != 0 {
			c.operands = append([]byte{c.spec.subop}, c.operands...)
		}
		if err == nil && c.opcode == opCANCEL && (len(c.operands) != 4 || le.Uint32(c.operands) == 0) {
			err = errors.New("CANCEL needs the nonzero job serial observed in STATUS")
		}
	case ckRaw:
		c.operands, err = encodeRaw(c.pos, c.src)
	case ckStatus:
		c.operands = []byte{c.view}
	}
	if err != nil {
		return fail(exitUsage, "usage", "%s: %v", c.name, err)
	}
	if eLen+len(c.operands) > maxTxPay {
		return fail(exitUsage, "usage", "%s: request payload is %d bytes, SAP1 allows %d", c.name, eLen+len(c.operands), maxTxPay)
	}
	if c.stage != nil {
		return prepare(c.stage, cfg, sigs)
	}
	return nil
}

func rawHas(pos []string, tok string) bool {
	for _, p := range pos {
		if p == tok {
			return true
		}
	}
	return false
}

func (c *command) directEP0() bool { return !pollEP0InSession && c.kind == ckStatus && c.ep0 }

// ep0Status reads a STATUS view over the vendor EP0 request without opening
// or locking the tty, so it can observe another process's session.
func ep0Status(cfg *config, out *output, c *command, explicit bool) *result {
	e, err := openEP0(cfg.tty)
	if err != nil {
		if !explicit {
			out.diag("note", "msg", "the tty is owned by another process and EP0 is unavailable; waiting for the lock", "reason", err.Error())
			return nil
		}
		r := newResult(c)
		if errors.Is(err, errNoEP0) {
			r.Result, r.Msg = "UNAVAILABLE", err.Error()
			r.Data = map[string]any{"source": "ep0", "available": false, "view": c.view}
			return r
		}
		code, kind := exitTransport, "ep0_unavailable"
		if errors.Is(err, os.ErrPermission) {
			code, kind = exitUsage, "permission"
		}
		return r.fail(code, kind, "EP0: %v", err)
	}
	defer e.close()
	return ep0ViewResult(c, e.read)
}

func ep0ViewResult(c *command, read func(uint16, int) ([]byte, error)) *result {
	r := newResult(c)
	b, err := read(uint16(c.view), viewLen(c.view))
	if err == nil {
		r.Data, err = viewFields(c.view, b)
	}
	if err != nil {
		if runtime.GOOS == "windows" {
			// A control request has been attempted on the bound interface.
			r.Result, r.Sent = "EP0_ERROR", true
			return r.fail(exitTransport, "ep0_read", "EP0 view %d: %v", c.view, err)
		}
		return r.fail(exitTransport, "ep0_unavailable", "EP0 view %d: %v", c.view, err)
	}
	r.Data["source"] = "ep0"
	r.Result, r.Sent = "EP0", true
	t := true
	r.RetrySafe = &t
	return r
}

// ---- argv ----

var errVersion = errors.New("version")

type durationValue struct{ p *time.Duration }

func (d durationValue) String() string {
	if d.p == nil {
		return ""
	}
	return d.p.String()
}

// Set accepts Go durations (90s, 5m, 2h) or bare seconds; positive and finite only.
func (d durationValue) Set(s string) error {
	var v time.Duration
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 || f > 1e8 {
			return errors.New("want a positive, finite duration")
		}
		v = time.Duration(f * float64(time.Second))
	} else {
		if v, err = time.ParseDuration(s); err != nil {
			return err
		}
	}
	if v <= 0 {
		return errors.New("want a positive duration")
	}
	*d.p = v
	return nil
}

func parseArgv(args []string) (*config, []*command, error) {
	cfg := &config{
		tty:              os.Getenv("SAPP_TTY"),
		lock:             os.Getenv("SAPP_LOCK"),
		connectTimeout:   5 * time.Second,
		idleTimeout:      120 * time.Second,
		timeout:          2 * time.Hour,
		recoverTimeout:   10 * time.Second,
		progressInterval: time.Second,
		pollInterval:     500 * time.Millisecond,
	}
	if cfg.tty == "" {
		cfg.tty = defaultTTY
	}
	fset := flag.NewFlagSet("sapp", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	fset.StringVar(&cfg.tty, "tty", cfg.tty, "")
	fset.StringVar(&cfg.lock, "lock", cfg.lock, "")
	fset.Var(durationValue{&cfg.connectTimeout}, "connect-timeout", "")
	fset.Var(durationValue{&cfg.idleTimeout}, "idle-timeout", "")
	fset.Var(durationValue{&cfg.timeout}, "timeout", "")
	fset.Var(durationValue{&cfg.recoverTimeout}, "recover-timeout", "")
	fset.Var(durationValue{&cfg.progressInterval}, "progress-interval", "")
	fset.Var(durationValue{&cfg.pollInterval}, "poll-interval", "")
	fset.BoolVar(&cfg.noProgress, "no-progress", false, "")
	fset.BoolVar(&cfg.keepGoing, "keep-going", false, "")
	fset.BoolVar(&cfg.noRecover, "no-recover", false, "")
	fset.BoolVar(&cfg.text, "text", false, "")
	fset.BoolVar(&cfg.noEP0, "no-ep0", false, "")
	fset.BoolVar(&cfg.verbose, "v", false, "")
	help := fset.Bool("help", false, "")
	fset.BoolVar(help, "h", false, "")
	ver := fset.Bool("version", false, "")
	if err := fset.Parse(args); err != nil {
		return nil, nil, err
	}
	if *help {
		return nil, nil, helpRequest("")
	}
	if *ver {
		return nil, nil, errVersion
	}
	rest := fset.Args()
	if len(rest) > 0 && rest[0] == "batch" {
		if len(rest) == 2 && (rest[1] == "--help" || rest[1] == "-h") {
			return nil, nil, helpRequest("batch")
		}
		rest = rest[1:]
	}
	if len(rest) == 0 {
		return nil, nil, errors.New("no command (sapp --help lists them)")
	}
	var cmds []*command
	var cur []string
	flush := func() error {
		if len(cur) == 0 {
			return errors.New("empty command in a batch")
		}
		c, err := parseCommand(cur)
		if err != nil {
			return err
		}
		cmds = append(cmds, c)
		cur = nil
		return nil
	}
	for _, a := range rest {
		if a == "+" || a == "--next" {
			if err := flush(); err != nil {
				return nil, nil, err
			}
			continue
		}
		cur = append(cur, a)
	}
	if err := flush(); err != nil {
		return nil, nil, err
	}
	stdin, stdout := 0, 0
	for _, c := range cmds {
		if c.in == "-" {
			stdin++
		}
		if c.out == "-" {
			stdout++
		}
	}
	if stdin > 1 || stdout > 1 {
		return nil, nil, errors.New("at most one command per invocation may use --in - and one --out -")
	}
	return cfg, cmds, nil
}
