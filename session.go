package main

// One session = one exclusively owned tty, one fresh CDC epoch, one HELLO.
// main's goroutine owns every frame write, every output record and every
// bound. The reader goroutine owns the receive side (including device->host
// bodies); a body goroutine exists only during an upload; an EP0 poller runs
// while a request is open when usbfs access is available.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	tickEvery     = 250 * time.Millisecond // bound and progress resolution; never delays a frame
	helloResend   = time.Second            // same-nonce HELLO resend on a provably clean boundary
	openRetry     = 50 * time.Millisecond  // only while the node is missing or busy
	sidebandEvery = 5 * time.Second        // sideband STATUS cadence when EP0 is unavailable
	maxText       = 1 << 20
)

type failure struct {
	exit int
	err  string
	msg  string
}

func fail(exit int, err, format string, a ...any) *failure {
	return &failure{exit: exit, err: err, msg: fmt.Sprintf(format, a...)}
}

type rxEvent struct {
	f    frame
	err  error
	body *bodyEnd
}

type serialReadTrace interface {
	enableReadTrace()
	reportReadTrace(*output, time.Time, int64)
}

type session struct {
	cfg       *config
	out       *output
	sigs      <-chan os.Signal
	lock      *os.File
	tty       *ttyPort
	readTrace serialReadTrace
	br        *bufio.Reader
	rxCount   atomic.Int64 // bytes read from the tty (handshake bookkeeping)
	ep        epoch
	hello     *helloInfo
	model     *modelProfile
	nextID    uint32
	rx        chan rxEvent
	ep0       *ep0Dev
	dead      bool // no further request may be written on this epoch
	pull      atomic.Pointer[pullPlan]
	rxBody    atomic.Int64
	txBody    atomic.Int64
	lateID    uint16 // a sideband that may still be answered with CONTROL_REJECT
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func interrupted() *failure {
	return fail(exitInterrupted, "interrupted", "signal received before the request was sent")
}

func (s *session) gotSignal() bool {
	select {
	case <-s.sigs:
		return true
	default:
		return false
	}
}

func (s *session) modelProfile() *modelProfile {
	if s.model != nil {
		return s.model
	}
	if s.hello != nil {
		return lookupModel(s.hello.Model)
	}
	return nil
}

// ---- connect ----

func connect(cfg *config, out *output, sigs <-chan os.Signal) (*session, *failure) {
	s := &session{cfg: cfg, out: out, sigs: sigs}
	start := time.Now()
	deadline := start.Add(cfg.connectTimeout)
	if f := s.acquireLock(deadline); f != nil {
		return nil, f
	}
	if f := s.dial(deadline); f != nil {
		s.close()
		return nil, f
	}
	kv := []any{"generation", s.ep.gen, "version", s.hello.Version, "dev", s.hello.Dev,
		"text", s.hello.Text, "model", s.hello.Model}
	if p := s.modelProfile(); p != nil {
		kv = append(kv, "nor_unit_bytes", p.NORUnitBytes)
	}
	kv = append(kv, "build", s.hello.Build, "ms", time.Since(start).Milliseconds())
	out.diag("hello", kv...)
	return s, nil
}

func lockPathFor(cfg *config) string {
	if cfg.lock != "" {
		return cfg.lock
	}
	return defaultLockPath(cfg.tty)
}

var errLockHeld = errors.New("lock held")

func tryFileLock(path string) (*os.File, bool, error) {
	f, err := openLockFile(path)
	if errors.Is(err, errLockHeld) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	busy, err := flockTry(f)
	if busy || err != nil {
		f.Close()
		return nil, busy, err
	}
	return f, false, nil
}

func tryHostLock(cfg *config) (*os.File, bool, error) {
	if cfg.lock == "" {
		return tryDefaultLock(defaultLockPath(cfg.tty))
	}
	return tryFileLock(cfg.lock)
}

// acquireLock never leaves a blocked waiter that could acquire ownership
// after this caller has timed out or been interrupted.
func (s *session) acquireLock(deadline time.Time) *failure {
	retry := time.NewTicker(openRetry)
	defer retry.Stop()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		f, busy, err := tryHostLock(s.cfg)
		if err != nil {
			return fail(exitUsage, "local_file", "lock %s: %v", lockPathFor(s.cfg), err)
		}
		if !busy {
			s.lock = f
			return nil
		}
		select {
		case <-retry.C:
		case <-timer.C:
			msg := "another process holds %s"
			if supportsEP0 {
				msg += " (use `sapp status --ep0` to observe it)"
			}
			return fail(exitTimeout, "busy", msg, lockPathFor(s.cfg))
		case <-s.sigs:
			return interrupted()
		}
	}
}

func lockHeld(cfg *config) bool {
	f, busy, _ := tryHostLock(cfg)
	if f != nil {
		f.Close()
	}
	return busy
}

// dial opens the tty, establishes a fresh epoch and negotiates HELLO.
func (s *session) dial(deadline time.Time) *failure {
	if f := s.openTTY(deadline); f != nil {
		return f
	}
	if f := s.handshake(deadline); f != nil {
		s.closeTTY()
		return f
	}
	s.dead = false
	s.rx = make(chan rxEvent, 16)
	go s.reader(s.br, s.rx, s.ep)
	if pollEP0InSession && s.ep0 == nil && !s.cfg.noEP0 {
		e, err := openEP0(s.cfg.tty)
		if err != nil {
			s.out.diag("note", "msg", "EP0 status unavailable; progress falls back to host-side counts", "reason", err.Error())
		} else {
			s.ep0 = e
		}
	}
	return nil
}

func (s *session) openTTY(deadline time.Time) *failure {
	for {
		f, err := openTTY(s.cfg.tty)
		if err == nil {
			s.tty = f
			if s.cfg.verbose {
				s.readTrace, _ = any(f).(serialReadTrace)
				if s.readTrace != nil {
					s.readTrace.enableReadTrace()
				}
			}
			return nil
		}
		class := openErrClass(err)
		switch class {
		case "permission":
			return fail(exitUsage, "permission", "%v", err)
		case "busy", "missing":
		default:
			return fail(exitTransport, "open_failed", "%v", err)
		}
		if time.Until(deadline) < openRetry {
			if class == "busy" {
				return fail(exitTimeout, "busy", "%s is held open exclusively by another process", s.cfg.tty)
			}
			return fail(exitTransport, "no_device", "%v", err)
		}
		select {
		case <-time.After(openRetry):
		case <-s.sigs:
			return interrupted()
		}
	}
}

// handshake: for a newly opened fd of unknown ownership the spec requires a
// fresh generation before any application byte: DTR low/high on the
// exclusively owned tty, retire stale host input, then HELLO. A HELLO lost to
// a race is resent once with the same nonce only when nothing at all arrived
// (a provably clean boundary); anything else resets the epoch again.
func (s *session) handshake(deadline time.Time) *failure {
	why := ""
	for attempt := 1; ; attempt++ {
		if err := fdControl(s.tty, resetEpoch); err != nil {
			return fail(exitTransport, "link_lost", "epoch reset: %v", err)
		}
		s.br = bufio.NewReaderSize(countingReader{s.tty, &s.rxCount}, 64<<10)
		if s.cfg.text {
			retry, f := s.textUpgrade(deadline)
			if f != nil {
				return f
			}
			if retry {
				why = "unexpected bytes after the text acknowledgement"
				continue
			}
		}
		nonce := newNonce()
		req := encodeFrame(kindREQ, opHELLO, 0, helloPayload(nonce))
		for send := 0; send < 2 && time.Now().Before(deadline); send++ {
			if err := s.writeAll(req, deadline); err != nil {
				return fail(exitTransport, "link_lost", "write HELLO: %v", err)
			}
			before := s.rxCount.Load()
			until := time.Now().Add(helloResend)
			if until.After(deadline) {
				until = deadline
			}
			ok, f, bad := s.awaitHello(nonce, until)
			if f != nil {
				return f
			}
			if ok {
				return nil
			}
			if bad != "" {
				why = bad
				break
			}
			if s.rxCount.Load() != before {
				why = "bytes that did not form a HELLO reply"
				break
			}
			why = "silence"
		}
		if s.gotSignal() {
			return interrupted()
		}
		if !time.Now().Before(deadline) {
			return fail(exitTimeout, "no_hello", "no HELLO reply within %v (%d epoch reset(s); last: %s)",
				s.cfg.connectTimeout, attempt, why)
		}
	}
}

// awaitHello reads frames until HELLO FIN for nonce, a framing fault (bad
// != ""), a fatal answer (f != nil) or the deadline (all zero values).
func (s *session) awaitHello(nonce uint64, until time.Time) (ok bool, f *failure, bad string) {
	defer s.tty.SetReadDeadline(time.Time{})
	for {
		if err := s.tty.SetReadDeadline(until); err != nil {
			return false, fail(exitTransport, "open_failed", "tty does not support deadlines: %v", err), ""
		}
		fr, err := readFrame(s.br)
		if err != nil {
			if os.IsTimeout(err) {
				return false, nil, ""
			}
			if msg, isP := isProto(err); isP {
				return false, nil, msg
			}
			return false, fail(exitTransport, "link_lost", "read during HELLO: %v", err), ""
		}
		e, body, okE := splitE(fr.payload)
		if fr.kind != kindFIN || fr.id != 0 || !okE || e.nonce != nonce {
			s.out.debug("drop", "reason", "not this HELLO's reply", "kind", fr.kind, "id", fr.id)
			continue // traffic from a superseded epoch; dropped before execution
		}
		switch fr.code {
		case finOK:
			h, err := parseHelloOK(body)
			if err != nil {
				return false, fail(exitTransport, "protocol", "%v", err), ""
			}
			if h.Version != 1 {
				return false, fail(exitTransport, "protocol", "device negotiated SAP1 version %d", h.Version), ""
			}
			s.ep, s.hello, s.model, s.nextID = e, h, lookupModel(h.Model), 1
			return true, nil, ""
		case finVersion:
			rng := hex.EncodeToString(body)
			if len(body) == 2 {
				rng = fmt.Sprintf("%d..%d", body[0], body[1])
			}
			return false, fail(exitDevice, "version", "device supports SAP1 versions %s, client speaks 1", rng), ""
		default:
			return false, fail(exitDevice, "device_error", "HELLO refused: %s", finName(fr.code)), ""
		}
	}
}

// textUpgrade is the explicit fallback for text-enabled builds (--text):
// "api 1\n", read the final "OK API 1\r\n" line, then HELLO in its own write.
func (s *session) textUpgrade(deadline time.Time) (retry bool, f *failure) {
	defer s.tty.SetReadDeadline(time.Time{})
	if err := s.writeAll([]byte("api 1\n"), deadline); err != nil {
		return false, fail(exitTransport, "link_lost", "write upgrade: %v", err)
	}
	var line []byte
	for {
		if err := s.tty.SetReadDeadline(deadline); err != nil {
			return false, fail(exitTransport, "open_failed", "tty does not support deadlines: %v", err)
		}
		c, err := s.br.ReadByte()
		if err != nil {
			if os.IsTimeout(err) {
				return false, fail(exitTimeout, "no_hello", "no `OK API 1` acknowledgement within %v", s.cfg.connectTimeout)
			}
			return false, fail(exitTransport, "link_lost", "read during upgrade: %v", err)
		}
		line = append(line, c)
		if len(line) > 4096 {
			return false, fail(exitTransport, "protocol", "text line longer than 4096 bytes during upgrade")
		}
		if c != '\n' {
			continue
		}
		l := strings.TrimLeft(strings.TrimRight(string(line), "\r\n"), "> ")
		switch {
		case l == "OK API 1":
			if s.br.Buffered() > 0 {
				return true, nil
			}
			return false, nil
		case strings.HasPrefix(l, "ERR"):
			return false, fail(exitDevice, "upgrade_refused", "device answered %q", l)
		}
		line = line[:0]
	}
}

func newNonce() uint64 {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err) // crypto/rand does not fail on Linux
		}
		if n := le.Uint64(b[:]); n != 0 {
			return n
		}
	}
}

func (s *session) writeAll(b []byte, deadline time.Time) error {
	if err := s.tty.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err := s.tty.Write(b) // Each transport completes short writes or returns an error.
	s.tty.SetWriteDeadline(time.Time{})
	return err
}

// reader owns the receive side for one epoch. After READY it delivers the
// received body and then decodes its FIN from the same buffered stream.
func (s *session) reader(br *bufio.Reader, rx chan<- rxEvent, ep epoch) {
	for {
		f, err := readFrame(br)
		if err != nil {
			rx <- rxEvent{err: err}
			return
		}
		rx <- rxEvent{f: f}
		if f.kind != kindRESP || f.code != respREADY {
			continue
		}
		e, body, ok := splitE(f.payload)
		if !ok || e != ep {
			continue
		}
		rd, err := parseReadyForModel(body, s.modelProfile())
		if err != nil || rd.Dir != dirToHost {
			continue // main rejects an invalid READY and ends the epoch
		}
		end := s.pullBody(br, f.id, rd, s.pull.Load(), ep)
		rx <- rxEvent{body: end}
		if end.err != nil {
			return
		}
	}
}

// ---- epoch teardown ----

func (s *session) closeTTY() {
	if s.tty != nil {
		s.tty.Close() // wakes a reader or body writer blocked on it
		s.tty = nil
	}
}

// endEpoch abandons the epoch: drop unsent host output, DTR low/high (the
// device's only way out of a body window), drop stale input, close.
func (s *session) endEpoch() {
	s.dead = true
	if s.tty != nil {
		fdControl(s.tty, abortEpoch)
	}
	s.closeTTY()
}

func (s *session) close() {
	s.closeTTY()
	if s.ep0 != nil {
		s.ep0.close()
		s.ep0 = nil
	}
	if s.lock != nil {
		s.lock.Close()
		s.lock = nil
	}
}

// ---- one request ----

type ep0Snap struct {
	view0 []byte
	view3 []byte
}

type progress struct {
	activity, unit                               uint8
	stepDone, stepTotal, done, total, pageErrors uint32
}

type reqState struct {
	c          *command
	r          *result
	fg         uint16
	start      time.Time
	last       time.Time // last verified activity (bytes, frames, advancing progress)
	text       []byte
	textLost   int
	ready      *readyInfo
	inBody     bool
	pulled     *bodyEnd
	pushed     *txEnd
	fin        *finInfo
	finished   bool
	recover    bool
	ctl        string // outstanding solicited control on the foreground ID
	queued     []byte
	queuedCtl  string
	noView3    bool
	lastPoll   time.Time
	consent    string // "", "required" (unexpected device challenge declined)
	declineRej bool
	job        uint32
	prog       progress
	progSrc    string
	shown      progress
	legs       view3
	hasLegs    bool
	legsSrc    string
	shownLegs  view3
	shownHasL  bool
	shownHost  int64
	shownAt    time.Time
	lastRx     int64
	lastTx     int64
	intr       int
	intrAt     time.Time
	wantCancel bool
	sink          *sinkFile
	published     bool
	data          map[string]any
	flashTextPos  int
	flashVerifyIn string
	flashPct      int
	flashPctValid bool
	flashDoneSent bool
}

func newResult(c *command) *result {
	return &result{Op: c.name, Opcode: fmt.Sprintf("0x%02x", c.opcode), Result: "NOT_SENT"}
}

func (r *result) fail(exit int, err, format string, a ...any) *result {
	r.Exit, r.Error, r.Msg = exit, err, fmt.Sprintf(format, a...)
	return r
}

func (s *session) run(c *command) *result {
	if c.directEP0() {
		return ep0Status(s.cfg, s.out, c, true)
	}
	if c.kind == ckHello {
		r := newResult(c)
		code := finOK
		r.Result, r.Code, r.Sent = "OK", &code, true
		h := s.hello
		data := map[string]any{"version": h.Version, "dev": h.Dev, "text": h.Text,
			"mutation_policy": h.MutationPolicy, "max_rx": h.MaxRx, "max_tx": h.MaxTx,
			"generation": s.ep.gen, "model": h.Model, "build": h.Build, "ops": h.opList()}
		if p := s.modelProfile(); p != nil {
			data["profile"] = p.fields()
		}
		r.Data = data
		return r
	}
	r := s.execute(c)
	if c.name == "ver" && c.kind == ckStatus && c.view == 4 &&
		r.Code != nil && *r.Code == finBadArgs && !s.dead && s.hello.routed(0x10) {
		legacy := &command{name: "ver", kind: ckOp, spec: lookupOp("ver"), opcode: 0x10, readOnly: true}
		return s.execute(legacy)
	}
	return r
}

func (s *session) execute(c *command) *result {
	r := newResult(c)
	if s.dead {
		return r.fail(exitTransport, "link_lost", "the session was abandoned by an earlier failure")
	}
	if c.kind == ckOp && c.opcode >= 0x10 && !s.hello.routed(c.opcode) {
		return r.fail(exitDevice, "not_advertised", "operation 0x%02x is not routed by this image (HELLO bitmap)", c.opcode)
	}
	limit := maxTxPay
	if s.hello.MaxRx != 0 && int(s.hello.MaxRx) < limit {
		limit = int(s.hello.MaxRx)
	}
	if eLen+len(c.operands) > limit {
		return r.fail(exitUsage, "usage", "request payload is %d bytes, device accepts %d", eLen+len(c.operands), limit)
	}
	if s.nextID > 0xffff {
		return r.fail(exitTransport, "id_exhausted", "65,535 request IDs used in this epoch")
	}
	if c.stage != nil {
		return s.executeStaged(c)
	}
	fg := uint16(s.nextID)
	s.nextID++
	r.ID = fg
	st := &reqState{c: c, r: r, fg: fg, data: map[string]any{}}
	s.pull.Store(nil)
	if c.wantsPull() {
		sk, err := openSink(c.out)
		if err != nil {
			return r.fail(exitUsage, "local_file", "%v", err)
		}
		st.sink = sk
		s.pull.Store(&pullPlan{fg: fg, op: c.opcode, sink: sk.w, format: c.format, setReadDeadline: s.tty.SetReadDeadline})
	}
	st.start = time.Now()
	st.last = st.start
	req := encodeFrame(kindREQ, c.opcode, fg, append(s.ep.put(nil), c.operands...))
	r.Sent = true // from here on, part of the request may have reached the device
	if err := s.writeAll(req, st.start.Add(s.cfg.idleTimeout)); err != nil {
		s.fault(st, exitTransport, "link_lost", "write request: %v", err)
		return s.conclude(st)
	}
	r.Result = "NO_FIN"

	var stop chan struct{}
	var snaps chan ep0Snap
	if s.ep0 != nil {
		stop, snaps = make(chan struct{}), make(chan ep0Snap, 1)
		go s.pollEP0(stop, snaps, c.wantsFlashLegs())
	}
	txDone := make(chan txEnd, 1)
	tick := time.NewTicker(tickEvery)
	for !st.finished {
		select {
		case ev := <-s.rx:
			s.onEvent(st, ev, txDone)
		case t := <-txDone:
			s.onPushed(st, t)
		case snap := <-snaps:
			s.onSnapshot(st, snap.view0, "ep0")
			if len(snap.view3) > 0 {
				s.onLegSnapshot(st, snap.view3, "ep0")
			}
		case now := <-tick.C:
			s.onTick(st, now)
		case <-s.sigs:
			s.onSignal(st)
		}
	}
	tick.Stop()
	if stop != nil {
		close(stop)
	}
	return s.conclude(st)
}

// Both requests use the already-negotiated epoch and normal FIN verification.
// The outer result describes the requested action. Staging has its own ID
// and receipt even when the action was never sent.
func (s *session) executeStaged(c *command) *result {
	r := newResult(c)
	const needed = uint32(2)
	if s.nextID+needed-1 > 0xffff {
		return r.fail(exitTransport, "id_exhausted", "too few request IDs left to stage and run %s", c.name)
	}
	staged := s.execute(c.stage)
	r.Staging = staged
	if staged.Exit != exitOK {
		r.Stage = "staging"
		reason := staged.Msg
		if reason == "" {
			reason = staged.Result
		}
		return r.fail(staged.Exit, "staging_failed", "%s: %s", staged.Op, reason)
	}
	if s.gotSignal() {
		return r.fail(exitInterrupted, "interrupted", "staging completed before the interrupt")
	}
	action := *c
	action.stage = nil
	if c.stage.opcode == opPatchUpload {
		// The upload FIN carries the actual directory entry's spelling.
		name, ok := staged.Data["name"].(string)
		if !ok || name == "" {
			r.Stage = "staging"
			return r.fail(exitDevice, "staging_failed", "upload did not return its verified basename")
		}
		action.operands = []byte(name)
	}
	r = s.execute(&action)
	r.Staging = staged
	return r
}

// fault ends the request without a FIN at a control boundary. The device
// keeps whatever it is doing; nothing is sent to it.
func (s *session) fault(st *reqState, exit int, err, format string, a ...any) {
	if st.finished {
		return
	}
	st.finished = true
	st.r.Exit, st.r.Error, st.r.Msg = exit, err, fmt.Sprintf(format, a...)
	st.recover = st.r.Sent && st.fin == nil
	s.dead = true
}

// abandon also ends the epoch (needed whenever a body window may be open).
func (s *session) abandon(st *reqState, exit int, err, format string, a ...any) {
	s.fault(st, exit, err, format, a...)
	st.r.WindowAborted = st.ready != nil && (st.inBody || st.fin == nil)
	s.endEpoch()
	if st.inBody && st.ready.Dir == dirToHost && st.ready.Format == fmtRaw && st.sink != nil && st.sink.f != nil {
		// After READY the reader's next event is the body. Closing the tty
		// wakes it to flush a tentative FIN prefix before we close .part.
		// Only join regular-file sinks: a pipe may be blocked on its consumer.
		if info, err := st.sink.f.Stat(); err == nil && info.Mode().IsRegular() {
			if ev := <-s.rx; ev.body != nil {
				st.recordPulled(ev.body)
			}
		}
	}
}

func (s *session) onEvent(st *reqState, ev rxEvent, txDone chan<- txEnd) {
	if ev.err != nil {
		if msg, ok := isProto(ev.err); ok {
			s.abandon(st, exitTransport, "protocol", "%s", msg)
		} else {
			s.abandon(st, exitTransport, "link_lost", "tty read: %v", ev.err)
		}
		return
	}
	if ev.body != nil {
		s.onPulled(st, ev.body)
		return
	}
	f := ev.f
	e, body, ok := splitE(f.payload)
	if !ok {
		s.abandon(st, exitTransport, "protocol", "frame kind 0x%02x without the session prefix", f.kind)
		return
	}
	if e != s.ep {
		s.out.debug("drop", "reason", "foreign epoch", "kind", f.kind, "id", f.id, "generation", e.gen)
		return
	}
	if f.id != st.fg {
		if f.kind == kindRESP && f.code == respControlReject && f.id == s.lateID {
			s.lateID = 0 // a sideband that crossed the previous request's FIN
			return
		}
		s.abandon(st, exitTransport, "protocol", "frame kind 0x%02x for request %d while %d is open", f.kind, f.id, st.fg)
		return
	}
	switch f.kind {
	case kindTEXT:
		st.last = time.Now()
		if len(st.text)+len(body) > maxText {
			st.textLost += len(body)
		} else {
			st.text = append(st.text, body...)
			s.consumeFlashText(st, st.last)
		}
	case kindRESP:
		s.onResp(st, f.code, body, txDone)
	case kindFIN:
		s.onFIN(st, f.code, body)
	}
}

func (s *session) onResp(st *reqState, code uint8, body []byte, txDone chan<- txEnd) {
	now := time.Now()
	switch code {
	case respSTATE:
		if len(body) < 1 {
			s.abandon(st, exitTransport, "protocol", "empty STATE response")
			return
		}
		wasStatus0 := st.ctl == "status"
		if st.ctl == "status" || st.ctl == "status3" {
			s.controlDone(st)
		}
		switch body[0] {
		case 0:
			s.onSnapshot(st, body[1:], "state")
			if wasStatus0 && s.ep0 == nil && st.c.wantsFlashLegs() && !st.noView3 &&
				!st.finished && st.ctl == "" && st.queued == nil && st.intr == 0 && st.consent == "" {
				s.sendControl(st, "status3", opSTATUS, statusPayload(s.ep, 3))
			}
		case 3:
			s.onLegSnapshot(st, body[1:], "state")
		}
	case respCancelReq:
		if len(body) != 4 {
			s.abandon(st, exitTransport, "protocol", "CANCEL_REQUESTED body is %d bytes", len(body))
			return
		}
		st.last = now
		st.job = le.Uint32(body)
		s.out.diag("cancel_requested", "id", st.fg, "op", st.c.name, "job", st.job)
		if st.ctl == "cancel" {
			s.controlDone(st)
		}
	case respCHALLENGE:
		ch, err := parseChallenge(body)
		if err != nil {
			s.abandon(st, exitTransport, "protocol", "%v", err)
			return
		}
		st.last = now
		s.onChallenge(st, ch)
	case respREADY:
		rd, err := parseReadyForModel(body, s.modelProfile())
		if err != nil {
			s.abandon(st, exitTransport, "protocol", "%v", err)
			return
		}
		st.last = now
		s.onReady(st, rd, txDone)
	case respControlReject:
		if len(body) != 2 {
			s.abandon(st, exitTransport, "protocol", "CONTROL_REJECT body is %d bytes", len(body))
			return
		}
		if st.ctl == "status3" && body[0] == opSTATUS {
			// Older firmware without STATUS view 3: fall back cleanly to view 0.
			st.noView3 = true
			s.out.debug("view3_unsupported", "id", st.fg, "result", finName(body[1]))
			s.controlDone(st)
			return
		}
		s.out.diag("control_reject", "id", st.fg, "op", st.c.name,
			"rejected_op", fmt.Sprintf("0x%02x", body[0]), "result", finName(body[1]))
		if st.consent == "required" {
			if body[0] == opCANCEL && !st.declineRej {
				// The decline itself was refused: end the epoch, which
				// invalidates the pending consent on the device.
				st.declineRej = true
				s.abandon(st, exitConsent, "consent_required", "challenge declined; the device rejected the CANCEL, so the epoch was ended")
				st.recover = false
				return
			}
		}
		if st.ctl != "" {
			s.controlDone(st)
		}
	default:
		s.abandon(st, exitTransport, "protocol", "unknown RESP code 0x%02x", code)
	}
}

// sendControl writes a solicited control on the foreground ID, keeping at
// most one such exchange outstanding.
func (s *session) sendControl(st *reqState, kind string, op uint8, payload []byte) {
	if st.finished {
		return
	}
	fr := encodeFrame(kindREQ, op, st.fg, payload)
	if st.ctl != "" || st.inBody {
		st.queued, st.queuedCtl = fr, kind
		return
	}
	if err := s.writeAll(fr, time.Now().Add(s.cfg.idleTimeout)); err != nil {
		s.abandon(st, exitTransport, "link_lost", "write %s: %v", kind, err)
		return
	}
	st.ctl = kind
}

func (s *session) controlDone(st *reqState) {
	st.ctl = ""
	if st.queued != nil && !st.inBody {
		fr, kind := st.queued, st.queuedCtl
		st.queued, st.queuedCtl = nil, ""
		if err := s.writeAll(fr, time.Now().Add(s.cfg.idleTimeout)); err != nil {
			s.abandon(st, exitTransport, "link_lost", "write %s: %v", kind, err)
			return
		}
		st.ctl = kind
	}
}

// onChallenge declines any unexpected device challenge with CANCEL.
func (s *session) onChallenge(st *reqState, ch challenge) {
	st.job = ch.Job
	s.out.diag("challenge", "id", st.fg, "op", st.c.name, "job", ch.Job, "challenge", ch.Serial,
		"origin_op", fmt.Sprintf("0x%02x", ch.OriginOp), "target_crc32", hex32(ch.TargetCRC))
	if ch.OriginOp != st.c.opcode {
		s.abandon(st, exitTransport, "protocol", "challenge for op 0x%02x on a 0x%02x request", ch.OriginOp, st.c.opcode)
		return
	}
	st.consent = "required"
	s.sendControl(st, "cancel", opCANCEL, cancelPayload(s.ep, ch.Job))
}

func (s *session) onReady(st *reqState, rd readyInfo, txDone chan<- txEnd) {
	c, r := st.c, st.r
	if st.ready != nil {
		s.abandon(st, exitTransport, "protocol", "second READY_STREAM on one request")
		return
	}
	st.ready = &rd
	if rd.Job != 0 {
		st.job = rd.Job
	}
	r.Stream = &streamResult{Format: rd.Format, Announced: rd.WireBytes}
	if rd.Format != fmtRaw {
		r.Stream.Native = map[string]any{"first": rd.First, "pages": rd.Pages,
			"native_job": rd.NativeJob, "native_nonce": rd.NativeNonce}
	}
	switch rd.Dir {
	case dirToHost:
		r.Stream.Dir = "pull"
		if !c.wantsPull() || (c.format != 0 && c.format != rd.Format) {
			s.abandon(st, exitTransport, "protocol", "unexpected device-to-host stream (format %d)", rd.Format)
			return
		}
		st.inBody = true // the reader goroutine is already copying it
	case dirToDevice:
		r.Stream.Dir = "push"
		if c.src == nil || (c.kind == ckOp && c.stream != 'i') {
			s.abandon(st, exitTransport, "protocol", "unexpected host-to-device stream")
			return
		}
		if rd.WireBytes != uint64(c.src.size) {
			s.abandon(st, exitTransport, "protocol", "device announced %d body bytes, %s has %d",
				rd.WireBytes, c.src.label(), c.src.size)
			return
		}
		st.inBody = true
		go s.pushBody(s.tty, c.src, rd.WireBytes, txDone)
	}
}

func (st *reqState) recordPulled(b *bodyEnd) {
	st.inBody = false
	st.pulled = b
	if st.r.Stream != nil {
		st.r.Stream.Bytes, st.r.Stream.CRC32 = b.n, hex32(b.crc)
		st.r.Stream.End = endName(b.end)
	}
}

func (s *session) onPulled(st *reqState, b *bodyEnd) {
	st.recordPulled(b)
	st.last = time.Now()
	if b.err == nil {
		return // the FIN must be the next frame
	}
	switch msg, isP := isProto(b.err); {
	case b.sinkErr:
		s.abandon(st, exitUsage, "local_io", "writing the stream: %v", b.err)
	case isP:
		s.abandon(st, exitTransport, "protocol", "%s", msg)
	default:
		s.abandon(st, exitTransport, "link_lost", "reading the stream: %v", b.err)
	}
}

func (s *session) onPushed(st *reqState, t txEnd) {
	if st.finished {
		return
	}
	st.inBody = false
	st.pushed = &t
	st.last = time.Now()
	if st.r.Stream != nil {
		st.r.Stream.Bytes, st.r.Stream.CRC32 = t.n, hex32(t.crc)
	}
	if t.err != nil {
		if t.srcErr {
			s.abandon(st, exitUsage, "local_io", "reading %s: %v", st.c.src.label(), t.err)
		} else {
			s.abandon(st, exitTransport, "link_lost", "writing the stream: %v", t.err)
		}
		return
	}
	if st.fin != nil {
		st.finished = true
		s.evaluate(st)
		return
	}
	if st.queued != nil && st.ctl == "" {
		s.controlDone(st)
	}
}

func endName(e uint8) string {
	switch e {
	case 1:
		return "full"
	case 2:
		return "native_footer"
	}
	return ""
}

func (s *session) onFIN(st *reqState, code uint8, body []byte) {
	fin, err := parseFIN(code, body)
	if err != nil {
		s.abandon(st, exitTransport, "protocol", "%v", err)
		return
	}
	if fin.originOp != st.c.opcode {
		s.abandon(st, exitTransport, "protocol", "FIN for op 0x%02x on a 0x%02x request", fin.originOp, st.c.opcode)
		return
	}
	r := st.r
	r.Result, r.Code, r.Phase, r.Detail, r.Job = finName(code), &fin.code, &fin.phase, &fin.detail, &fin.job
	st.fin = &fin
	if st.ctl != "" {
		s.lateID = st.fg
	}
	if st.inBody {
		if code == finOK && st.ready.Dir == dirToDevice && (fin.originOp == opPatchUpload || fin.originOp == opCardPush) {
			tail, _, ok := parseStreamTail(fin.tail)
			if ok && tail.Format == fmtRaw && tail.End == 1 && tail.BodyBytes == st.ready.WireBytes {
				// The reader can deliver a full receipt before the writer
				// goroutine posts its final count. Verify both together.
				return
			}
		}
		// A FIN while our upload is still being written: the device left the
		// window. Stop the writer by ending the epoch; the FIN is the outcome.
		s.abandon(st, exitDevice, "device_error", "device finished during the upload body")
		s.evaluate(st)
		return
	}
	st.finished = true
	s.evaluate(st)
}

// evaluate turns a FIN into the result: decode tails, verify streams,
// publish files. It never reinterprets a FIN code.
func (s *session) evaluate(st *reqState) {
	r, c, fin := st.r, st.c, st.fin
	ok := fin.code == finOK
	if !st.r.WindowAborted {
		if ok {
			r.Exit, r.Error = exitOK, ""
		} else {
			r.Exit, r.Error = exitDevice, "device_error"
		}
	}
	tk := tailNone
	switch {
	case c.kind == ckStatus:
		tk = tailStatus
	case c.spec != nil:
		tk = c.spec.tail
	case c.kind == ckRaw:
		tk = tailAny
	}
	tail := fin.tail
	switch tk {
	case tailStatus:
		if ok {
			if len(tail) < 1 {
				s.verifyFail(st, "STATUS FIN carries no view")
				break
			}
			m, err := viewFields(tail[0], tail[1:])
			if err != nil {
				s.verifyFail(st, err.Error())
				break
			}
			for k, v := range m {
				st.data[k] = v
			}
		}
	case tailHash:
		if ok {
			if len(tail) != 8 {
				s.verifyFail(st, fmt.Sprintf("FIN tail is %d bytes, need byte_count and crc32", len(tail)))
				break
			}
			st.data["byte_count"], st.data["crc32"] = le.Uint32(tail), hex32(le.Uint32(tail[4:]))
		}
	case tailRawCRC, tailUpload, tailNative, tailAny:
		s.checkStream(st, tk, tail)
	default:
		if len(tail) > 0 {
			st.data["tail_hex"] = hex.EncodeToString(tail)
		}
	}
	if st.consent == "required" && !ok {
		r.Exit, r.Error = exitConsent, "consent_required"
		r.Msg = "the device asked for confirmation; nothing was confirmed (see the challenge record)"
	}
	if st.intr > 0 {
		r.Exit, r.Error = exitInterrupted, "interrupted"
		st.data["cancelled"] = fin.code == finCancelled
	}
}

func (s *session) verifyFail(st *reqState, msg string) {
	st.r.Exit, st.r.Error, st.r.Msg = exitDevice, "verify_failed", msg
}

// checkStream compares the device's FIN stream tail with what the host
// actually moved, and publishes a pulled file only when everything matches.
func (s *session) checkStream(st *reqState, tk tailKind, tail []byte) {
	r, c, ok := st.r, st.c, st.fin.code == finOK
	t, rest, have := parseStreamTail(tail)
	if have && r.Stream != nil {
		r.Stream.Device = t.fields()
	} else if len(tail) > 0 {
		st.data["tail_hex"] = hex.EncodeToString(tail)
	}
	if st.ready != nil && st.ready.Format == fmtRaw && st.pulled != nil && st.pulled.err == nil && uint64(st.pulled.n) < st.ready.WireBytes {
		missing := st.ready.WireBytes - uint64(st.pulled.n)
		r.Stream.End, r.Stream.MissingBytes = "short", missing
		r.Exit, r.Error = exitTransport, "short_stream"
		r.Msg = fmt.Sprintf("stream ended %d bytes short", missing)
		if missing%4096 == 0 {
			pages := missing / 4096
			unit := "pages"
			if pages == 1 {
				unit = "page"
			}
			r.Msg += fmt.Sprintf(" (missing data equivalent to %d 4096-byte %s)", pages, unit)
		}
		s.dead = true
		return
	}
	if !ok {
		return
	}
	if tk == tailAny && st.ready == nil {
		return // raw escape without a stream: nothing to verify
	}
	if st.ready == nil {
		s.verifyFail(st, "FIN OK without the announced stream")
		return
	}
	if !have {
		s.verifyFail(st, "FIN OK lacks the stream tail")
		return
	}
	var n int64
	var hostCRC uint32
	switch {
	case st.pulled != nil:
		n, hostCRC = st.pulled.n, st.pulled.crc
	case st.pushed != nil:
		n, hostCRC = st.pushed.n, st.pushed.crc
	default:
		s.verifyFail(st, "FIN arrived before the body completed")
		return
	}
	if t.BodyBytes != uint64(n) {
		s.verifyFail(st, fmt.Sprintf("device counted %d body bytes, host moved %d", t.BodyBytes, n))
		return
	}
	if st.pushed != nil && hostCRC != c.src.crc {
		s.verifyFail(st, fmt.Sprintf("%s changed while it was sent", c.src.label()))
		return
	}
	switch {
	case st.ready.Format == fmtRaw:
		if t.End != 1 || uint64(n) != st.ready.WireBytes {
			s.verifyFail(st, fmt.Sprintf("raw body ended %d after %d of %d bytes", t.End, n, st.ready.WireBytes))
			return
		}
		if (tk == tailUpload || c.opcode == opCardPush) &&
			(t.Format != fmtRaw || uint64(t.Requested) != uint64(n) || t.Extent != t.Requested || t.Holes != 0 || t.PageErrors != 0) {
			s.verifyFail(st, "staging FIN does not confirm the full file extent")
			return
		}
		if tk == tailUpload {
			if len(rest) < 32 {
				s.verifyFail(st, "upload FIN lacks the SHA-256")
				return
			}
			if hex.EncodeToString(rest[:32]) != hex.EncodeToString(c.src.sha[:]) {
				s.verifyFail(st, "device SHA-256 differs from the local file's")
				return
			}
			name := string(rest[32:])
			if !validCardBasename(name, true) || len(c.pos) != 1 || strings.ToUpper(name) != strings.ToUpper(c.pos[0]) {
				s.verifyFail(st, "upload FIN lacks the matching canonical plugin basename")
				return
			}
			st.data["sha256"], st.data["name"] = hex.EncodeToString(rest[:32]), name
			break
		}
		if len(rest) < 4 {
			if tk == tailAny {
				break
			}
			s.verifyFail(st, "FIN lacks the body CRC32")
			return
		}
		if dev := le.Uint32(rest); dev != hostCRC {
			s.verifyFail(st, fmt.Sprintf("device CRC32 %s, host %s", hex32(dev), hex32(hostCRC)))
			return
		}
		if c.opcode == opCardPull && r.Stream != nil {
			recordPullPerf(r.Stream.Device, rest[4:])
		}
	default: // native NDP2
		if st.pulled == nil || t.End != st.pulled.end {
			s.verifyFail(st, fmt.Sprintf("device reports end %d, host saw %s", t.End, r.Stream.End))
			return
		}
		if st.ready.Format == fmtLogical {
			if t.PageErrors > 0 {
				s.verifyFail(st, fmt.Sprintf("logical capture has %d page/tag errors; kept as partial", t.PageErrors))
				return
			}
			if t.Holes > 0 && !c.allowUnmapped {
				s.verifyFail(st, fmt.Sprintf("logical capture has %d unmapped holes; publish with --allow-unmapped", t.Holes))
				return
			}
		}
	}
	if st.sink != nil {
		if err := st.sink.publish(); err != nil {
			r.Exit, r.Error, r.Msg = exitUsage, "local_io", fmt.Sprintf("publishing %s: %v", st.sink.path, err)
			return
		}
		st.published = true
		r.Output = st.sink.path
	}
}

func (s *session) onSnapshot(st *reqState, b []byte, src string) {
	v, ok := parseView0(b)
	if !ok || st.finished {
		return
	}
	if v.Gen != s.ep.gen {
		if st.inBody || st.ready != nil {
			s.abandon(st, exitTransport, "link_lost", "device generation changed to %d during the request", v.Gen)
		} else {
			s.fault(st, exitTransport, "link_lost", "device generation changed to %d during the request", v.Gen)
		}
		return
	}
	if v.OriginID != st.fg || v.JobGen != s.ep.gen {
		return // the summary describes other work
	}
	if v.JobSerial != 0 {
		st.job = v.JobSerial
	}
	p := progress{activity: v.Activity, unit: v.Unit, stepDone: v.StepDone, stepTotal: v.StepTotal,
		done: v.Done, total: v.Total, pageErrors: v.PgErrs}
	if p != st.prog { // identical replies never extend a bound
		st.last = time.Now()
	}
	st.prog, st.progSrc = p, src
	if st.inBody && v.Link == 5 {
		s.abandon(st, exitTransport, "protocol", "device reports an epoch fault during the body")
		return
	}
	if st.wantCancel && st.job != 0 {
		st.wantCancel = false
		s.sendControl(st, "cancel", opCANCEL, cancelPayload(s.ep, st.job))
	}
}

func (s *session) onLegSnapshot(st *reqState, b []byte, src string) {
	v, ok := parseView3(b)
	if !ok || st.finished {
		return
	}
	if v.OriginReq != st.fg || v.OriginGen != s.ep.gen {
		return
	}
	if v.JobSerial != 0 {
		if st.job != 0 && v.JobSerial != st.job {
			return
		}
		st.job = v.JobSerial
	}
	if v.Flags&1 == 0 || (v.Kind != 5 && v.Kind != 6 && v.Kind != 7) {
		return // per-leg progress not yet active (e.g. still scanning sources)
	}
	if !st.hasLegs || v != st.legs {
		st.last = time.Now()
	}
	st.legs, st.hasLegs, st.legsSrc = v, true, src
}

func (s *session) onTick(st *reqState, now time.Time) {
	if s.readTrace != nil && st.ready != nil && st.ready.Dir == dirToHost {
		s.readTrace.reportReadTrace(s.out, now, s.rxBody.Load())
	}
	if st.inBody {
		if n := s.rxBody.Load(); n != st.lastRx {
			st.lastRx, st.last = n, now
		}
		if n := s.txBody.Load(); n != st.lastTx {
			st.lastTx, st.last = n, now
		}
	}
	switch {
	case st.intr > 0 && now.Sub(st.intrAt) > s.cfg.recoverTimeout:
		s.giveUp(st, "no FIN within %v of the interrupt", s.cfg.recoverTimeout)
		return
	case now.Sub(st.last) > s.cfg.idleTimeout:
		s.expire(st, "idle", "no verified activity for %v", s.cfg.idleTimeout)
		return
	case now.Sub(st.start) > s.cfg.timeout:
		s.expire(st, "total", "request exceeded --timeout %v", s.cfg.timeout)
		return
	}
	if s.ep0 == nil && !st.inBody && st.ready == nil && st.c.kind == ckOp && st.c.stream == 0 &&
		st.ctl == "" && st.queued == nil && st.intr == 0 && st.consent == "" {
		ref := st.lastPoll
		if ref.IsZero() {
			ref = st.start
		}
		every := sidebandEvery
		if st.c.wantsFlashLegs() {
			every = s.cfg.progressInterval
			if every < 500*time.Millisecond {
				every = 500 * time.Millisecond
			}
			if every > sidebandEvery {
				every = sidebandEvery
			}
		}
		if now.Sub(ref) >= every {
			st.lastPoll = now
			s.sendControl(st, "status", opSTATUS, statusPayload(s.ep, 0))
		}
	}
	s.progressRecord(st, now)
}

func (s *session) expire(st *reqState, stage, format string, a ...any) {
	st.r.Stage = stage
	if st.inBody || (st.ready != nil && st.fin == nil) {
		s.abandon(st, exitTimeout, "timeout", format, a...)
	} else {
		s.fault(st, exitTimeout, "timeout", format, a...)
	}
}

// onSignal: at a control boundary the owner asks for cancellation (CANCEL
// with the observed job serial); inside a body it abandons the epoch. A
// second signal, or no FIN within --recover-timeout, gives up.
func (s *session) onSignal(st *reqState) {
	st.intr++
	if st.intr == 1 {
		st.intrAt = time.Now()
		s.out.diag("note", "msg", "interrupt: cancelling at the next control boundary; interrupt again to abandon", "id", st.fg)
	}
	switch {
	case st.intr > 1 || st.inBody:
		s.giveUp(st, "interrupted")
	case st.ctl == "cancel" || st.queuedCtl == "cancel":
		// a CANCEL is already on its way (for example a declined challenge)
	case st.job != 0:
		s.sendControl(st, "cancel", opCANCEL, cancelPayload(s.ep, st.job))
	case st.c.kind == ckOp && st.c.stream == 0 && st.ready == nil:
		// Learn the job serial with a sideband STATUS, then CANCEL it.
		st.wantCancel = true
		if st.ctl != "status" {
			s.sendControl(st, "status", opSTATUS, statusPayload(s.ep, 0))
		}
	default:
		// A stream op before READY: a control could collide with the body.
		s.giveUp(st, "interrupted before the stream started; the request is left to the device")
	}
}

func (s *session) giveUp(st *reqState, format string, a ...any) {
	if st.inBody || (st.ready != nil && st.fin == nil) {
		s.abandon(st, exitInterrupted, "interrupted", format, a...)
	} else {
		s.fault(st, exitInterrupted, "interrupted", format, a...)
	}
	st.recover = false // the caller asked to stop; it can run `sapp status`
}

func ratioPct(done, total uint32) int {
	if total == 0 || total == 0xffffffff {
		return -1
	}
	if done >= total {
		return 100
	}
	return int((uint64(done) * 100) / uint64(total))
}

func flashLegBytes(l flashLeg) (done, total uint64) {
	if l.UnitsTotal == 0 || l.StepTotal == 0 || l.StepTotal == 0xffffffff {
		return 0, 0
	}
	total = uint64(l.UnitsTotal) * uint64(l.StepTotal)
	done = uint64(l.UnitsDone) * uint64(l.StepTotal)
	if l.UnitsDone < l.UnitsTotal {
		sd := l.StepDone
		if sd > l.StepTotal {
			sd = l.StepTotal
		}
		done += uint64(sd)
	}
	if done > total {
		done = total
	}
	return done, total
}

func flashProgressPct(st *reqState) int {
	var done, total uint64
	if st.hasLegs {
		ld, lt := flashLegBytes(st.legs.LI)
		ed, et := flashLegBytes(st.legs.EG)
		done, total = ld+ed, lt+et
	}
	if total == 0 && st.progSrc != "" && st.prog.total > 0 && st.prog.total != 0xffffffff {
		stepTotal := st.prog.stepTotal
		if stepTotal > 0 && stepTotal != 0xffffffff {
			total = uint64(st.prog.total) * uint64(stepTotal)
			done = uint64(st.prog.done) * uint64(stepTotal)
			if st.prog.done < st.prog.total {
				sd := st.prog.stepDone
				if sd > stepTotal {
					sd = stepTotal
				}
				done += uint64(sd)
			}
			if done > total {
				done = total
			}
		} else {
			done, total = uint64(st.prog.done), uint64(st.prog.total)
		}
	}
	if total == 0 {
		return -1
	}
	pct := int((done * 100) / total)
	if pct > 100 {
		pct = 100
	}
	if st.flashPctValid && pct < st.flashPct {
		pct = st.flashPct
	}
	st.flashPct, st.flashPctValid = pct, true
	return pct
}

func (s *session) emitFlashStage(st *reqState, now time.Time, stage, status string, pct int, msg string, extra ...any) {
	if s.cfg.noProgress {
		return
	}
	kv := []any{"id", st.fg, "op", st.c.name, "src", "device", "stage", stage, "status", status}
	if pct >= 0 {
		kv = append(kv, "pct", pct)
	}
	kv = append(kv, extra...)
	kv = append(kv, "msg", msg, "ms", now.Sub(st.start).Milliseconds())
	s.out.diag("progress", kv...)
}

func (s *session) consumeFlashText(st *reqState, now time.Time) {
	isFlash, isForce := st.c.isFlashFile()
	if !isFlash {
		return
	}
	for {
		rem := st.text[st.flashTextPos:]
		nl := bytes.IndexByte(rem, '\n')
		if nl < 0 {
			return
		}
		line := strings.TrimSpace(string(rem[:nl]))
		st.flashTextPos += nl + 1
		if line == "" {
			continue
		}
		switch {
		case !isForce && strings.HasPrefix(line, "FLASH stage=verify input="):
			rest := strings.TrimPrefix(line, "FLASH stage=verify input=")
			name, _, _ := strings.Cut(rest, " status=")
			st.flashVerifyIn = name
			s.emitFlashStage(st, now, "verify", "running", 0, "verifying input "+name, "input", name)
		case !isForce && strings.HasPrefix(line, "check "):
			rest := strings.TrimPrefix(line, "check ")
			if name, _, ok := strings.Cut(rest, " valid "); ok {
				st.flashVerifyIn = name
				s.emitFlashStage(st, now, "verify", "good", 100, "verifying input "+name+" -> good", "input", name)
			} else if name, reason, ok := strings.Cut(rest, " invalid "); ok {
				st.flashVerifyIn = name
				s.emitFlashStage(st, now, "verify", "error", -1, "verifying input "+name+" -> error: "+reason, "input", name, "detail", reason)
			}
		case strings.HasPrefix(line, "FLASH stage=flash status=done"):
			st.flashDoneSent = true
			st.flashPct, st.flashPctValid = 100, true
			s.emitFlashStage(st, now, "flash", "done", 100, "flash done")
		case !isForce && strings.HasPrefix(line, "FLASH stage=purge status=start"):
			s.emitFlashStage(st, now, "purge", "running", 0, "purging revert history")
		case !isForce && strings.HasPrefix(line, "FLASH stage=purge status=done"):
			var discarded uint64
			if _, hexVal, ok := strings.Cut(line, " discarded="); ok {
				hexVal, _, _ = strings.Cut(hexVal, " ")
				discarded, _ = strconv.ParseUint(hexVal, 16, 32)
			}
			s.emitFlashStage(st, now, "purge", "done", 100, "purge done", "discarded", discarded)
		case strings.HasPrefix(line, "FLASH stage="):
			rest := strings.TrimPrefix(line, "FLASH stage=")
			stage, tail, ok := strings.Cut(rest, " status=error detail=")
			if ok {
				if isForce && stage != "flash" {
					continue
				}
				s.emitFlashStage(st, now, stage, "error", -1, "error: "+tail, "detail", tail)
			}
		}
	}
}

func (s *session) progressRecord(st *reqState, now time.Time) {
	if s.cfg.noProgress || now.Sub(st.shownAt) < s.cfg.progressInterval {
		return
	}
	host := st.lastRx + st.lastTx
	if st.prog == st.shown && host == st.shownHost &&
		st.hasLegs == st.shownHasL && (!st.hasLegs || st.legs == st.shownLegs) {
		return
	}
	isFlash, isForce := st.c.isFlashFile()
	if isFlash && isForce && st.progSrc != "" && (st.prog.activity == 3 || st.prog.activity == 10) {
		return // --force emits flashing progress + done only (no verify or purge stage)
	}
	st.shown, st.shownHost, st.shownAt = st.prog, host, now
	st.shownLegs, st.shownHasL = st.legs, st.hasLegs
	src := st.progSrc
	if src == "" && st.hasLegs {
		src = st.legsSrc
	}
	if src == "" {
		src = "host"
	}
	kv := []any{"id", st.fg, "op", st.c.name, "src", src, "host_bytes", host}
	if st.progSrc != "" {
		p := st.prog
		kv = append(kv, "activity", enumName(activityNames, p.activity), "unit", enumName(unitNames, p.unit),
			"done", p.done, "total", p.total, "step_done", p.stepDone, "step_total", p.stepTotal,
			"page_errors", p.pageErrors)
	}
	if isFlash {
		switch {
		case !isForce && st.progSrc != "" && st.prog.activity == 3:
			pct := ratioPct(st.prog.stepDone, st.prog.stepTotal)
			msg := "verifying input"
			if st.flashVerifyIn != "" {
				msg = "verifying input " + st.flashVerifyIn
			}
			kv = append(kv, "stage", "verify", "status", "running")
			if pct >= 0 {
				kv = append(kv, "pct", pct)
			}
			if st.flashVerifyIn != "" {
				kv = append(kv, "input", st.flashVerifyIn)
			}
			kv = append(kv, "msg", msg)
		case (st.progSrc != "" && (st.prog.activity == 7 || st.prog.activity == 8)) || st.hasLegs:
			pct := flashProgressPct(st)
			kv = append(kv, "stage", "flash", "status", "running")
			if pct >= 0 {
				kv = append(kv, "pct", pct, "msg", fmt.Sprintf("flashing progress: %d%%", pct))
			} else {
				kv = append(kv, "msg", "flashing progress")
			}
		case !isForce && st.progSrc != "" && st.prog.activity == 10:
			pct := ratioPct(st.prog.stepDone, st.prog.stepTotal)
			kv = append(kv, "stage", "purge", "status", "running")
			if pct >= 0 {
				kv = append(kv, "pct", pct)
			}
			kv = append(kv, "msg", "purging revert history")
		}
	}
	if st.hasLegs {
		kv = append(kv, "mode", enumName(flashModeNames, st.legs.Mode),
			"li", st.legs.LI.progress(), "eg", st.legs.EG.progress())
	}
	if st.ready != nil {
		kv = append(kv, "announced", st.ready.WireBytes)
	}
	kv = append(kv, "ms", now.Sub(st.start).Milliseconds())
	s.out.diag("progress", kv...)
}

func (s *session) pollEP0(stop <-chan struct{}, snaps chan ep0Snap, wantLegs bool) {
	t := time.NewTicker(s.cfg.pollInterval)
	defer t.Stop()
	var v3Fails int
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			b, err := s.ep0.read(0, view0Len)
			if err != nil {
				continue // a skipped poll is not an error
			}
			snap := ep0Snap{view0: b}
			if wantLegs && v3Fails < 3 {
				if b3, err := s.ep0.read(3, view3Len); err == nil {
					snap.view3 = b3
					v3Fails = 0
				} else {
					v3Fails++
				}
			}
			select { // keep only the newest snapshot
			case <-snaps:
			default:
			}
			select {
			case snaps <- snap:
			default:
			}
		}
	}
}

// conclude fills the failure-model fields and runs the bounded recovery.
func (s *session) conclude(st *reqState) *result {
	r, c := st.r, st.c
	if st.sink != nil && !st.published {
		if st.ready == nil {
			st.sink.discard() // refused before READY: no byte was received
		} else {
			st.sink.abandon()
			if st.sink.part != "" {
				r.Partial = st.sink.part
			}
		}
	}
	if len(st.text) > 0 {
		t := string(st.text)
		r.Text = &t
		if !utf8.Valid(st.text) {
			st.data["text_hex"] = hex.EncodeToString(st.text)
		}
	}
	if st.textLost > 0 {
		st.data["text_truncated_bytes"] = st.textLost
	}
	if len(st.data) > 0 {
		r.Data = st.data
	}
	r.InDoubt = r.Sent && r.Code == nil && !c.readOnly
	var safe *bool
	switch {
	case !r.Sent, r.Code == nil && c.readOnly, r.Exit == exitConsent:
		t := true
		safe = &t
	case r.Code == nil:
		f := false
		safe = &f
	}
	r.RetrySafe = safe
	if st.recover && !s.cfg.noRecover {
		r.Recovered = s.recoverStatus(st)
	}
	s.pull.Store(nil)
	return r
}

// recoverStatus follows the spec's failure rule: reopen, HELLO, STATUS, and
// present what is observed. It never resubmits. Bounded by --recover-timeout
// within what is left of --timeout.
func (s *session) recoverStatus(st *reqState) map[string]any {
	deadline := time.Now().Add(s.cfg.recoverTimeout)
	if end := st.start.Add(s.cfg.timeout); end.Before(deadline) {
		deadline = end
	}
	if !time.Now().Before(deadline) {
		return map[string]any{"ok": false, "error": "timeout", "msg": "no time left within --timeout"}
	}
	old := s.ep
	s.endEpochQuiet()
	if f := s.dial(deadline); f != nil {
		s.dead = true
		return map[string]any{"ok": false, "error": f.err, "msg": f.msg}
	}
	defer func() { s.dead = true }() // a failed batch never continues on the new epoch
	view, f := s.simpleStatus(deadline)
	if f != nil {
		return map[string]any{"ok": false, "error": f.err, "msg": f.msg, "generation": s.ep.gen}
	}
	rec := map[string]any{"ok": true, "generation": s.ep.gen, "status": view}
	if v, ok := parseView0(hexBytes(view["hex"])); ok {
		match := v.OriginID == st.fg && v.JobGen == old.gen && v.JobSerial != 0
		rec["matches_request"] = match
		if match {
			rec["job_result"] = enumName(resultNames, v.Result)
		}
	}
	return rec
}

// endEpochQuiet closes the old fd without an extra DTR pulse: dial's
// handshake begins with its own epoch reset.
func (s *session) endEpochQuiet() {
	if s.tty != nil {
		fdControl(s.tty, discardOutput)
	}
	s.closeTTY()
}

// simpleStatus sends a standalone STATUS(0) and waits for its FIN.
func (s *session) simpleStatus(deadline time.Time) (map[string]any, *failure) {
	if s.nextID > 0xffff {
		return nil, fail(exitTransport, "id_exhausted", "no request ID left")
	}
	id := uint16(s.nextID)
	s.nextID++
	if err := s.writeAll(encodeFrame(kindREQ, opSTATUS, id, statusPayload(s.ep, 0)), deadline); err != nil {
		return nil, fail(exitTransport, "link_lost", "write STATUS: %v", err)
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	for {
		select {
		case ev := <-s.rx:
			if ev.err != nil {
				return nil, fail(exitTransport, "link_lost", "%v", ev.err)
			}
			if ev.body != nil {
				return nil, fail(exitTransport, "protocol", "unexpected stream during recovery")
			}
			e, body, ok := splitE(ev.f.payload)
			if !ok || e != s.ep || ev.f.id != id || ev.f.kind != kindFIN {
				continue
			}
			fin, err := parseFIN(ev.f.code, body)
			if err != nil {
				return nil, fail(exitTransport, "protocol", "%v", err)
			}
			if fin.code != finOK || len(fin.tail) < 1 {
				return nil, fail(exitDevice, "device_error", "STATUS answered %s", finName(fin.code))
			}
			m, err := viewFields(fin.tail[0], fin.tail[1:])
			if err != nil {
				return nil, fail(exitTransport, "protocol", "%v", err)
			}
			return m, nil
		case <-t.C:
			return nil, fail(exitTimeout, "timeout", "no STATUS FIN during recovery")
		case <-s.sigs:
			return nil, fail(exitInterrupted, "interrupted", "interrupted during recovery")
		}
	}
}

func hexBytes(v any) []byte {
	s, _ := v.(string)
	b, _ := hex.DecodeString(s)
	return b
}
