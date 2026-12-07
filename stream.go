package main

// Stream bodies (spec "Streaming and failure boundaries"). Counted bytes
// occupy [0,N) right after READY_STREAM; the next device frame after a valid
// body is its FIN. No SAP1 framing exists inside a body.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sync/atomic"
	"time"
)

// ---- local source (--in) ----

const (
	maxInline = maxTxPay - eLen // DATA operands live inside the request
	maxSpool  = 256 << 20       // stdin is spooled so its length is known before sending
)

type source struct {
	path string // "" when spooled from stdin
	data []byte // stdin spool, or the inline DATA bytes
	size int64
	crc  uint32
	sha  [32]byte
}

func (s *source) label() string {
	if s.path == "" {
		return "stdin"
	}
	return s.path
}

// open returns a reader positioned at byte 0 of exactly the bytes that were hashed.
func (s *source) open() (io.ReadCloser, error) {
	if s.path == "" {
		return io.NopCloser(bytes.NewReader(s.data)), nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.Size() != s.size {
		f.Close()
		return nil, fmt.Errorf("%s changed size since it was hashed", s.path)
	}
	return f, nil
}

var errInterrupted = errors.New("interrupted")

// loadSource sizes and hashes --in once, before the tty is opened.
func loadSource(path string, needData bool, idle time.Duration, sigs <-chan os.Signal) (*source, error) {
	src := &source{path: path}
	var r io.Reader
	if path == "-" {
		b, err := spoolStdin(idle, sigs)
		if err != nil {
			return nil, err
		}
		src.path, src.data = "", b
		r = bytes.NewReader(b)
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file (use --in - for pipes)", path)
		}
		r = f
	}
	h, s := crc32.NewIEEE(), sha256.New()
	n, err := io.Copy(io.MultiWriter(h, s), r)
	if err != nil {
		return nil, err
	}
	src.size, src.crc = n, h.Sum32()
	copy(src.sha[:], s.Sum(nil))
	if src.size > 0xffffffff {
		return nil, fmt.Errorf("%s is %d bytes; SAP1 lengths are u32", src.label(), src.size)
	}
	if needData {
		if src.size > maxInline {
			return nil, fmt.Errorf("%s is %d bytes; inline data is at most %d", src.label(), src.size, maxInline)
		}
		if src.path != "" { // a stdin spool already holds the bytes, possibly zero of them
			if src.data, err = os.ReadFile(path); err != nil {
				return nil, err
			}
			if int64(len(src.data)) != src.size {
				return nil, fmt.Errorf("%s changed while being read", path)
			}
		}
	}
	return src, nil
}

// spoolStdin reads stdin to EOF. The wait is bounded by the idle timeout:
// a writer that goes quiet for that long fails the invocation.
func spoolStdin(idle time.Duration, sigs <-chan os.Signal) ([]byte, error) {
	type chunk struct {
		b   []byte
		err error
	}
	ch := make(chan chunk, 4)
	go func() {
		for {
			b := make([]byte, 64<<10)
			n, err := os.Stdin.Read(b)
			ch <- chunk{b[:n], err}
			if err != nil {
				return
			}
		}
	}()
	var buf []byte
	t := time.NewTimer(idle)
	defer t.Stop()
	for {
		select {
		case c := <-ch:
			buf = append(buf, c.b...)
			if len(buf) > maxSpool {
				return nil, fmt.Errorf("stdin exceeds %d bytes", maxSpool)
			}
			if c.err == io.EOF {
				return buf, nil
			}
			if c.err != nil {
				return nil, c.err
			}
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(idle)
		case <-t.C:
			return nil, fmt.Errorf("%w: stdin delivered nothing for %v", errTimeout, idle)
		case <-sigs:
			return nil, errInterrupted
		}
	}
}

var errTimeout = errors.New("timeout")

// ---- local sink (--out) ----

type sinkFile struct {
	path, part string
	f          *os.File
	w          io.Writer
}

// openSink: "-" is stdout, byte-exact. A path is written as PATH.part and
// renamed onto PATH only after the matching successful FIN and verification.
func openSink(out string) (*sinkFile, error) {
	if out == "-" {
		return &sinkFile{w: os.Stdout}, nil
	}
	part := out + ".part"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	return &sinkFile{path: out, part: part, f: f, w: f}, nil
}

func (k *sinkFile) publish() error {
	if k.f == nil {
		return nil
	}
	if err := k.f.Sync(); err != nil {
		return err
	}
	if err := k.f.Close(); err != nil {
		return err
	}
	k.f = nil
	return os.Rename(k.part, k.path)
}

// abandon keeps PATH.part: the spec retains the independently received prefix.
func (k *sinkFile) abandon() {
	if k.f != nil {
		k.f.Close()
		k.f = nil
	}
}

// discard removes PATH.part when no body was ever announced.
func (k *sinkFile) discard() {
	k.abandon()
	if k.part != "" {
		os.Remove(k.part)
	}
}

// ---- writers ----

type counter struct{ n *atomic.Int64 }

func (c counter) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// errWriter remembers the sink's own failure, so a full disk or a closed
// stdout is told apart from a link failure.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = err
	}
	return n, err
}

type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && e.err == nil {
		e.err = err
	}
	return n, err
}

// ---- device -> host ----

type pullPlan struct {
	fg              uint16
	op              uint8
	sink            io.Writer
	format          uint8 // 0 = any
	setReadDeadline func(time.Time) error
}

type bodyEnd struct {
	n       int64
	crc     uint32 // CRC-32 of the body bytes as received
	end     uint8  // 1 full boundary, 2 native early footer, 0 incomplete
	err     error
	sinkErr bool
}

// pullBody shares its buffered reader with the foreground frame decoder.
func (s *session) pullBody(br *bufio.Reader, id uint16, rd readyInfo, plan *pullPlan, ep epoch) *bodyEnd {
	if plan == nil || plan.fg != id {
		return &bodyEnd{err: protoErr("device announced a device-to-host stream that no command asked for")}
	}
	if plan.format != 0 && plan.format != rd.Format {
		return &bodyEnd{err: protoErr("device announced stream format %d, expected %d", rd.Format, plan.format)}
	}
	s.rxBody.Store(0)
	sw := &errWriter{w: plan.sink}
	h := crc32.NewIEEE()
	w := io.MultiWriter(sw, h, counter{&s.rxBody})
	var end bodyEnd
	if rd.Format == fmtRaw {
		end = copyRawPull(w, br, rd, plan, ep, min(100*time.Millisecond, s.cfg.idleTimeout/4))
	} else {
		end = copyNativeForModel(w, br, id, ep, rd, s.modelProfile())
	}
	end.crc = h.Sum32()
	if sw.err != nil {
		end.err, end.sinkErr = sw.err, true
	}
	if end.err == io.EOF {
		end.err = io.ErrUnexpectedEOF
	}
	return &end
}

// NDP2 accounting from the spec: 64-byte native headers (CRC32 of bytes
// 0..59), a 2,048-byte opening payload, data frames of k=1..7 records, a
// 512-byte closing payload; stride 2,088 (physical) or 2,064 (logical).
const (
	ndpHdr     = 64
	ndpOpen    = 2048
	ndpClose   = 512
	ndpPerData = 7
)

func ndpStride(format uint8) int {
	return (*modelProfile)(nil).ndpStride(format)
}

func nativeWireBytes(pages uint32, stride int) uint64 {
	f := 2 + (uint64(pages)+ndpPerData-1)/ndpPerData
	return ndpHdr*f + ndpOpen + ndpClose + uint64(pages)*uint64(stride)
}

// copyNative streams one NDP2 body to w using default NAND page geometry.
func copyNative(w io.Writer, br *bufio.Reader, id uint16, ep epoch, rd readyInfo) bodyEnd {
	return copyNativeForModel(w, br, id, ep, rd, nil)
}

// copyNativeForModel streams one NDP2 body to w using the model profile's
// page stride. Frame sizes follow from the READY page count; the only layout
// assumption is where the header CRC sits (bytes 60..63, after the 60 bytes
// it covers). An early native footer is recognised by what must follow it:
// this request's SAP1 FIN, checked with its header CRC and full session
// prefix, at a record boundary. The probe only peeks bytes that exist in
// either case, so it never blocks the stream.
func copyNativeForModel(w io.Writer, br *bufio.Reader, id uint16, ep epoch, rd readyInfo, model *modelProfile) bodyEnd {
	stride := model.ndpStride(rd.Format)
	var n int64
	emit := func(size int) error {
		h, err := br.Peek(ndpHdr)
		if err != nil {
			return err
		}
		if crc(h[:60]) != le.Uint32(h[60:64]) {
			return protoErr("native frame header CRC mismatch at body offset %d", n)
		}
		m, err := io.CopyN(w, br, int64(size))
		n += m
		return err
	}
	finAfter := func(off int) (bool, error) {
		b, err := br.Peek(off + hdrLen + eLen)
		if err != nil {
			return false, err
		}
		return isFINFor(b[off:], id, ep), nil
	}
	if err := emit(ndpHdr + ndpOpen); err != nil {
		return bodyEnd{n: n, err: err}
	}
	for remaining := int(rd.Pages); remaining > 0; {
		k := remaining
		if k > ndpPerData {
			k = ndpPerData
		}
		for j := 0; j < k; j++ { // j records, then a footer, then FIN?
			off := 0
			if j > 0 {
				off = ndpHdr + j*stride
			}
			ok, err := finAfter(off + ndpHdr + ndpClose)
			if err != nil {
				return bodyEnd{n: n, err: err}
			}
			if !ok {
				continue
			}
			if j > 0 {
				if err := emit(ndpHdr + j*stride); err != nil {
					return bodyEnd{n: n, err: err}
				}
			}
			if err := emit(ndpHdr + ndpClose); err != nil {
				return bodyEnd{n: n, err: err}
			}
			return bodyEnd{n: n, end: 2}
		}
		if err := emit(ndpHdr + k*stride); err != nil {
			return bodyEnd{n: n, err: err}
		}
		remaining -= k
	}
	if err := emit(ndpHdr + ndpClose); err != nil {
		return bodyEnd{n: n, err: err}
	}
	if uint64(n) != rd.WireBytes {
		return bodyEnd{n: n, err: protoErr("native body was %d bytes, READY announced %d", n, rd.WireBytes)}
	}
	return bodyEnd{n: n, end: 1}
}

// ---- host -> device ----

type txEnd struct {
	n      int64
	crc    uint32 // CRC-32 of the bytes actually sent
	err    error
	srcErr bool
}

// pushBody writes exactly n bytes of src to the tty. It runs on its own
// goroutine; main writes no frame until it reports.
func (s *session) pushBody(tty io.Writer, src *source, n uint64, done chan<- txEnd) {
	rc, err := src.open()
	if err != nil {
		done <- txEnd{err: err, srcErr: true}
		return
	}
	defer rc.Close()
	h := crc32.NewIEEE()
	s.txBody.Store(0)
	r := &errReader{r: io.TeeReader(rc, h)}
	m, err := io.CopyN(countingWriter{tty, &s.txBody}, r, int64(n))
	short := err == io.EOF
	if short {
		err = fmt.Errorf("%s ended after %d of %d bytes", src.label(), m, n)
	}
	done <- txEnd{n: m, crc: h.Sum32(), err: err, srcErr: r.err != nil || short}
}
