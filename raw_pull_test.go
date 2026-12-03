package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func rawTestFIN(ep epoch, id uint16, op, code uint8, job uint32, size int, checksum uint32, ext []byte) []byte {
	common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, job)
	tail := le.AppendUint64([]byte{fmtRaw, 1, 0, 0, 0, 0, 0, 0}, uint64(size))
	for _, v := range []uint32{uint32(size), uint32(size), 0, 0} {
		tail = le.AppendUint32(tail, v)
	}
	if code == finOK {
		tail = le.AppendUint32(tail, checksum)
	}
	return deviceFrame(kindFIN, code, id, ep, append(append(common, tail...), ext...))
}

func TestCountedPullFIN(t *testing.T) {
	const page = 4096
	ep := epoch{gen: 7, nonce: testNonce}
	// The two page-loss cases mirror the Windows captures. Other cases put
	// the nominal body boundary inside the FIN and exercise ordinary binary data.
	for _, tc := range []struct {
		name          string
		pages         []int
		dropBytes     int
		fragment      bool
		stdout        bool
		embedded      bool
		partialPrefix bool
		empty         bool
		code          uint8
		perf          bool
		nor           bool
	}{
		{name: "complete"},
		{name: "zero length", empty: true},
		{name: "one interior page", pages: []int{3}},
		{name: "four separated pages", pages: []int{1, 4, 6, 8}, fragment: true},
		{name: "NOR pull one page missing", pages: []int{2}, nor: true},
		{name: "one byte missing", dropBytes: 1, fragment: true},
		{name: "exactly one FIN length missing", dropBytes: 76},
		{name: "all data missing", dropBytes: 10*page + 2096},
		{name: "failed device FIN", pages: []int{4}, code: finEngineError},
		{name: "extended FIN to stdout", pages: []int{2}, fragment: true, stdout: true, perf: true},
		{name: "matching frame embedded at read boundary", embedded: true},
		{name: "long partial frame preceding real FIN", pages: []int{1}, partialPrefix: true, fragment: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := lookupOp("pull")
			if tc.nor {
				spec = lookupOp("nor-pull")
			}
			source := make([]byte, 10*page+2096)
			for i := range source {
				source[i] = byte(i/page + i*31)
			}
			if tc.empty {
				source = nil
			}
			var split int
			if tc.embedded {
				candidate := rawTestFIN(ep, 1, spec.code, finOK, 19, len(source), 0x12345678, nil)
				copy(source[page:], candidate)
				split = page + len(candidate)
				source[len(source)-1] = 1 // split prefix immediately before the genuine FIN
			}
			if tc.partialPrefix {
				long := rawTestFIN(ep, 1, spec.code, finOK, 19, len(source), 123, make([]byte, 900))
				copy(source[len(source)-32:], long[:32])
			}
			var body []byte
			for i := 0; i < len(source); i += page {
				skip := false
				for _, omitted := range tc.pages {
					skip = skip || i/page == omitted
				}
				if !skip {
					body = append(body, source[i:min(i+page, len(source))]...)
				}
			}
			body = body[:len(body)-tc.dropBytes]
			var ext []byte
			if tc.perf {
				ext = append([]byte("PUL1"), make([]byte, 22*4)...)
			}
			fin := rawTestFIN(ep, 1, spec.code, tc.code, 19, len(source), crc(source), ext)
			host, peer := net.Pipe()
			defer host.Close()
			defer peer.Close()
			// Keep the peer open after FIN. The fallback deadline bounds a broken
			// test and cannot be the reason a successful assertion wakes up.
			limit := time.Now().Add(3 * time.Second)
			host.SetReadDeadline(limit)
			deadline := func(d time.Time) error {
				if d.IsZero() {
					d = limit
				}
				return host.SetReadDeadline(d)
			}
			go func() {
				if split > 0 {
					peer.Write(body[:split])
					time.Sleep(10 * time.Millisecond)
				}
				if tc.fragment {
					peer.Write(body[split:])
					for i := range fin {
						peer.Write(fin[i : i+1])
					}
				} else {
					peer.Write(append(bytes.Clone(body[split:]), fin...))
				}
			}()

			path := filepath.Join(t.TempDir(), "output.bin")
			var pipeOut bytes.Buffer
			sink := &sinkFile{w: &pipeOut}
			if !tc.stdout {
				var err error
				if sink, err = openSink(path); err != nil {
					t.Fatal(err)
				}
				defer sink.abandon()
			}
			c := &command{name: spec.name, kind: ckOp, spec: spec, opcode: spec.code, stream: 'o', format: fmtRaw, readOnly: true, out: path}
			s := &session{cfg: &config{idleTimeout: 10 * time.Second, noRecover: true}, ep: ep, out: &output{stderr: io.Discard}}
			st := &reqState{fg: 1, c: c, r: newResult(c), sink: sink, data: map[string]any{}}
			rd := readyInfo{Dir: dirToHost, Format: fmtRaw, Flags: 1, Job: 19, WireBytes: uint64(len(source))}
			s.onReady(st, rd, nil)
			br := bufio.NewReaderSize(host, 64<<10)
			start := time.Now()
			end := s.pullBody(br, 1, rd, &pullPlan{fg: 1, op: spec.code, format: fmtRaw, sink: sink.w, setReadDeadline: deadline}, ep)
			if end.err != nil || end.n != int64(len(body)) || end.crc != crc(body) {
				t.Fatalf("body %+v, want %d bytes CRC %08x", end, len(body), crc(body))
			}
			s.onPulled(st, end)
			fr, err := readFrame(br)
			if err != nil {
				t.Fatal(err)
			}
			s.onEvent(st, rxEvent{f: fr}, nil)
			r := s.conclude(st)
			if !st.finished || r.Code == nil || *r.Code != tc.code || r.Job == nil || *r.Job != 19 {
				t.Fatalf("lost device FIN: %+v", r)
			}
			missing := len(source) - len(body)
			if missing != 0 {
				if time.Since(start) >= 2*time.Second || r.Exit != exitTransport || r.Error != "short_stream" ||
					!strings.HasPrefix(r.Msg, fmt.Sprintf("stream ended %d bytes short", missing)) ||
					r.Stream.End != "short" || r.Stream.MissingBytes != uint64(missing) || r.Output != "" || !s.dead {
					t.Fatalf("short result: %+v, stream=%+v", r, r.Stream)
				}
			} else if r.Exit != exitOK || r.Stream.End != "full" || r.Stream.MissingBytes != 0 {
				t.Fatalf("complete result: %+v, stream=%+v", r, r.Stream)
			}
			received := pipeOut.Bytes()
			if !tc.stdout {
				if missing != 0 {
					if _, err := os.Stat(path); !os.IsNotExist(err) || r.Partial != path+".part" {
						t.Fatalf("publication on incomplete body: %+v, stat=%v", r, err)
					}
					path += ".part"
				}
				if received, err = os.ReadFile(path); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(received, body) || r.Stream.Bytes != int64(len(body)) || r.Stream.CRC32 != hex32(crc(body)) {
				t.Fatalf("sink or counts contain non-body bytes: sink=%d stream=%+v", len(received), r.Stream)
			}
		})
	}
}

func TestIncompleteRawFINIsData(t *testing.T) {
	ep := epoch{gen: 7, nonce: testNonce}
	rd := readyInfo{Dir: dirToHost, Format: fmtRaw, Job: 19, WireBytes: 8192}
	f := rawTestFIN(ep, 1, opCardPull, finOK, rd.Job, int(rd.WireBytes), 123, nil)
	for _, cut := range []int{1, hdrLen - 1, 35, len(f) - 1} {
		input := append(bytes.Repeat([]byte{0x55}, 4096), f[:cut]...)
		var sink bytes.Buffer
		s := &session{cfg: &config{idleTimeout: time.Second}}
		plan := &pullPlan{fg: 1, op: opCardPull, format: fmtRaw, sink: &sink}
		end := s.pullBody(bufio.NewReader(bytes.NewReader(input)), 1, rd, plan, ep)
		if end.err != io.ErrUnexpectedEOF || end.end != 0 || !bytes.Equal(sink.Bytes(), input) ||
			end.n != int64(len(input)) || end.crc != crc(input) {
			t.Fatalf("EOF after %d FIN bytes: body=%+v, retained=%d", cut, end, sink.Len())
		}
	}
}

func TestVerifiedFINBeforeDisconnect(t *testing.T) {
	ep := epoch{gen: 7, nonce: testNonce}
	rd := readyInfo{Dir: dirToHost, Format: fmtRaw, Job: 19, WireBytes: 8192}
	f := rawTestFIN(ep, 1, opCardPull, finOK, rd.Job, int(rd.WireBytes), 123, nil)
	body := bytes.Repeat([]byte{0x55}, 4096)
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(append(bytes.Clone(body), f...)), iotest.ErrReader(io.ErrClosedPipe)))
	var sink bytes.Buffer
	plan := &pullPlan{fg: 1, op: opCardPull, sink: &sink, setReadDeadline: func(d time.Time) error {
		if d.IsZero() {
			return io.ErrClosedPipe
		}
		return nil
	}}
	end := copyRawPull(&sink, br, rd, plan, ep, 100*time.Millisecond)
	frame, err := readFrame(br)
	if end.err != nil || end.end != 0 || end.n != int64(len(body)) || !bytes.Equal(sink.Bytes(), body) ||
		err != nil || frame.kind != kindFIN || !bytes.Equal(frame.payload, f[hdrLen:]) {
		t.Fatalf("lost buffered FIN on disconnect: body=%+v frame=%+v err=%v", end, frame, err)
	}
}

func TestEarlyFINRequiresMatchingFrame(t *testing.T) {
	ep := epoch{gen: 7, nonce: testNonce}
	rd := readyInfo{Format: fmtRaw, Dir: dirToHost, Job: 19, WireBytes: 12345}
	plan := &pullPlan{fg: 3, op: opCardPull}
	f := rawTestFIN(ep, plan.fg, plan.op, finOK, rd.Job, int(rd.WireBytes), 123, nil)
	for i := 1; i < len(f); i++ {
		if need := rawFINSize(f[:i], plan, ep, rd); need <= i {
			t.Fatalf("accepted or rejected incomplete FIN of %d bytes, need=%d", i, need)
		}
	}
	if n := rawFINSize(f, plan, ep, rd); n != len(f) {
		t.Fatalf("complete FIN needs %d", n)
	}
	for _, index := range []int{0, 1, 2, 3, 4, 6, 8, 12, 16, 20, 28, 30, 36, 40, 41, 42, 44, 48, 56, 60, 64, 68, 72} {
		damaged := bytes.Clone(f)
		damaged[index] ^= 0xff
		// For metadata mutations, use valid CRCs. Alter just the final digest
		// byte without repairing the payload CRC to exercise corruption as well.
		if index >= hdrLen && index != 72 {
			le.PutUint32(damaged[8:12], crc(damaged[hdrLen:]))
		}
		if index != 12 {
			le.PutUint32(damaged[12:16], crc(damaged[:12]))
		}
		if n := rawFINSize(damaged, plan, ep, rd); n == len(f) {
			t.Errorf("accepted frame changed at byte %d", index)
		}
	}
	if n, _ := rawDataPrefix(append(bytes.Clone(f), 0x55), len(f)+1, plan, ep, rd); n != len(f)+1 {
		t.Fatal("treated a valid frame followed by data as terminal")
	}
}
