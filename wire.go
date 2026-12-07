package main

// SAP1 v1 control codec (spec/sap1-spec.md, "Header, session and control
// records"). Everything here is byte-exact to the spec; nothing is guessed.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

var le = binary.LittleEndian

const (
	hdrLen   = 16   // <2sBBHHII>
	eLen     = 12   // E = <IQ>: CDC generation u32, client nonce u64
	maxTxPay = 303  // host -> device payload limit, including E
	maxRxPay = 1036 // device -> host payload limit, including E
)

// Frame kinds.
const (
	kindREQ  uint8 = 0x01 // host -> device
	kindFIN  uint8 = 0x80
	kindTEXT uint8 = 0x81
	kindRESP uint8 = 0x82
)

// RESP codes (interim, correlated with the foreground ID; none completes it).
const (
	respSTATE         uint8 = 0x01
	respCancelReq     uint8 = 0x02
	respCHALLENGE     uint8 = 0x03
	respREADY         uint8 = 0x04
	respControlReject uint8 = 0x05
)

// Link operations (registry rows 01..04).
const (
	opHELLO   uint8 = 0x01
	opSTATUS  uint8 = 0x02
	opCANCEL  uint8 = 0x03
	opCONFIRM uint8 = 0x04
)

// FIN result codes.
const (
	finOK            uint8 = 0
	finBadArgs       uint8 = 1
	finUnsupported   uint8 = 2
	finBusy          uint8 = 3
	finEngineError   uint8 = 4
	finCancelled     uint8 = 5
	finBadPayloadCRC uint8 = 6
	finVersion       uint8 = 7
	finStale         uint8 = 8
	finUnavailable   uint8 = 9
)

var finNames = []string{"OK", "BAD_ARGS", "UNSUPPORTED", "BUSY", "ENGINE_ERROR",
	"CANCELLED", "BAD_PAYLOAD_CRC", "VERSION", "STALE", "UNAVAILABLE"}

func finName(c uint8) string {
	if int(c) < len(finNames) {
		return finNames[c]
	}
	return fmt.Sprintf("CODE_%d", c)
}

// Stream directions and formats (READY_STREAM).
const (
	dirToDevice uint8 = 1
	dirToHost   uint8 = 2

	fmtRaw      uint8 = 1 // counted raw
	fmtPhysical uint8 = 2 // physical NAND44/NDP2
	fmtLogical  uint8 = 3 // logical NAND44/NDP2
)

type frame struct {
	kind, code uint8
	id         uint16
	payload    []byte // complete payload, including E where present
}

// protoError is a framing failure. The spec treats it as a failed epoch:
// no magic scan, no resynchronisation, no guessed FIN.
type protoError struct{ msg string }

func (e *protoError) Error() string { return "protocol: " + e.msg }

func protoErr(format string, a ...any) error { return &protoError{fmt.Sprintf(format, a...)} }

func isProto(err error) (string, bool) {
	var pe *protoError
	if errors.As(err, &pe) {
		return pe.msg, true
	}
	return "", false
}

// crc is CRC-32/ISO-HDLC (zlib): reflected 0xedb88320, init/xorout 0xffffffff.
// The CRC of an empty payload is zero, as the spec requires.
func crc(b []byte) uint32 { return crc32.ChecksumIEEE(b) }

func encodeFrame(kind, code uint8, id uint16, payload []byte) []byte {
	b := make([]byte, hdrLen+len(payload))
	b[0], b[1], b[2], b[3] = 0x01, 0xf1, kind, code
	le.PutUint16(b[4:], id)
	le.PutUint16(b[6:], uint16(len(payload)))
	le.PutUint32(b[8:], crc(payload))
	le.PutUint32(b[12:], crc(b[:12])) // header CRC covers bytes 0..11, including the payload CRC
	copy(b[hdrLen:], payload)
	return b
}

// checkHeader validates a received (device -> host) header and returns its
// payload length. A received length is checked before any payload is read.
func checkHeader(h []byte) (int, error) {
	if h[0] != 0x01 || h[1] != 0xf1 {
		return 0, protoErr("bad magic %02x %02x", h[0], h[1])
	}
	if crc(h[:12]) != le.Uint32(h[12:16]) {
		return 0, protoErr("bad header CRC")
	}
	switch h[2] {
	case kindFIN, kindTEXT, kindRESP:
	default:
		return 0, protoErr("kind %#02x is not a device-to-host kind", h[2])
	}
	n := int(le.Uint16(h[6:8]))
	if n > maxRxPay {
		return 0, protoErr("payload length %d exceeds %d", n, maxRxPay)
	}
	return n, nil
}

// readFrame reads exactly one frame. Any error leaves the stream position
// undefined, so callers end the epoch on error.
func readFrame(r io.Reader) (frame, error) {
	var h [hdrLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return frame{}, err
	}
	n, err := checkHeader(h[:])
	if err != nil {
		return frame{}, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return frame{}, err
	}
	if crc(p) != le.Uint32(h[8:12]) {
		return frame{}, protoErr("bad payload CRC (kind %#02x, id %d)", h[2], le.Uint16(h[4:6]))
	}
	return frame{kind: h[2], code: h[3], id: le.Uint16(h[4:6]), payload: p}, nil
}

// isFINFor reports whether b starts with a valid FIN header for request id
// whose payload begins with session prefix ep. It never errors; it is the
// probe used to find the end of a native body (stream.go).
func isFINFor(b []byte, id uint16, ep epoch) bool {
	if len(b) < hdrLen+eLen || b[0] != 0x01 || b[1] != 0xf1 || b[2] != kindFIN {
		return false
	}
	if crc(b[:12]) != le.Uint32(b[12:16]) || le.Uint16(b[4:6]) != id {
		return false
	}
	return le.Uint32(b[16:20]) == ep.gen && le.Uint64(b[20:28]) == ep.nonce
}

// ---- session prefix ----

type epoch struct {
	gen   uint32
	nonce uint64
}

func (e epoch) put(b []byte) []byte {
	b = le.AppendUint32(b, e.gen)
	return le.AppendUint64(b, e.nonce)
}

func splitE(p []byte) (epoch, []byte, bool) {
	if len(p) < eLen {
		return epoch{}, nil, false
	}
	return epoch{gen: le.Uint32(p[0:4]), nonce: le.Uint64(p[4:12])}, p[eLen:], true
}

// ---- HELLO ----

// helloPayload is the unbound HELLO request: <BBHQ> min 1, max 1, zero, nonce.
func helloPayload(nonce uint64) []byte {
	return le.AppendUint64([]byte{1, 1, 0, 0}, nonce)
}

type helloInfo struct {
	Version, Dev, Text, MutationPolicy uint8
	MaxRx, MaxTx                       uint16
	Ops                                [32]byte
	Model, Build                       string
}

// parseHelloOK decodes the body (after E) of HELLO FIN OK.
func parseHelloOK(b []byte) (*helloInfo, error) {
	if len(b) < 42 {
		return nil, protoErr("HELLO reply body is %d bytes, need at least 42", len(b))
	}
	h := &helloInfo{Version: b[0], Dev: b[1], Text: b[2], MutationPolicy: b[3],
		MaxRx: le.Uint16(b[4:6]), MaxTx: le.Uint16(b[6:8])}
	copy(h.Ops[:], b[8:40])
	ml, bl := int(b[40]), int(b[41])
	if len(b) != 42+ml+bl {
		return nil, protoErr("HELLO reply body is %d bytes, header says %d", len(b), 42+ml+bl)
	}
	h.Model = string(b[42 : 42+ml])
	h.Build = string(b[42+ml:])
	return h, nil
}

// routed: bitmap bit op%8 of byte op/8 gives compiled routing.
func (h *helloInfo) routed(op uint8) bool { return h.Ops[op/8]&(1<<(op%8)) != 0 }

func (h *helloInfo) opList() []string {
	var l []string
	for op := 0; op < 256; op++ {
		if h.routed(uint8(op)) {
			l = append(l, fmt.Sprintf("0x%02x", op))
		}
	}
	return l
}

// ---- FIN ----

type finInfo struct {
	code     uint8
	originOp uint8
	phase    uint8
	detail   int32
	job      uint32
	tail     []byte // operation-specific suffix
}

// parseFIN decodes the common FIN body (after E):
// origin_op u8, phase u8, reserved u16, detail i32, job_serial u32.
func parseFIN(code uint8, b []byte) (finInfo, error) {
	if len(b) < 12 {
		return finInfo{}, protoErr("FIN body is %d bytes, need 12", len(b))
	}
	return finInfo{code: code, originOp: b[0], phase: b[1],
		detail: int32(le.Uint32(b[4:8])), job: le.Uint32(b[8:12]), tail: b[12:]}, nil
}

// streamTail is <BBHIQ4I> appended to a stream operation's FIN.
type streamTail struct {
	Format, End                          uint8
	NativeJob                            uint32
	BodyBytes                            uint64
	Requested, Extent, PageErrors, Holes uint32
}

func parseStreamTail(b []byte) (streamTail, []byte, bool) {
	if len(b) < 32 {
		return streamTail{}, b, false
	}
	return streamTail{Format: b[0], End: b[1], NativeJob: le.Uint32(b[4:8]),
		BodyBytes: le.Uint64(b[8:16]), Requested: le.Uint32(b[16:20]), Extent: le.Uint32(b[20:24]),
		PageErrors: le.Uint32(b[24:28]), Holes: le.Uint32(b[28:32])}, b[32:], true
}

func (t streamTail) fields() map[string]any {
	return map[string]any{"format": t.Format, "end": t.End, "native_job": t.NativeJob,
		"body_bytes": t.BodyBytes, "requested": t.Requested, "extent": t.Extent,
		"page_errors": t.PageErrors, "holes": t.Holes}
}

// ---- RESP payloads ----

type readyInfo struct {
	Dir, Format, Flags, Revision uint8
	Job                          uint32
	WireBytes                    uint64
	// native formats only
	First, Pages, NativeJob, NativeNonce uint32
}

// parseReady decodes READY_STREAM (after E) using default NAND bounds.
func parseReady(b []byte) (readyInfo, error) {
	return parseReadyForModel(b, nil)
}

// parseReadyForModel decodes READY_STREAM (after E): <BBBBIQ> plus <IIII> for
// native formats, checking page bounds and stride against the negotiated model
// profile when known. Every combination the spec does not list is rejected.
func parseReadyForModel(b []byte, model *modelProfile) (readyInfo, error) {
	if len(b) < 16 {
		return readyInfo{}, protoErr("READY_STREAM body is %d bytes", len(b))
	}
	r := readyInfo{Dir: b[0], Format: b[1], Flags: b[2], Revision: b[3],
		Job: le.Uint32(b[4:8]), WireBytes: le.Uint64(b[8:16])}
	if r.Dir != dirToDevice && r.Dir != dirToHost {
		return r, protoErr("READY_STREAM direction %d", r.Dir)
	}
	switch r.Format {
	case fmtRaw:
		if r.Revision != 0 || r.Flags != 0x01 || len(b) != 16 {
			return r, protoErr("raw READY_STREAM with revision %d flags %#02x length %d", r.Revision, r.Flags, len(b))
		}
		if r.WireBytes > 0xffffffff {
			return r, protoErr("raw stream of %d bytes exceeds every operation's bound", r.WireBytes)
		}
	case fmtPhysical, fmtLogical:
		if r.Revision != 2 || r.Flags != 0x06 || len(b) != 32 || r.Dir != dirToHost {
			return r, protoErr("native READY_STREAM with revision %d flags %#02x length %d direction %d",
				r.Revision, r.Flags, len(b), r.Dir)
		}
		r.First, r.Pages = le.Uint32(b[16:20]), le.Uint32(b[20:24])
		r.NativeJob, r.NativeNonce = le.Uint32(b[24:28]), le.Uint32(b[28:32])
		maxPages := model.nandManagedPages()
		if r.Pages < 1 || r.Pages > maxPages {
			return r, protoErr("native stream of %d pages", r.Pages)
		}
		if want := nativeWireBytes(r.Pages, model.ndpStride(r.Format)); r.WireBytes != want {
			return r, protoErr("native stream announces %d bytes, %d pages need %d", r.WireBytes, r.Pages, want)
		}
	default:
		return r, protoErr("READY_STREAM format %d", r.Format)
	}
	return r, nil
}

type challenge struct {
	Job, Serial uint32
	OriginOp    uint8
	TargetCRC   uint32
}

func parseChallenge(b []byte) (challenge, error) {
	if len(b) != 13 {
		return challenge{}, protoErr("CHALLENGE body is %d bytes, need 13", len(b))
	}
	return challenge{Job: le.Uint32(b[0:4]), Serial: le.Uint32(b[4:8]), OriginOp: b[8],
		TargetCRC: le.Uint32(b[9:13])}, nil
}

func cancelPayload(ep epoch, job uint32) []byte { return le.AppendUint32(ep.put(nil), job) }

func statusPayload(ep epoch, view uint8) []byte { return append(ep.put(nil), view) }

func hex32(v uint32) string { return fmt.Sprintf("%08x", v) }
