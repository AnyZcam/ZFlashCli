package main

import (
	"bufio"
	"bytes"
	"io"
	"time"
)

// rawFINSize examines only a suffix of the buffered bytes. It returns zero
// for data, or the byte count needed for the next check. An exact return of
// len(b) means the entire, CRC-checked terminal frame is present.
func rawFINSize(b []byte, plan *pullPlan, ep epoch, rd readyInfo) int {
	const prefix = "\x01\xf1\x80"
	n := min(len(b), len(prefix))
	if !bytes.Equal(b[:n], []byte(prefix[:n])) {
		return 0
	}
	if n < len(prefix) {
		return len(prefix)
	}
	if len(b) < hdrLen {
		return hdrLen
	}
	payload, err := checkHeader(b)
	const streamFIN = eLen + 12 + 32
	if err != nil || payload < streamFIN || b[3] > finUnavailable || le.Uint16(b[4:6]) != plan.fg {
		return 0
	}
	size := hdrLen + payload
	if len(b) > size { // subsequent bytes already establish this is inside the file
		return 0
	}
	if len(b) < hdrLen+eLen+1 {
		return hdrLen + eLen + 1
	}
	e, body, _ := splitE(b[hdrLen:])
	if e != ep || body[0] != plan.op {
		return 0
	}
	if len(b) < size {
		return size
	}
	if crc(b[hdrLen:]) != le.Uint32(b[8:12]) || le.Uint16(body[2:4]) != 0 {
		return 0
	}
	fin, _ := parseFIN(b[3], body) // streamFIN includes the entire common FIN
	tail, rest, _ := parseStreamTail(fin.tail)
	if (rd.Job != 0 && fin.job != rd.Job) || le.Uint16(fin.tail[2:4]) != 0 ||
		tail.Format != fmtRaw || tail.End != 1 || tail.NativeJob != 0 || tail.PageErrors != 0 || tail.Holes != 0 ||
		tail.BodyBytes != rd.WireBytes || uint64(tail.Requested) != rd.WireBytes || tail.Extent > tail.Requested {
		return 0
	}
	if fin.code == finOK && (tail.Extent != tail.Requested || len(rest) < 4) {
		return 0
	}
	if fin.code != finOK && len(rest) != 0 {
		return 0
	}
	return size
}

// Only a possible FIN at the current end of input warrants a lookahead.
// All bytes before it can go straight to the sink, including embedded frames.
func rawDataPrefix(b []byte, count int, plan *pullPlan, ep epoch, rd readyInfo) (data, need int) {
	firstPartial := count
	for i := max(0, len(b)-(hdrLen+maxRxPay)); i < count; i++ {
		offset := bytes.IndexByte(b[i:count], 0x01)
		if offset < 0 {
			break
		}
		i += offset
		size := rawFINSize(b[i:], plan, ep, rd)
		if size == len(b)-i {
			return i, size
		}
		if size > 0 && firstPartial == count {
			firstPartial = i
		}
	}
	if firstPartial < count {
		// A frame-shaped prefix in the file can declare a longer length than
		// everything that's left. Recheck on new input so a real FIN behind it
		// can be recognized as soon as its last byte arrives.
		return firstPartial, len(b) - firstPartial + 1
	}
	return count, 0
}

// copyRawPull leaves a verified early FIN in br for the ordinary frame
// decoder. The quiet probe runs only for an already fully matching FIN.
// Checking one more byte resolves a file containing such a frame split at
// the serial read boundary. Ordinary reads keep their session-owned timeout.
func copyRawPull(w io.Writer, br *bufio.Reader, rd readyInfo, plan *pullPlan, ep epoch, grace time.Duration) bodyEnd {
	var end bodyEnd
	emit := func(n int) error {
		b, _ := br.Peek(n)
		written, err := w.Write(b)
		br.Discard(written)
		end.n += int64(written)
		if err == nil && written != n {
			return io.ErrShortWrite
		}
		return err
	}
	for uint64(end.n) < rd.WireBytes {
		if _, err := br.Peek(1); err != nil {
			end.err = err
			return end
		}
		b, _ := br.Peek(br.Buffered())
		remaining := rd.WireBytes - uint64(end.n)
		n, need := rawDataPrefix(b, int(min(uint64(len(b)), remaining)), plan, ep, rd)
		if n > 0 {
			if end.err = emit(n); end.err != nil {
				return end
			}
		}
		if need == 0 {
			continue
		}
		if br.Buffered() < need {
			if _, err := br.Peek(need); err != nil {
				// No complete FIN. Keep all available body bytes on a broken link.
				left := rd.WireBytes - uint64(end.n)
				end.err = emit(int(min(uint64(br.Buffered()), left)))
				if end.err == nil && uint64(end.n) < rd.WireBytes {
					end.err = err
				}
				break
			}
			continue
		}
		if end.err = plan.setReadDeadline(time.Now().Add(grace)); end.err != nil {
			return end
		}
		_, probeErr := br.Peek(need + 1)
		restoreErr := plan.setReadDeadline(time.Time{})
		if probeErr != nil {
			// Timeout, EOF or a lost link after FIN. All frame bytes have
			// already been validated and are still available to readFrame.
			return end
		}
		if restoreErr != nil {
			end.err = restoreErr
			return end
		}
	}
	if end.err == nil {
		end.end = 1
	}
	return end
}
