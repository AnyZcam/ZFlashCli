//go:build darwin || windows || (linux && (amd64 || arm64 || 386 || arm || riscv64 || loong64))

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Exchange actual request frames and counted stream bytes on one serial pair.
// An INFO after each case proves the next frame and ID, including after a
// rejected prerequisite where the peer must never receive the action.
func TestUploadFlagWireReplay(t *testing.T) {
	data := bytes.Repeat([]byte{0x01, 0xf1, 0, 0xff, 0x42}, 1000)
	sum, crc := sha256.Sum256(data), crc32.ChecksumIEEE(data)
	for _, tc := range []struct {
		name, fault string
		action      byte
		mode        byte
		hash        bool
	}{
		{name: "check canonical name", action: 0x14},
		{name: "install explicit remote name direct no consent", action: 0x15},
		{name: "flash verify without extra card-hash", action: 0x17, mode: 1, hash: true},
		{name: "stage basename refused", action: 0x15, fault: "refusal"},
		{name: "bad plugin digest", action: 0x15, fault: "digest"},
		{name: "missing canonical basename", action: 0x14, fault: "empty-name"},
		{name: "returned path", action: 0x15, fault: "path"},
		{name: "different plugin name", action: 0x15, fault: "wrong-name"},
		{name: "bad push CRC", action: 0x17, mode: 1, fault: "digest"},
		{name: "incomplete card extent", action: 0x17, mode: 1, fault: "extent"},
		{name: "push unavailable", action: 0x17, mode: 1, fault: "unadvertised"},
		{name: "final command refused", action: 0x17, mode: 3, fault: "action"},
		{name: "unexpected device challenge is declined", action: 0x17, mode: 2, fault: "consent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tty, peer := testPortPair(t)
			ep := epoch{gen: 17, nonce: testNonce}
			s := &session{cfg: &config{idleTimeout: 2 * time.Second, timeout: 5 * time.Second,
				noProgress: true, noRecover: true}, out: &output{stderr: io.Discard},
				tty: tty, ep: ep, hello: &helloInfo{}, nextID: 1, rx: make(chan rxEvent, 16)}
			go s.reader(bufio.NewReaderSize(tty, 64<<10), s.rx, ep)
			filename, name := "Local.spt", "Local.spt"
			args := []string{"check"}
			stageOp := byte(0x13)
			if tc.action == 0x15 {
				name, args = "Remote Name.ZPLUGIN", []string{"install", "Remote Name.ZPLUGIN"}
			} else if tc.action == 0x17 {
				filename, name, stageOp = "Package.dec", "Package.dec", 0x25
				args = []string{"flash", []string{"", "verify", "--scratch-eg", "scratch-li"}[tc.mode]}
				if tc.mode > 1 {
					args = append(args, "fedcba98")
				}
			}
			path := filepath.Join(t.TempDir(), filename)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload", "--in", path)
			c, err := parseCommand(args)
			if err != nil {
				t.Fatal(err)
			}
			if f := prepare(c, s.cfg, nil); f != nil {
				t.Fatal(f)
			}
			advertise := func(op byte) { s.hello.Ops[op/8] |= 1 << (op % 8) }
			advertise(tc.action)
			advertise(0x11)
			if tc.fault != "unadvertised" {
				advertise(stageOp)
			}
			if tc.hash {
				advertise(0x26)
			}

			id := uint16(1)
			expect := func(want []byte) {
				t.Helper()
				got := make([]byte, len(want))
				done := make(chan error, 1)
				go func() { _, e := io.ReadFull(peer, got); done <- e }()
				select {
				case e := <-done:
					if e != nil || !bytes.Equal(got, want) {
						t.Fatalf("wire mismatch at ID %d: %x, want %x, err=%v", id, got, want, e)
					}
				case <-time.After(4 * time.Second):
					t.Fatalf("missing wire bytes at ID %d", id)
				}
			}
			request := func(op byte, body []byte) {
				t.Helper()
				expect(encodeFrame(kindREQ, op, id, append(ep.put(nil), body...)))
			}
			send := func(kind, code byte, body []byte) {
				t.Helper()
				if _, err := peer.Write(deviceFrame(kind, code, id, ep, body)); err != nil {
					t.Fatal(err)
				}
			}
			fin := func(op, code byte, tail []byte) {
				common := le.AppendUint32([]byte{op, 9, 0, 0, 0, 0, 0, 0}, 12)
				send(kindFIN, code, append(common, tail...))
				id++
			}

			results := make(chan *result, 1)
			go func() { results <- s.run(c) }()
			if tc.fault != "unadvertised" {
				body := le.AppendUint32(nil, uint32(len(data)))
				if stageOp == 0x13 {
					body = append(body, sum[:]...)
				}
				request(stageOp, append(body, name...))
				if tc.fault == "refusal" {
					fin(stageOp, finBadArgs, nil)
				} else {
					ready := le.AppendUint32([]byte{1, 1, 1, 0}, 12)
					send(kindRESP, respREADY, le.AppendUint64(ready, uint64(len(data))))
					expect(data)
					tail := le.AppendUint64([]byte{1, 1, 0, 0, 0, 0, 0, 0}, uint64(len(data)))
					tail = le.AppendUint32(tail, uint32(len(data)))
					tail = le.AppendUint32(tail, uint32(len(data)))
					tail = append(tail, make([]byte, 8)...)
					if tc.fault == "extent" {
						tail[20]--
					}
					if stageOp == 0x13 {
						// FatFs may return a different case even on first publication.
						if tc.action == 0x14 {
							name = "LOCAL.SPT"
						} else {
							name = "REMOTE NAME.zplugin"
						}
						switch tc.fault {
						case "empty-name":
							name = ""
						case "path":
							name = "../" + name
						case "wrong-name":
							name = "Other.spt"
						}
						tail = append(tail, sum[:]...)
						tail = append(tail, name...)
					} else {
						tail = le.AppendUint32(tail, crc)
					}
					if tc.fault == "digest" {
						tail[32] ^= 1
					}
					fin(stageOp, finOK, tail)
				}
			}
			// Push verifies inline stream CRC-32; even when CARD_HASH (0x26) is
			// advertised, the client must NOT issue a post-write readback pass.
			staged := tc.fault == "" || tc.fault == "action" || tc.fault == "consent"
			if staged {
				var body []byte
				if tc.mode != 0 {
					body = []byte{tc.mode}
				}
				if tc.mode > 1 {
					body = append(body, 0x98, 0xba, 0xdc, 0xfe)
				}
				request(tc.action, append(body, name...))
				code := finOK
				if tc.fault == "consent" {
					ch := []byte{12, 0, 0, 0, 9, 0, 0, 0, tc.action, 0x98, 0xba, 0xdc, 0xfe}
					send(kindRESP, respCHALLENGE, ch)
					request(opCANCEL, ch[:4])
					code = finCancelled
				}
				if tc.fault == "action" {
					code = finBadArgs
				}
				fin(tc.action, code, nil)
			}
			var r *result
			select {
			case r = <-results:
			case <-time.After(4 * time.Second):
				t.Fatal("client did not finish")
			}
			if r.Staging == nil || r.Sent != staged || (r.Staging.Exit == 0) != staged ||
				(r.Exit == 0) != (tc.fault == "") || (!staged && (r.Result != "NOT_SENT" || r.Error != "staging_failed")) ||
				(tc.fault == "consent" && r.Exit != exitConsent) {
				t.Fatalf("action=%+v staging=%+v", r, r.Staging)
			}
			next, _ := parseCommand([]string{"info"})
			go func() { results <- s.run(next) }()
			request(0x11, nil)
			fin(0x11, finOK, nil)
			if r := <-results; r.Exit != 0 {
				t.Fatalf("following INFO failed: %+v", r)
			}
		})
	}
}
