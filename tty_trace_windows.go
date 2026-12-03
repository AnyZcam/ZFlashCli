package main

import (
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Fixed part of COMMPROP including the first WCHAR of wcProvChar.
type commProperties struct {
	packetLength, version                    uint16
	service, reserved, maxTX, maxRX, maxBaud uint32
	subtype, capabilities, params, baud      uint32
	data, stopParity                         uint16
	currentTX, currentRX, spec1, spec2       uint32
	provChar                                 uint16
}

var getCommProperties = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCommProperties")

func commQueues(h windows.Handle) (commProperties, error) {
	var prop commProperties
	ok, _, err := getCommProperties.Call(uintptr(h), uintptr(unsafe.Pointer(&prop)))
	if ok == 0 {
		return prop, err
	}
	return prop, nil
}

// SAPP_WIN_RX_QUEUE is an optional experiment. The default preserves the
// driver's queue policy; SetupComm accepts recommendations, not guarantees.
func setRXQueueHint(h windows.Handle) (uint32, error) {
	v := os.Getenv("SAPP_WIN_RX_QUEUE")
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("SAPP_WIN_RX_QUEUE must be a decimal byte count: %w", err)
	}
	if n == 0 {
		return 0, nil
	}
	props, err := commQueues(h)
	if err != nil {
		return 0, fmt.Errorf("GetCommProperties: %w", err)
	}
	return uint32(n), windows.SetupComm(h, uint32(n), props.currentTX)
}

type comReadTrace struct {
	mu                                  sync.Mutex
	issued                              time.Time
	reads, bytes                        uint64
	queued, maxQueued, requested, lastN uint32
	reported                            time.Time // used only by the session loop
	driverRX                            *uint32
}

func (p *ttyPort) enableReadTrace() {
	t := new(comReadTrace)
	_ = fdControl(p, func(fd uintptr) error {
		prop, err := commQueues(windows.Handle(fd))
		if err == nil {
			t.driverRX = &prop.currentRX
		}
		return err
	})
	p.rxTrace = t
}

func (t *comReadTrace) begin(queued, requested uint32) {
	t.mu.Lock()
	t.issued = time.Now()
	t.queued, t.requested = queued, requested
	t.maxQueued = max(t.maxQueued, queued)
	t.mu.Unlock()
}

func (t *comReadTrace) complete(n int) {
	t.mu.Lock()
	t.issued = time.Time{}
	t.reads++
	t.bytes += uint64(n)
	t.lastN = uint32(n)
	t.mu.Unlock()
}

// One record per second even when the ordinary progress record is unchanged.
// Query the live queue only for a read already blocked over one second.
func (p *ttyPort) reportReadTrace(out *output, now time.Time, host int64) {
	t := p.rxTrace
	if now.Sub(t.reported) < time.Second {
		return
	}
	t.reported = now
	t.mu.Lock()
	start, count, bytes := t.issued, t.reads, t.bytes
	queued, peak, want, last := t.queued, t.maxQueued, t.requested, t.lastN
	t.mu.Unlock()
	var pendingMS int64
	if !start.IsZero() {
		pendingMS = max(0, now.Sub(start).Milliseconds())
	}
	args := []any{"host_bytes", host, "com_bytes", bytes, "reads_completed", count, "last_returned", last,
		"last_requested", want, "queue_at_issue", queued, "queue_high_water", peak, "pending", !start.IsZero(),
		"pending_ms", pendingMS, "rx_queue_hint", p.rxQueueHint, "driver_rx_queue", t.driverRX}
	if pendingMS >= 1000 {
		q, flags, err := p.receiveStatus()
		if err != nil {
			args = append(args, "queue_error", err.Error())
		} else {
			args = append(args, "queue_now", q, "comm_errors_seen", flags)
		}
	}
	out.diag("win_rx", args...)
}
