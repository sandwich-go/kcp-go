package kcp

import (
	"context"
	"encoding/binary"
	"log/slog"
	"sync"
	"time"
)

// SetDiagnosticHandler enables metadata-only transport diagnostics for new
// sessions. Install before accepting traffic. A nil handler disables diagnostics.
// Handler.Enabled may implement a dynamic switch. Handler methods must not call
// back into the listener/session: events can be emitted under protocol locks.
// Hot events are limited to one per reason per second per session (listener
// rejections share a listener limit); the next event includes suppressed count.
func (l *Listener) SetDiagnosticHandler(h slog.Handler) {
	if h == nil {
		l.diagnostics.Store(nil)
		return
	}
	l.diagnostics.Store(newDiagnosticState(h))
}

type diagnosticLimit struct {
	at         time.Time
	suppressed uint64
}

type inputErrorSnapshot struct {
	at             time.Time
	code           int
	parsedSegments uint64
}

type diagnosticState struct {
	handler slog.Handler
	mu      sync.Mutex
	limits  map[string]diagnosticLimit
}

func newDiagnosticState(h slog.Handler) *diagnosticState {
	return &diagnosticState{handler: h, limits: make(map[string]diagnosticLimit)}
}
func (d *diagnosticState) enabled() bool {
	return d != nil && d.handler.Enabled(context.Background(), slog.LevelInfo)
}

// prepare reserves a log slot before any protocol snapshot/address formatting.
func (d *diagnosticState) prepare(reason string) (slog.Record, bool) {
	if !d.enabled() {
		return slog.Record{}, false
	}
	now := time.Now()
	var suppressed uint64
	if reason != "session_created" && reason != "session_closed" && reason != "keepalive_idle_timeout" {
		d.mu.Lock()
		slot := d.limits[reason]
		if !slot.at.IsZero() && now.Sub(slot.at) < time.Second {
			slot.suppressed++
			d.limits[reason] = slot
			d.mu.Unlock()
			return slog.Record{}, false
		}
		suppressed = slot.suppressed
		d.limits[reason] = diagnosticLimit{at: now}
		d.mu.Unlock()
	}
	r := slog.NewRecord(now, slog.LevelInfo, "kcp diagnostic", 0)
	r.AddAttrs(slog.String("reason", reason), slog.Uint64("suppressed", suppressed))
	return r, true
}
func (d *diagnosticState) emit(reason string, attrs ...slog.Attr) {
	if r, ok := d.prepare(reason); ok {
		d.handle(r, attrs...)
	}
}
func (d *diagnosticState) handle(r slog.Record, attrs ...slog.Attr) {
	r.AddAttrs(attrs...)
	_ = d.handler.Handle(context.Background(), r)
}

// diagnosticLocked snapshots protocol state while the caller holds s.mu.
func (s *UDPSession) diagnosticLocked(reason string, attrs ...slog.Attr) {
	r, ok := s.diagnostics.prepare(reason)
	if !ok {
		return
	}
	s.diagnosticRecordLocked(reason, r, attrs...)
}
func (s *UDPSession) diagnosticRecordLocked(reason string, r slog.Record, attrs ...slog.Attr) {
	fields := []slog.Attr{slog.Int("mtu", int(s.kcp.mtu)), slog.Bool("stream_mode", s.kcp.stream != 0), slog.Uint64("snd_wnd", uint64(s.kcp.snd_wnd)), slog.Uint64("conv", uint64(s.kcp.conv)), slog.Uint64("rcv_nxt", uint64(s.kcp.rcv_nxt)), slog.Uint64("rcv_wnd", uint64(s.kcp.rcv_wnd)), slog.Uint64("snd_una", uint64(s.kcp.snd_una)), slog.Uint64("snd_nxt", uint64(s.kcp.snd_nxt)), slog.Uint64("rmt_wnd", uint64(s.kcp.rmt_wnd)), slog.Int("receive_buffer", len(s.kcp.rcv_buf)), slog.Int("receive_queue", len(s.kcp.rcv_queue)), slog.Int("send_pending", s.kcp.WaitSnd()), slog.Time("last_inbound_at", s.kcp.LatestActive()), slog.Time("last_probe_scheduled_at", s.keepAliveLastSent)}
	if s.remote != nil {
		fields = append(fields, slog.String("remote", s.remote.String()))
	}
	if s.conn != nil {
		fields = append(fields, slog.String("local", s.conn.LocalAddr().String()))
	}
	switch reason {
	case "keepalive_idle_timeout":
		if last := s.lastInputError; !last.at.IsZero() {
			fields = append(fields,
				slog.Time("last_input_error_at", last.at),
				slog.Int("last_input_error_result", last.code),
				slog.Uint64("last_input_error_parsed_segments", last.parsedSegments),
			)
		}
	case "session_closed":
		s.diagnostics.mu.Lock()
		counts := make(map[string]uint64)
		for key, limit := range s.diagnostics.limits {
			if limit.suppressed > 0 {
				counts[key] = limit.suppressed
			}
		}
		s.diagnostics.mu.Unlock()
		fields = append(fields, slog.Any("pending_suppressed", counts))
	}
	s.diagnostics.handle(r, append(fields, attrs...)...)
}
func (s *UDPSession) diagnosticSegmentLocked(reason string, sn uint32) {
	if r, ok := s.diagnostics.prepare(reason); ok {
		s.diagnosticRecordLocked(reason, r, slog.Uint64("sn", uint64(sn)))
	}
}
func (kcp *KCP) diagnosticInput(reason string, sn uint32) {
	if kcp.diagnostic != nil {
		kcp.diagnostic(reason, sn)
	}
}
func (s *UDPSession) diagnosticInput(data []byte, regular bool) int {
	result := s.kcp.input(data, regular, s.ackNoDelay)
	reason := "packet_input"
	if result.code != 0 {
		reason = "input_error"
		if s.diagnostics != nil {
			s.lastInputError = inputErrorSnapshot{
				at: time.Now(), code: result.code, parsedSegments: result.parsedSegments,
			}
		}
	}
	if r, ok := s.diagnostics.prepare(reason); ok {
		const packetFields = 3 + 7 // base fields and first header
		var attrs []slog.Attr
		if result.code == 0 {
			attrs = make([]slog.Attr, 0, packetFields)
		} else {
			attrs = make([]slog.Attr, 0, packetFields+9)
		}
		attrs = append(attrs,
			slog.Int("input_result", result.code),
			slog.Int("packet_bytes", len(data)),
			slog.Bool("regular", regular),
		)
		if len(data) >= IKCP_OVERHEAD {
			attrs = append(attrs,
				slog.Uint64("packet_conv", uint64(binary.LittleEndian.Uint32(data))),
				slog.Uint64("sn", uint64(binary.LittleEndian.Uint32(data[12:]))),
				slog.Uint64("una", uint64(binary.LittleEndian.Uint32(data[16:]))),
				slog.Int("cmd", int(data[4])),
				slog.Int("frg", int(data[5])),
				slog.Int("packet_wnd", int(binary.LittleEndian.Uint16(data[6:]))),
				slog.Uint64("declared_body_bytes", uint64(binary.LittleEndian.Uint32(data[20:]))),
			)
		}
		if result.code != 0 {
			attrs = appendInputErrorAttrs(attrs, data, result)
		}
		s.diagnosticRecordLocked(reason, r, attrs...)
	}
	return result.code
}

// Only inspect packet contents after the input_error rate limit admits the log.
func appendInputErrorAttrs(attrs []slog.Attr, data []byte, result inputResult) []slog.Attr {
	offset := len(data) - result.remainingBytes
	remaining := data[offset:]
	allZero := true
	for _, b := range remaining {
		if b != 0 {
			allZero = false
			break
		}
	}
	attrs = append(attrs,
		slog.Int("failure_offset", offset),
		slog.Int("remaining_bytes", len(remaining)),
		slog.Uint64("parsed_segments", result.parsedSegments),
		slog.Bool("remaining_all_zero", allZero),
	)
	if len(remaining) >= IKCP_OVERHEAD {
		attrs = append(attrs,
			slog.Uint64("failure_conv", uint64(result.failureConv)),
			slog.Int("failure_cmd", int(remaining[4])),
			slog.Uint64("failure_declared_body_bytes", uint64(binary.LittleEndian.Uint32(remaining[20:]))),
		)
	}

	// Walk the validated prefix by header lengths, skipping all body bytes.
	prefix := data[:offset]
	for len(prefix) >= IKCP_OVERHEAD {
		length := binary.LittleEndian.Uint32(prefix[20:])
		body := prefix[IKCP_OVERHEAD:]
		if uint64(length) > uint64(len(body)) {
			break
		}
		if int(length) == len(body) {
			attrs = append(attrs,
				slog.Uint64("previous_sn", uint64(binary.LittleEndian.Uint32(prefix[IKCP_SN_OFFSET:]))),
				slog.Uint64("previous_declared_body_bytes", uint64(length)),
			)
			break
		}
		prefix = body[length:]
	}
	return attrs
}
