package kcp

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

type diagnosticRecorder struct {
	mu      sync.Mutex
	records []slog.Record
	enabled bool
}

func (h *diagnosticRecorder) Enabled(context.Context, slog.Level) bool { return h.enabled }
func (h *diagnosticRecorder) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())
	return nil
}
func (h *diagnosticRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *diagnosticRecorder) WithGroup(string) slog.Handler      { return h }
func (h *diagnosticRecorder) count(reason string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.records {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "reason" && a.Value.String() == reason {
				n++
			}
			return true
		})
	}
	return n
}
func diagnosticData(conv, sn uint32) []byte {
	b := append(keepAlivePacket(conv, IKCP_CMD_PUSH), byte('x'))
	binary.LittleEndian.PutUint32(b[IKCP_SN_OFFSET:], sn)
	binary.LittleEndian.PutUint32(b[20:], 1)
	return b
}

func TestDiagnosticInputReasonsAndDisabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			h := &diagnosticRecorder{enabled: enabled}
			s := newKeepAliveTestSession(t)
			s.diagnostics = newDiagnosticState(h)
			s.kcp.diagnostic = s.diagnosticSegmentLocked
			s.kcpInput(diagnosticData(1, 1)) // valid but cannot deliver until sn=0 arrives
			s.kcpInput(diagnosticData(1, 1))
			s.kcpInput(diagnosticData(1, 1000))
			s.kcpInput(diagnosticData(1, 0))
			s.kcpInput(diagnosticData(1, 0))
			bad := keepAlivePacket(1, 99)
			s.kcpInput(bad)
			for _, reason := range []string{"receive_gap", "duplicate_segment", "out_of_window", "old_segment", "input_error"} {
				want := 1
				if !enabled {
					want = 0
				}
				if got := h.count(reason); got != want {
					t.Fatalf("%s count=%d want=%d", reason, got, want)
				}
			}
			if s.kcp.PeekSize() != 1 {
				t.Fatal("diagnostics changed delivery")
			}
		})
	}
}

func TestDiagnosticInputErrorLocation(t *testing.T) {
	first := diagnosticData(1, 0)
	second := diagnosticData(1, 1)
	padded := make([]byte, 1024)
	copy(padded, first)
	copy(padded[len(first):], second)
	binary.LittleEndian.PutUint32(padded[len(first)+20:], 3)
	offset := len(first) + IKCP_OVERHEAD + 3
	nonzeroTail := append([]byte(nil), padded...)
	nonzeroTail[len(nonzeroTail)-1] = 1
	tests := []struct {
		name   string
		packet []byte
		reason string
		code   int
		want   map[string]slog.Value
	}{
		{
			name: "zero tail after two segments", packet: padded,
			reason: "input_error", code: -1,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(offset), "remaining_bytes": slog.IntValue(len(padded) - offset),
				"parsed_segments": slog.Uint64Value(2), "failure_conv": slog.Uint64Value(0),
				"failure_cmd": slog.IntValue(0), "failure_declared_body_bytes": slog.Uint64Value(0),
				"previous_sn": slog.Uint64Value(1), "previous_declared_body_bytes": slog.Uint64Value(3),
				"remaining_all_zero": slog.BoolValue(true),
			},
		},
		{
			name: "nonzero last byte after zero header", packet: nonzeroTail,
			reason: "input_error", code: -1,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(offset), "remaining_bytes": slog.IntValue(len(padded) - offset),
				"parsed_segments": slog.Uint64Value(2), "failure_conv": slog.Uint64Value(0),
				"failure_cmd": slog.IntValue(0), "failure_declared_body_bytes": slog.Uint64Value(0),
				"previous_sn": slog.Uint64Value(1), "previous_declared_body_bytes": slog.Uint64Value(3),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{
			name: "invalid first command", packet: keepAlivePacket(1, 99),
			reason: "input_error", code: -3,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(0), "remaining_bytes": slog.IntValue(IKCP_OVERHEAD),
				"parsed_segments": slog.Uint64Value(0), "failure_conv": slog.Uint64Value(1),
				"failure_cmd": slog.IntValue(99), "failure_declared_body_bytes": slog.Uint64Value(0),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{
			name: "conversation mismatch after a valid segment", packet: append(first, diagnosticData(2, 1)...),
			reason: "input_error", code: -1,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(len(first)), "remaining_bytes": slog.IntValue(len(second)),
				"failure_conv": slog.Uint64Value(2), "parsed_segments": slog.Uint64Value(1),
				"packet_conv": slog.Uint64Value(1),
				"failure_cmd": slog.IntValue(IKCP_CMD_PUSH), "failure_declared_body_bytes": slog.Uint64Value(1),
				"previous_sn": slog.Uint64Value(0), "previous_declared_body_bytes": slog.Uint64Value(1),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{
			name: "truncated body after a valid segment", packet: append(first, second[:len(second)-1]...),
			reason: "input_error", code: -2,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(len(first)), "remaining_bytes": slog.IntValue(len(second) - 1),
				"failure_conv": slog.Uint64Value(1), "parsed_segments": slog.Uint64Value(1),
				"failure_cmd": slog.IntValue(IKCP_CMD_PUSH), "failure_declared_body_bytes": slog.Uint64Value(1),
				"previous_sn": slog.Uint64Value(0), "previous_declared_body_bytes": slog.Uint64Value(1),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{
			name: "invalid command after a valid segment", packet: append(first, keepAlivePacket(1, 99)...),
			reason: "input_error", code: -3,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(len(first)), "remaining_bytes": slog.IntValue(IKCP_OVERHEAD),
				"failure_conv": slog.Uint64Value(1), "parsed_segments": slog.Uint64Value(1),
				"failure_cmd": slog.IntValue(99), "failure_declared_body_bytes": slog.Uint64Value(0),
				"previous_sn": slog.Uint64Value(0), "previous_declared_body_bytes": slog.Uint64Value(1),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{
			name: "short header", packet: first[:4], reason: "input_error", code: -1,
			want: map[string]slog.Value{
				"failure_offset": slog.IntValue(0), "remaining_bytes": slog.IntValue(4),
				"parsed_segments":    slog.Uint64Value(0),
				"remaining_all_zero": slog.BoolValue(false),
			},
		},
		{name: "successful input", packet: append(first, second...), reason: "packet_input"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := &diagnosticRecorder{enabled: true}
			s := newKeepAliveTestSession(t)
			s.diagnostics = newDiagnosticState(h)
			if got := s.diagnosticInput(test.packet, true); got != test.code {
				t.Fatalf("input result = %d, want %d", got, test.code)
			}
			if len(h.records) != 1 || h.count(test.reason) != 1 {
				t.Fatalf("expected one %s record, got %v", test.reason, h.records)
			}
			fields := make(map[string]slog.Value)
			h.records[0].Attrs(func(attr slog.Attr) bool {
				fields[attr.Key] = attr.Value
				return true
			})
			for key, want := range test.want {
				if got := fields[key]; !got.Equal(want) {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
			for _, key := range []string{
				"failure_offset", "remaining_bytes", "failure_conv", "parsed_segments",
				"failure_cmd", "failure_declared_body_bytes", "previous_sn", "previous_declared_body_bytes", "remaining_all_zero",
			} {
				if _, present := fields[key]; present {
					if _, expected := test.want[key]; !expected {
						t.Errorf("unexpected field %s", key)
					}
				}
			}
		})
	}
}

func TestDiagnosticListenerMismatchAndShortPacket(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	s := newKeepAliveTestSession(t)
	s.kcp.conv = 1
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	l := &Listener{sessions: map[string]*UDPSession{addr.String(): s}}
	l.SetDiagnosticHandler(h)
	l.packetInput([]byte{1, 2}, addr)
	l.packetInput(diagnosticData(2, 9), addr)
	if h.count("short_packet") != 1 || h.count("conv_mismatch") != 1 {
		t.Fatal("silent listener rejection was not diagnosed")
	}
	if l.sessions[addr.String()] != s || s.kcp.PeekSize() != -1 {
		t.Fatal("mismatched packet changed session")
	}
}
func TestDiagnosticKeepAliveTimeoutAndCloseOnce(t *testing.T) {
	const idle = 40 * time.Second
	h := &diagnosticRecorder{enabled: true}
	s := newKeepAliveTestSession(t)
	s.diagnostics = newDiagnosticState(h)
	now := time.Now()
	s.SetKeepAlive(true, time.Second, idle, keepAliveBothSend)
	s.kcp.lastest_active = now.Add(-20 * time.Second)
	s.keepAliveLastSent = now.Add(-2 * time.Second)
	if !s.updateKeepAlive(now) || h.count("keepalive_probe_scheduled") != 1 {
		t.Fatal("missing probe event")
	}
	s.diagnosticInput(keepAlivePacket(1, 99), true)
	first := diagnosticData(1, 0)
	second := diagnosticData(2, 1)
	before := time.Now()
	s.diagnosticInput(append(first, second...), true)
	after := time.Now()
	if h.count("input_error") != 1 {
		t.Fatal("expected the second input_error to be rate-limited")
	}
	if s.updateKeepAlive(after.Add(idle + time.Second)) {
		t.Fatal("expected idle close")
	}
	_ = s.Close()
	if h.count("keepalive_idle_timeout") != 1 || h.count("session_closed") != 1 {
		t.Fatal("missing or repeated close events")
	}
	for _, record := range h.records {
		fields := make(map[string]slog.Value)
		record.Attrs(func(attr slog.Attr) bool {
			fields[attr.Key] = attr.Value
			return true
		})
		if fields["reason"].String() != "keepalive_idle_timeout" {
			continue
		}
		if at := fields["last_input_error_at"].Time(); at.Before(before) || at.After(after) {
			t.Errorf("last_input_error_at = %v, want time of the second failure", at)
		}
		if got := fields["last_input_error_result"].Int64(); got != -1 {
			t.Errorf("last_input_error_result = %d, want -1", got)
		}
		if got := fields["last_input_error_parsed_segments"].Uint64(); got != 1 {
			t.Errorf("last_input_error_parsed_segments = %d, want 1", got)
		}
	}
}
func TestDiagnosticRateLimitSuppression(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	d := newDiagnosticState(h)
	d.emit("receive_gap")
	d.emit("receive_gap")
	if h.count("receive_gap") != 1 {
		t.Fatal("events not limited")
	}
	d.mu.Lock()
	slot := d.limits["receive_gap"]
	slot.at = time.Now().Add(-2 * time.Second)
	d.limits["receive_gap"] = slot
	d.mu.Unlock()
	d.emit("receive_gap")
	h.records[len(h.records)-1].Attrs(func(a slog.Attr) bool {
		if a.Key == "suppressed" && a.Value.Uint64() != 1 {
			t.Fatal("suppression missing")
		}
		return true
	})
}

// Exercise the listener's actual receive loop and the application Read boundary.
func TestDiagnosticUDPDeliveryAndGap(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	l, err := ListenWithOptions("127.0.0.1:0", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.SetDiagnosticHandler(h)
	peer, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err = peer.Write(diagnosticData(17, 1)); err != nil {
		t.Fatal(err)
	}
	_ = l.SetReadDeadline(time.Now().Add(time.Second))
	s, err := l.AcceptKCP()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err = s.Read(make([]byte, 8)); err == nil {
		t.Fatal("gap must block delivery")
	}
	if _, err = peer.Write(diagnosticData(17, 0)); err != nil {
		t.Fatal(err)
	}
	_ = s.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 2)
	if n, err := io.ReadFull(s, b); n != 2 || err != nil || string(b) != "xx" {
		t.Fatalf("delivery=%q error=%v", b, err)
	}
	_ = s.Close()
	for _, reason := range []string{"session_created", "receive_gap", "packet_input", "application_read_timeout", "application_read", "session_closed"} {
		if h.count(reason) != 1 {
			t.Fatalf("reason %s count=%d", reason, h.count(reason))
		}
	}
}

func TestDiagnosticSuppressedSnapshotDoesNotAllocate(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	s := newKeepAliveTestSession(t)
	s.diagnostics = newDiagnosticState(h)
	s.diagnosticLocked("packet_input")
	if n := testing.AllocsPerRun(100, func() { s.diagnosticSegmentLocked("packet_input", 1) }); n != 0 {
		t.Fatalf("suppressed snapshot allocated %v times", n)
	}
}
func TestDiagnosticListenerReadErrorWithoutSessions(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	s := newKeepAliveTestSession(t)
	l := &Listener{conn: s.conn, chSocketReadError: make(chan struct{}), sessions: make(map[string]*UDPSession)}
	l.SetDiagnosticHandler(h)
	l.notifyReadError(io.ErrUnexpectedEOF)
	if h.count("listener_socket_read_error") != 1 {
		t.Fatal("empty listener socket error invisible")
	}
}
