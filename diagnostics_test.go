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
	h := &diagnosticRecorder{enabled: true}
	s := newKeepAliveTestSession(t)
	s.diagnostics = newDiagnosticState(h)
	now := time.Now()
	s.SetKeepAlive(true, time.Second, 40*time.Second, keepAliveBothSend)
	s.kcp.lastest_active = now.Add(-20 * time.Second)
	s.keepAliveLastSent = now.Add(-2 * time.Second)
	if !s.updateKeepAlive(now) || h.count("keepalive_probe_scheduled") != 1 {
		t.Fatal("missing probe event")
	}
	if s.updateKeepAlive(now.Add(21 * time.Second)) {
		t.Fatal("expected idle close")
	}
	_ = s.Close()
	if h.count("keepalive_idle_timeout") != 1 || h.count("session_closed") != 1 {
		t.Fatal("missing or repeated close events")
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
