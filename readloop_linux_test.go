package kcp

import (
	"encoding/binary"
	"log/slog"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDiagnosticUDPReadTruncated(t *testing.T) {
	h := &diagnosticRecorder{enabled: true}
	l, err := ListenWithOptions("127.0.0.1:0", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.SetDiagnosticHandler(h)

	peer, err := net.Dial("udp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	packet := make([]byte, mtuLimit+1)
	copy(packet, keepAlivePacket(17, IKCP_CMD_PUSH))
	binary.LittleEndian.PutUint32(packet[20:], mtuLimit-IKCP_OVERHEAD)
	if _, err := peer.Write(packet); err != nil {
		t.Fatal(err)
	}
	if err := l.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	session, err := l.AcceptKCP()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	h.mu.Lock()
	defer h.mu.Unlock()
	for _, record := range h.records {
		fields := make(map[string]slog.Value)
		record.Attrs(func(attr slog.Attr) bool {
			fields[attr.Key] = attr.Value
			return true
		})
		if fields["reason"].String() != "udp_packet_truncated" {
			continue
		}
		if got := fields["msg_flags"].Int64(); got&syscall.MSG_TRUNC == 0 {
			t.Errorf("msg_flags = %d, missing MSG_TRUNC", got)
		}
		if got := fields["packet_bytes"].Int64(); got != mtuLimit {
			t.Errorf("packet_bytes = %d, want %d", got, mtuLimit)
		}
		if got := fields["receive_buffer_bytes"].Int64(); got != mtuLimit {
			t.Errorf("receive_buffer_bytes = %d, want %d", got, mtuLimit)
		}
		if got := fields["remote"].String(); got != peer.LocalAddr().String() {
			t.Errorf("remote = %s, want %s", got, peer.LocalAddr())
		}
		return
	}
	t.Fatal("missing udp_packet_truncated record")
}
