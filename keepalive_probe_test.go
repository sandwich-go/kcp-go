package kcp

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func keepAlivePacket(conv uint32, cmd byte) []byte {
	packet := make([]byte, IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(packet, conv)
	packet[4] = cmd
	binary.LittleEndian.PutUint16(packet[6:], IKCP_WND_RCV)
	return packet
}

func newKeepAliveProbeCore(t *testing.T) (*KCP, *[][]byte) {
	t.Helper()
	var packets [][]byte
	k := NewKCP(1, func(packet []byte, size int) {
		packets = append(packets, append([]byte(nil), packet[:size]...))
	})
	t.Cleanup(k.ReleaseTX)
	return k, &packets
}

func assertKeepAliveCommands(t *testing.T, packets [][]byte, want ...byte) {
	t.Helper()
	var commands []byte
	for _, packet := range packets {
		for len(packet) != 0 {
			if len(packet) < IKCP_OVERHEAD {
				t.Fatalf("truncated KCP header: %x", packet)
			}
			length := int(binary.LittleEndian.Uint32(packet[20:]))
			if len(packet) < IKCP_OVERHEAD+length {
				t.Fatalf("truncated KCP payload: %x", packet)
			}
			commands = append(commands, packet[4])
			if packet[4] == IKCP_CMD_WASK || packet[4] == IKCP_CMD_WINS {
				if length != 0 {
					t.Fatalf("control command %d contains %d data bytes", packet[4], length)
				}
			}
			packet = packet[IKCP_OVERHEAD+length:]
		}
	}
	if !bytes.Equal(commands, want) {
		t.Fatalf("wire commands = %v, want %v", commands, want)
	}
}

func TestKeepAliveProbeUsesControlPathWithoutDataWindow(t *testing.T) {
	for _, window := range []string{"open", "remote zero", "congestion zero", "send zero"} {
		t.Run(window, func(t *testing.T) {
			k, packets := newKeepAliveProbeCore(t)
			k.cwnd = 1
			switch window {
			case "remote zero":
				k.rmt_wnd = 0
			case "congestion zero":
				k.cwnd = 0
			case "send zero":
				k.snd_wnd = 0
			}
			k.SendKeepAlive()
			k.SendKeepAlive() // Pending requests coalesce into one control frame.
			k.flush(false)
			assertKeepAliveCommands(t, *packets, IKCP_CMD_WASK)
			if k.snd_nxt != 0 || k.WaitSnd() != 0 || len(k.rcv_queue) != 0 {
				t.Fatalf("heartbeat changed data state: snd_nxt=%d WaitSnd=%d receive=%d", k.snd_nxt, k.WaitSnd(), len(k.rcv_queue))
			}
			*packets = nil
			k.flush(false)
			assertKeepAliveCommands(t, *packets)
		})
	}
}

func TestKeepAliveProbeSurvivesACKOnlyFlushAndCoexistsWithReply(t *testing.T) {
	k, packets := newKeepAliveProbeCore(t)
	if ret := k.Input(keepAlivePacket(k.conv, IKCP_CMD_WASK), true, false); ret != 0 {
		t.Fatalf("input WASK: %d", ret)
	}
	k.SendKeepAlive()
	k.ack_push(0, 0)
	k.flush(true)
	assertKeepAliveCommands(t, *packets, IKCP_CMD_ACK)
	if want := uint32(IKCP_ASK_SEND | IKCP_ASK_TELL); k.probe != want {
		t.Fatalf("ACK-only flush left probe=%d, want %d", k.probe, want)
	}
	*packets = nil
	k.flush(false)
	assertKeepAliveCommands(t, *packets, IKCP_CMD_WASK, IKCP_CMD_WINS)
	if k.probe != 0 {
		t.Fatalf("flushed probes still pending: %d", k.probe)
	}
}

func TestKeepAliveProbeReplyAndPayloadPreserveByteStream(t *testing.T) {
	sender, outbound := newKeepAliveProbeCore(t)
	peer, replies := newKeepAliveProbeCore(t)
	sender.NoDelay(1, 10, 2, 1)
	peer.NoDelay(1, 10, 2, 1)
	// The peer has no keepalive extension enabled; ordinary window-probe
	// handling must respond without exposing a message to the application.
	sender.SendKeepAlive()
	sender.flush(false)
	assertKeepAliveCommands(t, *outbound, IKCP_CMD_WASK)
	for _, packet := range *outbound {
		if ret := peer.Input(packet, true, false); ret != 0 {
			t.Fatalf("peer input: %d", ret)
		}
	}
	peer.flush(false)
	assertKeepAliveCommands(t, *replies, IKCP_CMD_WINS)
	if peer.PeekSize() != -1 || peer.rcv_nxt != 0 {
		t.Fatalf("probe entered receive stream: PeekSize=%d rcv_nxt=%d", peer.PeekSize(), peer.rcv_nxt)
	}
	for _, packet := range *replies {
		if ret := sender.Input(packet, true, false); ret != 0 {
			t.Fatalf("sender input reply: %d", ret)
		}
	}
	*outbound = nil
	want := []byte("payload-after-heartbeat")
	if ret := sender.Send(want); ret != 0 {
		t.Fatalf("send payload: %d", ret)
	}
	sender.flush(false)
	for _, packet := range *outbound {
		if ret := peer.Input(packet, true, false); ret != 0 {
			t.Fatalf("peer payload input: %d", ret)
		}
	}
	got := make([]byte, len(want))
	if n := peer.Recv(got); n != len(want) || !bytes.Equal(got, want) {
		t.Fatalf("payload after probe = %q (%d bytes), want %q", got, n, want)
	}
	if peer.PeekSize() != -1 || sender.snd_nxt != 1 {
		t.Fatal("probe duplicated or consumed a data sequence number")
	}
}

func TestKeepAliveProbeStartsAtIdleIntervalAndRetriesEverySecond(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, 19*time.Second, 40*time.Second, keepAliveBothSend)
	base := time.Now()
	session.kcp.lastest_active = base
	session.keepAliveLastSent = base
	for _, step := range []struct {
		elapsed time.Duration
		want    bool
	}{
		{19*time.Second - time.Nanosecond, false},
		{19 * time.Second, true},
		{20*time.Second - time.Nanosecond, false},
		{20 * time.Second, true},
		{21 * time.Second, true},
	} {
		if !session.updateKeepAlive(base.Add(step.elapsed)) {
			t.Fatal("session closed before its idle budget")
		}
		if got := session.kcp.probe&IKCP_ASK_SEND != 0; got != step.want {
			t.Errorf("heartbeat at %v = %v, want %v", step.elapsed, got, step.want)
		}
		session.kcp.flush(false)
	}
	if !session.kcp.LatestActive().Equal(base) {
		t.Fatal("sending probes extended inbound activity")
	}
	if session.updateKeepAlive(base.Add(40*time.Second + time.Nanosecond)) {
		t.Fatal("unanswered probes kept session alive beyond 40s")
	}
}

func TestKeepAliveProbeRetryIntervalIsBounded(t *testing.T) {
	for _, test := range []struct {
		interval time.Duration
		retry    time.Duration
	}{
		{-time.Second, time.Millisecond},
		{0, time.Millisecond},
		{time.Nanosecond, time.Millisecond},
		{time.Millisecond, time.Millisecond},
		{250 * time.Millisecond, 250 * time.Millisecond},
		{time.Second, time.Second},
		{19 * time.Second, time.Second},
	} {
		t.Run(test.interval.String(), func(t *testing.T) {
			session := newKeepAliveTestSession(t)
			session.SetKeepAlive(true, test.interval, 24*time.Hour, keepAliveBothSend)
			base := time.Now()
			session.kcp.lastest_active = base.Add(-time.Hour)
			session.keepAliveLastSent = base
			if !session.updateKeepAlive(base.Add(test.retry-time.Nanosecond)) || session.kcp.probe&IKCP_ASK_SEND != 0 {
				t.Fatal("retry was not bounded below")
			}
			if !session.updateKeepAlive(base.Add(test.retry)) || session.kcp.probe&IKCP_ASK_SEND == 0 {
				t.Fatal("retry was not scheduled at its bounded interval")
			}
		})
	}
}

func TestKeepAliveProbeAnyValidInputRestartsQuietInterval(t *testing.T) {
	for _, cmd := range []byte{IKCP_CMD_ACK, IKCP_CMD_WASK, IKCP_CMD_WINS, IKCP_CMD_PUSH} {
		t.Run(string([]byte{cmd}), func(t *testing.T) {
			session := newKeepAliveTestSession(t)
			session.SetKeepAlive(true, 19*time.Second, 40*time.Second, keepAliveBothSend)
			now := time.Now()
			session.kcp.lastest_active = now.Add(-22 * time.Second)
			session.keepAliveLastSent = now.Add(-2 * time.Second)
			if !session.updateKeepAlive(now) {
				t.Fatal("session closed before input")
			}
			session.kcp.flush(false)
			packet := keepAlivePacket(session.GetConv(), cmd)
			if cmd == IKCP_CMD_PUSH {
				binary.LittleEndian.PutUint32(packet[20:], 1)
				packet = append(packet, 'x')
			}
			session.kcpInput(packet)
			active := session.kcp.LatestActive()
			if active.Before(now) {
				t.Fatal("valid input did not update activity")
			}
			if cmd == IKCP_CMD_PUSH {
				session.kcp.Recv(make([]byte, 1))
			}
			if !session.updateKeepAlive(active.Add(18*time.Second)) || session.kcp.probe&IKCP_ASK_SEND != 0 {
				t.Fatal("valid input did not stop fast retries")
			}
			if !session.updateKeepAlive(active.Add(19*time.Second)) || session.kcp.probe&IKCP_ASK_SEND == 0 {
				t.Fatal("new quiet interval did not schedule a probe")
			}
		})
	}
}

func TestKeepAlivePartialInputRestartsIdleTimeout(t *testing.T) {
	const idle = 40 * time.Second
	for _, test := range []struct {
		name string
		tail []byte
		code int
	}{
		{name: "conversation mismatch", tail: diagnosticData(2, 1), code: -1},
		{name: "truncated body", tail: diagnosticData(1, 1)[:IKCP_OVERHEAD], code: -2},
		{name: "invalid command", tail: keepAlivePacket(1, 99), code: -3},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := newKeepAliveTestSession(t)
			session.SetKeepAlive(true, 19*time.Second, idle, keepAliveBothSend)
			now := time.Now()
			session.kcp.lastest_active = now.Add(time.Second - idle)

			packet := append(diagnosticData(1, 0), test.tail...)
			if code := session.diagnosticInput(packet, true); code != test.code {
				t.Fatalf("input result = %d, want %d", code, test.code)
			}
			if size := session.kcp.PeekSize(); size != 1 {
				t.Fatalf("queued payload size = %d, want 1", size)
			}
			if active := session.kcp.LatestActive(); active.Before(now) {
				t.Fatal("valid prefix did not refresh activity")
			}
			if !session.updateKeepAlive(now.Add(2 * time.Second)) {
				t.Fatal("session closed at the old idle deadline")
			}
		})
	}
}

func TestKeepAliveProbeInvalidInputAndDisabledInputDoNotExtendActivity(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, 19*time.Second, 40*time.Second, keepAliveBothSend)
	base := time.Now().Add(-20 * time.Second)
	session.kcp.lastest_active = base
	for _, packet := range [][]byte{
		keepAlivePacket(session.GetConv()+1, IKCP_CMD_WINS),
		keepAlivePacket(session.GetConv(), 0),
	} {
		session.kcpInput(packet)
		if !session.kcp.LatestActive().Equal(base) {
			t.Fatal("invalid input extended activity")
		}
	}
	session.SetKeepAlive(false, 19*time.Second, 40*time.Second, keepAliveBothSend)
	session.kcpInput(keepAlivePacket(session.GetConv(), IKCP_CMD_WINS))
	if !session.kcp.LatestActive().Equal(base) {
		t.Fatal("disabled-period activity policy changed")
	}
}

func TestKeepAliveProbeSharedUpdaterBoundsSlowKCPTick(t *testing.T) {
	for _, test := range []struct {
		name     string
		interval time.Duration
		limit    time.Duration
	}{
		{"default retry", 19 * time.Second, 1700 * time.Millisecond},
		{"short retry", 20 * time.Millisecond, 500 * time.Millisecond},
		{"nonpositive retry", 0, 500 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := newKeepAliveTestSession(t)
			session.SetKeepAlive(true, test.interval, time.Hour, keepAliveBothSend)
			session.SetNoDelay(1, 5000, 2, 1)
			now := time.Now()
			session.kcp.lastest_active = now.Add(-time.Minute)
			session.keepAliveLastSent = now.Add(-time.Minute)
			output := make(chan struct{}, 8)
			session.kcp.output = func([]byte, int) {
				select {
				case output <- struct{}{}:
				default:
				}
			}
			// Start the existing self-rescheduling updater exactly once.
			session.update()
			select {
			case <-output:
			default:
				t.Fatal("initial update did not emit its due probe")
			}
			select {
			case <-output:
			case <-time.After(test.limit):
				t.Fatal("shared updater waited for the 5s KCP tick instead of the heartbeat retry")
			}
		})
	}
}
