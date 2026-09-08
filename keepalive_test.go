package kcp

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newKeepAliveTestSession(t *testing.T) *UDPSession {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	session := newDeadlineUpdateTestSession(t)
	session.conn = conn
	session.remote = conn.LocalAddr()
	session.keepAliveInterval = 30 * time.Second
	session.keepAliveIdle = 60 * time.Second
	session.keepAliveLastSent = time.Now()
	// This fixture drives the real updater explicitly, without starting the
	// socket reader or a background scheduler for deterministic clock tests.
	atomic.AddUint64(&DefaultSnmp.CurrEstab, 1)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestSetKeepAlivePreservesConfiguration(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, 19*time.Second, 40*time.Second, keepAliveServerSend)
	if !session.keepAliveEnable || !session.kcp.enable_keep_alive {
		t.Fatal("SetKeepAlive did not enable session and KCP activity tracking")
	}
	if session.keepAliveInterval != 19*time.Second || session.keepAliveIdle != 40*time.Second {
		t.Fatalf("interval/idle = %v/%v, want 19s/40s", session.keepAliveInterval, session.keepAliveIdle)
	}
	if session.keepAliveSide != keepAliveServerSend {
		t.Fatalf("send side = %d, want server", session.keepAliveSide)
	}
}

func TestKeepAliveSendSide(t *testing.T) {
	for _, role := range []struct {
		name    string
		client  bool
		ownConn bool
	}{
		{name: "owned client", client: true, ownConn: true},
		{name: "shared socket client", client: true},
		{name: "server"},
	} {
		for _, side := range []int32{keepAliveClientSend, keepAliveServerSend, keepAliveBothSend} {
			t.Run(fmt.Sprintf("%s/side=%d", role.name, side), func(t *testing.T) {
				session := newKeepAliveTestSession(t)
				session.ownConn = role.ownConn
				if !role.client {
					session.l = &Listener{die: make(chan struct{}), chSessionClosed: make(chan net.Addr, 1)}
				}
				now := time.Now()
				session.keepAliveEnable = true
				session.keepAliveInterval = time.Second
				session.keepAliveIdle = time.Hour
				session.keepAliveSide = side
				session.keepAliveLastSent = now.Add(-2 * time.Second)
				session.kcp.lastest_active = now.Add(-2 * time.Second)
				if !session.updateKeepAlive(now) {
					t.Fatal("non-idle session was closed")
				}
				wantSend := side == keepAliveBothSend ||
					(role.client && side == keepAliveClientSend) || (!role.client && side == keepAliveServerSend)
				if sent := len(session.kcp.keep_alive_queue) == 1; sent != wantSend {
					t.Fatalf("heartbeat queued = %v, want %v", sent, wantSend)
				}
				if wantSend && !session.keepAliveLastSent.Equal(now) {
					t.Fatal("heartbeat did not advance last-sent time")
				}
			})
		}
	}
}

func TestKeepAliveWaitsForActivityAndSendIntervals(t *testing.T) {
	for _, recent := range []string{"activity", "heartbeat"} {
		t.Run(recent, func(t *testing.T) {
			session := newKeepAliveTestSession(t)
			now := time.Now()
			session.SetKeepAlive(true, time.Second, time.Hour, keepAliveBothSend)
			session.keepAliveLastSent = now.Add(-2 * time.Second)
			session.kcp.lastest_active = now.Add(-2 * time.Second)
			if recent == "activity" {
				session.kcp.lastest_active = now
			} else {
				session.keepAliveLastSent = now
			}
			if !session.updateKeepAlive(now) || len(session.kcp.keep_alive_queue) != 0 {
				t.Fatal("keepalive should wait for both intervals without closing")
			}
		})
	}
}

func TestKeepAliveDisabledDoesNotSendOrClose(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, time.Second, 40*time.Second, keepAliveBothSend)
	session.SetKeepAlive(false, time.Second, 40*time.Second, keepAliveBothSend)
	session.kcp.lastest_active = time.Now().Add(-time.Hour)
	if !session.updateKeepAlive(time.Now()) || len(session.kcp.keep_alive_queue) != 0 {
		t.Fatal("disabled keepalive sent a heartbeat or closed the session")
	}
	if session.kcp.enable_keep_alive {
		t.Fatal("disabling keepalive did not disable KCP activity tracking")
	}
	select {
	case <-session.die:
		t.Fatal("disabled keepalive closed the transport")
	default:
	}
}

func TestKeepAliveIdleClosesWithoutHoldingSessionLock(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.kcp.lastest_active = time.Now().Add(-41 * time.Second)
	// Enabling keeps the existing activity timestamp, including when it is
	// already older than the new idle budget. Do not silently reset that policy.
	session.SetKeepAlive(true, 19*time.Second, 40*time.Second, keepAliveServerSend)
	done := make(chan struct{})
	go func() {
		session.update()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle updater deadlocked while closing the session")
	}
	select {
	case <-session.die:
	default:
		t.Fatal("session was not closed after its configured 40s idle budget")
	}
}

func TestKeepAliveDoesNotQueueAfterClose(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, time.Second, time.Hour, keepAliveBothSend)
	session.keepAliveInterval = time.Second
	session.keepAliveIdle = time.Hour
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(2 * time.Second)
	if session.updateKeepAlive(now) {
		t.Fatal("closed session was accepted for another update")
	}
	if len(session.kcp.keep_alive_queue) != 0 {
		t.Fatal("closed session queued a new heartbeat")
	}
}

func TestKeepAliveConcurrentConfigurationUpdateAndInput(t *testing.T) {
	session := newKeepAliveTestSession(t)
	session.SetKeepAlive(true, time.Nanosecond, time.Hour, keepAliveBothSend)
	packet := make([]byte, IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(packet, session.GetConv())
	packet[4] = IKCP_CMD_ACK
	start := make(chan struct{})
	var workers sync.WaitGroup
	for _, work := range []func(int){
		func(i int) { session.SetKeepAlive(i%3 != 0, time.Nanosecond, time.Hour, int32(i%3)) },
		func(int) { session.updateKeepAlive(time.Now()) },
		func(int) { session.kcpInput(packet) },
	} {
		workers.Add(1)
		go func(work func(int)) {
			defer workers.Done()
			<-start
			for i := 0; i < 2000; i++ {
				work(i)
			}
		}(work)
	}
	close(start)
	workers.Wait()
}
