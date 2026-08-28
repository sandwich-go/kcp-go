package kcp

import (
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestSetReadDeadlineInterruptsBlockedRead(t *testing.T) {
	for _, test := range []struct {
		name            string
		initialDeadline time.Time
	}{
		{name: "from no deadline"},
		{name: "shorten existing deadline", initialDeadline: time.Now().Add(time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := newDeadlineUpdateTestSession(t)
			if !test.initialDeadline.IsZero() {
				if err := session.SetReadDeadline(test.initialDeadline); err != nil {
					t.Fatalf("set initial read deadline: %v", err)
				}
				<-session.chReadEvent // Do not let the setter notification mask Read startup.
			}

			result := make(chan error, 1)
			go func() {
				_, err := session.Read(make([]byte, 1))
				result <- err
			}()

			// A consumed notification proves Read captured its initial deadline
			// state and reached its blocking select before the update.
			session.notifyReadEvent()
			waitDeadlineUpdateEventConsumed(t, session.chReadEvent)
			if err := session.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatalf("update read deadline: %v", err)
			}

			select {
			case err := <-result:
				assertDeadlineUpdateTimeout(t, err)
			case <-time.After(500 * time.Millisecond):
				t.Fatal("blocked Read ignored the updated deadline")
			}
		})
	}
}

func TestSetWriteDeadlineInterruptsBlockedWrite(t *testing.T) {
	session := newDeadlineUpdateTestSession(t)
	session.kcp.snd_wnd = 0
	session.kcp.rmt_wnd = 0

	type writeResult struct {
		n   int
		err error
	}
	result := make(chan writeResult, 1)
	go func() {
		n, err := session.Write([]byte("blocked"))
		result <- writeResult{n: n, err: err}
	}()

	// A consumed notification proves Write reached its blocking select while
	// no deadline was installed.
	session.notifyWriteEvent()
	waitDeadlineUpdateEventConsumed(t, session.chWriteEvent)
	if err := session.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("set write deadline: %v", err)
	}

	select {
	case got := <-result:
		if got.n != 0 {
			t.Fatalf("blocked Write returned %d bytes, want 0", got.n)
		}
		assertDeadlineUpdateTimeout(t, got.err)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked Write ignored the updated deadline")
	}
}

func newDeadlineUpdateTestSession(t *testing.T) *UDPSession {
	t.Helper()
	session := &UDPSession{
		die:                make(chan struct{}),
		chReadEvent:        make(chan struct{}, 1),
		chWriteEvent:       make(chan struct{}, 1),
		chSocketReadError:  make(chan struct{}),
		chSocketWriteError: make(chan struct{}),
		recvbuf:            make([]byte, mtuLimit),
	}
	session.kcp = NewKCP(1, func([]byte, int) {})
	t.Cleanup(func() {
		session.dieOnce.Do(func() { close(session.die) })
	})
	return session
}

func waitDeadlineUpdateEventConsumed(t *testing.T, event <-chan struct{}) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for len(event) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("I/O did not consume wake event")
		}
		runtime.Gosched()
	}
}

func assertDeadlineUpdateTimeout(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("I/O returned nil error at deadline")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("I/O error = %v, want net.Error with Timeout() true", err)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("I/O error = %v, want errors.Is(os.ErrDeadlineExceeded)", err)
	}
}
