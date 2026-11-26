package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/minpeter/global-egress/internal/netguard"
	"github.com/minpeter/global-egress/internal/policy"
	"github.com/minpeter/global-egress/internal/pool"
	"github.com/minpeter/global-egress/internal/socksdial"
)

func TestExitPathErrorIgnoresPolicyAuthAndDestination(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"exhausted", pool.ErrExhausted, true},
		{"wrapped exhausted", errors.Join(pool.ErrExhausted, context.DeadlineExceeded), true},
		{"no candidate", pool.ErrNoCandidate, false},
		{"policy", pool.ErrPolicy, false},
		{"busy", pool.ErrBusy, false},
		{"capacity", pool.ErrCapacity, false},
		{"budget", pool.ErrTunnelBudget, false},
		{"batch", pool.ErrBatchFull, false},
		{"session", pool.ErrSessionFull, false},
		{"unauthorized", errUnauthorized, false},
		{"policy required", errPolicyRequired, false},
		{"destination refused", socksdial.ErrDestination, false},
		{"auth phrase", errors.New("socksdial: proxy rejected username/password"), false},
		{"netguard", errors.New("netguard: destination 10.0.0.1 is in denied range 10.0.0.0/8"), false},
		{"canceled", context.Canceled, false},
		{"deadline without lease", context.DeadlineExceeded, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitPathError(tc.err, nil); got != tc.want {
				t.Fatalf("exitPathError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestRouteLatchIsStickyAndOffByDefault(t *testing.T) {
	if NewRoute(false).Latch() || NewRoute(false).UseDirect() {
		t.Fatal("disabled route latched")
	}
	route := NewRoute(true)
	if !route.Latch() || !route.UseDirect() {
		t.Fatal("enabled route did not latch")
	}
	if route.Latch() {
		t.Fatal("second latch reported a new switch")
	}
	var notes exitNotes
	var reasons []string
	deps := &Deps{Route: route, notes: &notes, Notify: func(reason, transport string, fallback bool) {
		reasons = append(reasons, reason+"/"+transport)
	}}
	if !deps.useDirectAfter("tcp") || !deps.useDirectAfter("udp") {
		t.Fatal("latched route did not stay direct for both transports")
	}
	if len(reasons) != 0 {
		t.Fatalf("already-direct path notified again: %v", reasons)
	}
}

func TestDirectDialRefusesUnspecifiedAndPrivate(t *testing.T) {
	guard, err := netguard.New([]string{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialed := false
	dialer := DirectDialer{Guard: guard, Dial: func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("dialed")
	}}
	if _, err := dialer.DialHost(context.Background(), "tcp", "::", 80); err == nil || dialed {
		t.Fatalf("unspecified dial err=%v dialed=%v", err, dialed)
	}
}

func TestLatchedRouteStillRejectsPolicy(t *testing.T) {
	guard, err := netguard.New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	egress, err := pool.NewWithSpecs([]pool.Spec{{
		ID: "only", Kind: pool.KindDirectSocks, SocksAddr: "127.0.0.1:1",
	}}, nil, pool.Options{DialAttempts: 1, MaxSessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	route := NewRoute(true)
	route.Latch()
	dialed := false
	deps := Deps{
		Pool:   egress,
		Guard:  guard,
		Route:  route,
		Logger: discardLogger(),
		Direct: DirectDialer{Guard: guard, Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("dialed")
		}},
	}
	_, _, err = deps.connectUpstream(context.Background(), policy.Policy{TTL: time.Hour}, "example.com", 80)
	if !errors.Is(err, pool.ErrPolicy) || dialed {
		t.Fatalf("err=%v dialed=%v, latched route must still enforce policy", err, dialed)
	}
}

func TestNilLeaseHeadersDoNotPanic(t *testing.T) {
	headers := egressHeaders(nil, policy.Policy{})
	if headers["X-Egress-Slot"] != "direct" || headers["X-Egress-Country"] != "" {
		t.Fatalf("headers = %#v", headers)
	}
}

func TestDirectDialRefusesPrivateEvenIfGuardIsOpen(t *testing.T) {
	open, err := netguard.New([]string{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialed := false
	dialer := DirectDialer{
		Guard: open,
		Resolve: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("203.0.113.10"),
				netip.MustParseAddr("169.254.169.254"),
			}, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("dialed")
		},
	}
	_, err = dialer.DialHost(context.Background(), "tcp", "example.com", 443)
	if err == nil || dialed {
		t.Fatalf("err=%v dialed=%v, want refusal before dial", err, dialed)
	}
	_, err = dialer.DialHost(context.Background(), "tcp", "10.0.0.8", 80)
	if err == nil || dialed {
		t.Fatalf("literal private dial err=%v dialed=%v", err, dialed)
	}
	_, err = dialer.DialHost(context.Background(), "udp", "localhost", 53)
	if err == nil || dialed {
		t.Fatalf("localhost dial err=%v dialed=%v", err, dialed)
	}
}

func TestDirectDialUsesOneCheckedAddress(t *testing.T) {
	guard, err := netguard.New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dialed string
	dialer := DirectDialer{
		Guard: guard,
		Resolve: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")}, nil
		},
		Dial: func(_ context.Context, network, address string) (net.Conn, error) {
			dialed = network + " " + address
			return checkedConn{addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443}}, nil
		},
	}
	conn, err := dialer.DialHost(context.Background(), "tcp", "example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if dialed != "tcp4 203.0.113.10:443" {
		t.Fatalf("dialed %q, want the first checked IP literal", dialed)
	}
	dialed = ""
	conn, err = dialer.DialHost(context.Background(), "udp", "example.com", 53)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if dialed != "udp4 203.0.113.10:53" {
		t.Fatalf("udp dialed %q, want the same checked IP on UDP", dialed)
	}
}

func TestConnectUpstreamFailClosedDoesNotDialDirect(t *testing.T) {
	guard, err := netguard.New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	egress, err := pool.NewWithSpecs([]pool.Spec{{
		ID: "only", Kind: pool.KindDirectSocks, SocksAddr: "127.0.0.1:1", Country: "se",
	}}, nil, pool.Options{DialAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	dialed := false
	deps := Deps{
		Pool:         egress,
		Guard:        guard,
		Route:        NewRoute(true),
		DialAttempts: 1,
		Logger:       discardLogger(),
		Direct: DirectDialer{Guard: guard, Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("dialed")
		}},
	}
	_, _, err = deps.connectUpstream(context.Background(), policy.Policy{Countries: []string{"zz"}}, "example.com", 443)
	if !errors.Is(err, pool.ErrNoCandidate) || dialed {
		t.Fatalf("err=%v dialed=%v, policy miss must not fall back", err, dialed)
	}
}

func TestConnectUpstreamLatchesAndThenSkipsPool(t *testing.T) {
	guard, err := netguard.New(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	egress, err := pool.NewWithSpecs([]pool.Spec{{
		ID:        "dead",
		Kind:      pool.KindDirectSocks,
		SocksAddr: "127.0.0.1:1",
	}}, nil, pool.Options{DialAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	var dialed []string
	var notices []bool
	deps := Deps{
		Pool:         egress,
		Guard:        guard,
		Route:        NewRoute(true),
		DialAttempts: 1,
		Logger:       discardLogger(),
		notes:        &exitNotes{},
		Notify: func(_, _ string, fallback bool) {
			notices = append(notices, fallback)
		},
		Direct: DirectDialer{
			Guard: guard,
			Resolve: func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
			},
			Dial: func(_ context.Context, _, address string) (net.Conn, error) {
				dialed = append(dialed, address)
				return checkedConn{addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 80}}, nil
			},
		},
	}
	conn, lease, err := deps.connectUpstream(context.Background(), policy.Policy{}, "example.com", 80)
	if err != nil || lease != nil {
		t.Fatalf("first fallback conn=%v lease=%v err=%v", conn, lease, err)
	}
	_ = conn.Close()
	egress.Close()
	conn, lease, err = deps.connectUpstream(context.Background(), policy.Policy{}, "example.com", 80)
	if err != nil || lease != nil {
		t.Fatalf("second direct conn=%v lease=%v err=%v", conn, lease, err)
	}
	_ = conn.Close()
	if len(dialed) != 2 || dialed[0] != "203.0.113.10:80" {
		t.Fatalf("dialed %v, want two checked-IP dials", dialed)
	}
	if len(notices) != 1 || !notices[0] {
		t.Fatalf("notices %v, want one fallback notice", notices)
	}
	if egress.Len() != 1 {
		t.Fatal("pool changed")
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

type checkedConn struct{ addr net.Addr }

func (c checkedConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c checkedConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c checkedConn) Close() error                     { return nil }
func (c checkedConn) LocalAddr() net.Addr              { return c.addr }
func (c checkedConn) RemoteAddr() net.Addr             { return c.addr }
func (c checkedConn) SetDeadline(time.Time) error      { return nil }
func (c checkedConn) SetReadDeadline(time.Time) error  { return nil }
func (c checkedConn) SetWriteDeadline(time.Time) error { return nil }
