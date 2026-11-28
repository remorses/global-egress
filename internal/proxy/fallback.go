package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/minpeter/global-egress/internal/netguard"
	"github.com/minpeter/global-egress/internal/pool"
	"github.com/minpeter/global-egress/internal/socksdial"
)

// Route is the process-wide path. It starts on the VPN exit. Latch moves every
// later TCP and UDP connection to the host internet and stays there, so new
// connections do not mix a VPN exit with the host IP. In-flight VPN connections
// finish where they started. Leaving direct mode needs a process restart.
type Route struct {
	enabled atomic.Bool
	direct  atomic.Bool
}

func NewRoute(enabled bool) *Route {
	route := &Route{}
	route.enabled.Store(enabled)
	return route
}

func (r *Route) Enabled() bool { return r != nil && r.enabled.Load() }

func (r *Route) UseDirect() bool { return r != nil && r.direct.Load() }

// Latch switches to direct internet. It reports whether this call performed the
// switch. A disabled route never latches.
func (r *Route) Latch() bool {
	if !r.Enabled() {
		return false
	}
	return !r.direct.Swap(true)
}

// DirectDialer opens a host-internet connection after every resolved address
// passes the destination guard and the baseline private/metadata deny list.
// It dials one checked IP literal, never the original name.
type DirectDialer struct {
	Guard   *netguard.Guard
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	Resolve func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (d DirectDialer) DialHost(ctx context.Context, network, host string, port int) (net.Conn, error) {
	if d.Guard == nil {
		return nil, errors.New("proxy: direct dial has no destination guard")
	}
	if err := d.Guard.CheckPort(port); err != nil {
		return nil, err
	}
	if err := checkHost(d.Guard, host); err != nil {
		return nil, err
	}
	addrs, err := d.lookup(ctx, resolveFamily(network), host)
	if err != nil {
		return nil, errDirectResolve
	}
	if len(addrs) == 0 {
		return nil, errDirectResolve
	}
	for _, addr := range addrs {
		if err := checkAddr(d.Guard, addr); err != nil {
			// One private, unspecified, or metadata answer refuses the name.
			return nil, err
		}
	}
	chosen := addrs[0].Unmap()
	address := net.JoinHostPort(chosen.String(), strconv.Itoa(port))
	dial := d.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, dialNetwork(network, chosen), address)
	if err != nil {
		return nil, err
	}
	if err := checkAddr(d.Guard, peerAddr(conn.RemoteAddr())); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

var errDirectResolve = errors.New("proxy: direct dial could not resolve destination")

func (d DirectDialer) lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	if d.Resolve != nil {
		return d.Resolve(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func checkHost(guard *netguard.Guard, host string) error {
	if err := baselineGuard.CheckHost(host); err != nil {
		return err
	}
	if guard == nil {
		return nil
	}
	return guard.CheckHost(host)
}

func checkAddr(guard *netguard.Guard, addr netip.Addr) error {
	if !addr.IsValid() || addr.IsUnspecified() {
		return errors.New("netguard: invalid address")
	}
	if err := baselineGuard.CheckAddr(addr); err != nil {
		return err
	}
	if guard == nil {
		return nil
	}
	return guard.CheckAddr(addr)
}

func peerAddr(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return parsed
}

var baselineGuard = func() *netguard.Guard {
	guard, err := netguard.New(nil, nil)
	if err != nil {
		panic(err)
	}
	return guard
}()

func resolveFamily(network string) string {
	switch network {
	case "tcp4", "udp4":
		return "ip4"
	case "tcp6", "udp6":
		return "ip6"
	default:
		return "ip"
	}
}

func dialNetwork(network string, addr netip.Addr) string {
	base := "tcp"
	if strings.HasPrefix(network, "udp") {
		base = "udp"
	}
	if addr.Is4() {
		return base + "4"
	}
	return base + "6"
}

// exitPathError reports that the VPN exit itself failed. Auth, policy, safety
// budgets, destination refusal and private-destination guards are not exit
// failures and must not fall back.
func exitPathError(err error, lease *pool.Lease) bool {
	if err == nil || errors.Is(err, context.Canceled) || blockedExitError(err) {
		return false
	}
	if errors.Is(err, pool.ErrExhausted) {
		return true
	}
	if lease == nil {
		// Acquire failed before a lease existed. A non-policy error is the exit
		// failing to come up, including a handshake error that is not ErrExhausted yet.
		return !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, pool.ErrExhausted)
	}
	if lease.Chained {
		return true
	}
	return !lease.ExitReady()
}

func blockedExitError(err error) bool {
	blocked := []error{
		pool.ErrPolicy,
		pool.ErrNoCandidate,
		pool.ErrCapacity,
		pool.ErrTunnelBudget,
		pool.ErrBusy,
		pool.ErrExitFull,
		pool.ErrBatchFull,
		pool.ErrSessionFull,
		pool.ErrIdentityMismatch,
		errUnauthorized,
		errPolicyRequired,
		socksdial.ErrDestination,
	}
	for _, sentinel := range blocked {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	text := err.Error()
	return strings.Contains(text, "netguard:") ||
		strings.Contains(text, "rejected username/password") ||
		strings.Contains(text, "unauthenticated access") ||
		strings.Contains(text, "unsupported authentication")
}

type exitNotes struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

func (n *exitNotes) once(key string) bool {
	if n == nil {
		return true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]struct{}{}
	}
	if _, ok := n.seen[key]; ok {
		return false
	}
	n.seen[key] = struct{}{}
	return true
}

// useDirectAfter latches when the flag is on, notifies either way, and reports
// whether this connection should leave via the host internet.
func (d *Deps) useDirectAfter(transport string) bool {
	if d.Route.UseDirect() {
		return true
	}
	if !d.Route.Enabled() {
		d.noteExit("exit_unavailable", transport, false)
		return false
	}
	d.Route.Latch()
	d.noteExit("exit_unavailable", transport, true)
	return true
}

func (d *Deps) noteExit(reason, transport string, fallback bool) {
	key := reason + "/" + transport + "/" + strconv.FormatBool(fallback)
	if d.notes != nil && !d.notes.once(key) {
		return
	}
	if d.Logger != nil {
		if fallback {
			d.Logger.Warn("direct internet fallback engaged; new connections use this host public IP and DNS, not the VPN exit",
				slog.String("reason", reason),
				slog.String("transport", transport))
		} else {
			d.Logger.Warn("VPN exit path failed; connections stay fail-closed",
				slog.String("reason", reason),
				slog.String("transport", transport))
		}
	}
	if d.Notify != nil {
		d.Notify(reason, transport, fallback)
	}
}

type releasedConn struct {
	net.Conn
	release func()
}

func (c *releasedConn) Close() error {
	if c.release != nil {
		c.release()
	}
	return c.Conn.Close()
}

func (d *Deps) directFunc() func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			return nil, err
		}
		return d.Direct.DialHost(ctx, network, host, port)
	}
}
