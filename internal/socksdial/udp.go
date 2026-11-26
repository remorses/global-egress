package socksdial

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/minpeter/global-egress/internal/netguard"
)

// Associate opens one upstream SOCKS5 UDP association. Reads and writes carry
// complete SOCKS5 UDP frames. Both sockets close with ctx or the TCP owner.
func (d *Dialer) Associate(ctx context.Context) (net.Conn, error) {
	if d.Base == nil {
		return nil, errors.New("socksdial: no base dialer")
	}
	setupCtx := ctx
	if d.Timeout > 0 {
		var finish context.CancelFunc
		setupCtx, finish = context.WithTimeout(ctx, d.Timeout)
		defer finish()
	}
	control, err := d.Base.DialContext(setupCtx, "tcp", d.ProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socksdial: connect UDP owner failed (%T)", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	bound, err := d.negotiateCommand(setupCtx, control, 3, "0.0.0.0:0")
	if err != nil {
		stop()
		control.Close()
		return nil, fmt.Errorf("socksdial: UDP ASSOCIATE failed: %w", err)
	}
	relay, err := d.udpRelay(bound, control.RemoteAddr())
	if err != nil {
		stop()
		control.Close()
		return nil, err
	}
	packet, err := d.Base.DialContext(setupCtx, "udp", relay)
	if err != nil {
		stop()
		control.Close()
		return nil, fmt.Errorf("socksdial: UDP relay dial failed (%T)", err)
	}
	c := &association{Conn: packet, control: control, stop: stop}
	go func() {
		stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stopClose()
		_, _ = io.Copy(io.Discard, control)
		_ = c.Close()
	}()
	return c, nil
}

func (d *Dialer) udpRelay(bound string, peer net.Addr) (string, error) {
	host, portText, err := net.SplitHostPort(bound)
	if err != nil {
		return "", errors.New("socksdial: invalid UDP relay")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("socksdial: invalid UDP relay port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("socksdial: UDP relay must be an IP literal")
	}
	peerHost, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return "", errors.New("socksdial: invalid proxy peer")
	}
	peerIP, err := netip.ParseAddr(peerHost)
	if err != nil {
		return "", errors.New("socksdial: proxy peer must be an IP literal")
	}
	ip, peerIP = ip.Unmap(), peerIP.Unmap()
	if ip.IsUnspecified() {
		ip = peerIP
	}
	// Only the configured peer may reuse a private address on an external path.
	if !d.TrustedRelay && ip != peerIP {
		guard, _ := netguard.New(nil, nil)
		if err := guard.CheckAddr(ip); err != nil {
			return "", errors.New("socksdial: unsafe UDP relay redirect")
		}
	}
	if ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return "", errors.New("socksdial: invalid UDP relay address")
	}
	return net.JoinHostPort(ip.String(), portText), nil
}

type association struct {
	net.Conn
	control net.Conn
	stop    func() bool
	once    sync.Once
}

func (c *association) Close() error {
	c.once.Do(func() {
		c.stop()
		_ = c.control.Close()
		_ = c.Conn.Close()
	})
	return nil
}
