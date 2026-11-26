package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/minpeter/global-egress/internal/policy"
	"github.com/minpeter/global-egress/internal/pool"
	"github.com/minpeter/global-egress/internal/socksdial"
	"github.com/minpeter/global-egress/internal/socksudp"
)

// One lease owns at most 32 destinations, 32 queued replies, and a finite idle lifetime.
const maxUDPDestinations = 32
const defaultUDPIdle = 5 * time.Minute

type udpPacket struct {
	data        []byte
	source      *net.UDPAddr
	err         error
	destination string
	flow        net.Conn
}

type udpDestination struct {
	conn     net.Conn
	lastUsed time.Time
}

func (s *SOCKS5Server) handleUDP(parent context.Context, client net.Conn, pol policy.Policy, host string, port int) {
	peer := client.RemoteAddr().(*net.TCPAddr)
	requestIP := net.ParseIP(host)
	if s.deps.Password == "" || requestIP == nil || (!requestIP.IsUnspecified() && !requestIP.Equal(peer.IP)) {
		_ = writeReply(client, repNotAllowed, nil)
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// Closing the authenticated TCP owner ends even an in-flight acquisition.
	_ = client.SetDeadline(time.Time{})
	ownerDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, client)
		cancel()
		close(ownerDone)
	}()
	defer func() { _ = client.Close(); <-ownerDone }()
	if s.deps.Route.UseDirect() {
		s.acceptUDP(ctx, client, pol, peer.IP, port, nil, s.deps.directFunc())
		return
	}
	started := time.Now()
	acquireCtx, acquireCancel := context.WithTimeout(ctx, s.deps.DialTimeout)
	lease, err := s.deps.Pool.Acquire(acquireCtx, pol, "")
	acquireCancel()
	if err != nil {
		if exitPathError(err, nil) && s.deps.useDirectAfter("udp") {
			s.acceptUDP(ctx, client, pol, peer.IP, port, nil, s.deps.directFunc())
			return
		}
		s.deps.observeRequestPhase(pol, lease, requestResult(err), pool.TimeoutPhaseAcquire, time.Since(started))
		_ = writeReply(client, replyCodeFor(err), nil)
		return
	}
	defer lease.Release()

	local := client.LocalAddr().(*net.TCPAddr)
	packet, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		_ = writeReply(client, repGeneralFailure, nil)
		return
	}
	defer packet.Close()
	var chained net.Conn
	if lease.Chained {
		chained, err = lease.Associate(ctx)
		if err != nil {
			// A protocol refusal proves the path works, not that TCP is unavailable.
			if ctx.Err() == nil && !errors.Is(err, socksdial.ErrDestination) {
				s.deps.Pool.NoteDialFailure(lease, err)
			}
			// No success reply has been sent, so this association can move as a
			// whole. A later datagram must not mix VPN and host paths.
			if exitPathError(err, lease) && s.deps.useDirectAfter("udp") {
				_ = packet.Close()
				lease.Release()
				s.acceptUDP(ctx, client, pol, peer.IP, port, nil, s.deps.directFunc())
				return
			}
			s.deps.observeRequestPhase(pol, lease, requestResult(err), pool.TimeoutPhaseAcquire, time.Since(started))
			_ = writeReply(client, repCommandNotSupported, nil)
			return
		}
		defer chained.Close()
	}
	bound := packet.LocalAddr().(*net.UDPAddr)
	if err := writeReply(client, repSuccess, &net.TCPAddr{IP: bound.IP, Port: bound.Port, Zone: bound.Zone}); err != nil {
		return
	}
	s.deps.observeRequest(pol, lease, pool.RequestSuccess, time.Since(started))
	s.relayUDP(ctx, cancel, packet, chained, lease, peer.IP, port, nil)
}

func (s *SOCKS5Server) acceptUDP(ctx context.Context, client net.Conn, pol policy.Policy, peerIP net.IP, sourcePort int, lease *pool.Lease, dial func(context.Context, string, string) (net.Conn, error)) {
	release, err := s.deps.admit(pol)
	if err != nil {
		_ = writeReply(client, replyCodeFor(err), nil)
		return
	}
	defer release()
	local := client.LocalAddr().(*net.TCPAddr)
	packet, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		_ = writeReply(client, repGeneralFailure, nil)
		return
	}
	defer packet.Close()
	bound := packet.LocalAddr().(*net.UDPAddr)
	if err := writeReply(client, repSuccess, &net.TCPAddr{IP: bound.IP, Port: bound.Port, Zone: bound.Zone}); err != nil {
		return
	}
	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.relayUDP(relayCtx, cancel, packet, nil, lease, peerIP, sourcePort, dial)
}

func (s *SOCKS5Server) relayUDP(ctx context.Context, cancel context.CancelFunc, packet *net.UDPConn, chained net.Conn, lease *pool.Lease, peerIP net.IP, sourcePort int, dial func(context.Context, string, string) (net.Conn, error)) {
	idle := s.deps.IdleTimeout
	if idle <= 0 {
		idle = defaultUDPIdle
	}
	timer := time.NewTimer(idle)
	defer timer.Stop()
	incoming := make(chan udpPacket, 32)
	replies := make(chan udpPacket, 32)
	destinations := make(map[string]*udpDestination)
	var wg sync.WaitGroup
	var sent, received int64
	defer func() {
		cancel()
		_ = packet.Close()
		if chained != nil {
			_ = chained.Close()
		}
		for _, destination := range destinations {
			if destination.conn != nil {
				_ = destination.conn.Close()
			}
		}
		wg.Wait()
		s.deps.Pool.RecordTraffic(lease, sent, received)
	}()
	push := func(ch chan udpPacket, p udpPacket) bool {
		select {
		case ch <- p:
			return true
		case <-ctx.Done():
			return false
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, socksudp.MaxPacketSize+1)
		for {
			n, addr, err := packet.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !push(incoming, udpPacket{data: append([]byte(nil), buf[:n]...), source: addr}) {
				return
			}
		}
	}()
	readFlow := func(conn net.Conn, address string) {
		defer wg.Done()
		buf := make([]byte, socksudp.MaxPacketSize+1)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				push(replies, udpPacket{err: err, destination: address, flow: conn})
				return
			}
			var frame []byte
			if chained != nil {
				frame = append([]byte(nil), buf[:n]...)
			} else {
				frame, err = socksudp.Encode(conn.RemoteAddr().String(), buf[:n])
				if err != nil {
					continue
				}
			}
			if !push(replies, udpPacket{data: frame, destination: address, flow: conn}) {
				return
			}
		}
	}
	if chained != nil {
		wg.Add(1)
		go readFlow(chained, "")
	}
	var source *net.UDPAddr
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case p := <-incoming:
			if !p.source.IP.Equal(peerIP) || (sourcePort != 0 && p.source.Port != sourcePort) {
				continue
			}
			address, payload, err := socksudp.Decode(p.data)
			if err != nil || !s.allowedUDP(address) {
				continue
			}
			now := time.Now()
			for target, destination := range destinations {
				if now.Sub(destination.lastUsed) >= idle {
					if destination.conn != nil {
						_ = destination.conn.Close()
					}
					delete(destinations, target)
				}
			}
			destination := destinations[address]
			if destination == nil && len(destinations) >= maxUDPDestinations {
				continue
			}
			if source == nil {
				source = p.source
				sourcePort = p.source.Port
			}
			if chained != nil {
				_ = chained.SetWriteDeadline(time.Now().Add(s.deps.DialTimeout))
				if _, err := chained.Write(p.data); err != nil {
					return
				}
			} else {
				var flow net.Conn
				if destination != nil {
					flow = destination.conn
				}
				if flow == nil {
					dialCtx, dialCancel := context.WithTimeout(ctx, s.deps.DialTimeout)
					if dial != nil {
						flow, err = dial(dialCtx, "udp", address)
					} else {
						flow, err = lease.DialContext(dialCtx, "udp", address)
					}
					dialCancel()
					if err != nil {
						if ctx.Err() == nil && lease != nil {
							s.deps.Pool.NoteDialFailure(lease, err)
						}
						// Do not flip this association onto another path.
						continue
					}
					if err := s.deps.Guard.CheckResolved(flow.RemoteAddr()); err != nil {
						_ = flow.Close()
						continue
					}
					destination = &udpDestination{conn: flow}
					destinations[address] = destination
					wg.Add(1)
					go readFlow(flow, address)
				}
				_ = flow.SetWriteDeadline(time.Now().Add(s.deps.DialTimeout))
				if _, err := flow.Write(payload); err != nil {
					return
				}
			}
			if destination == nil {
				destination = &udpDestination{}
				destinations[address] = destination
			}
			destination.lastUsed = now
			sent += int64(len(payload))
			timer.Reset(idle)
		case p := <-replies:
			if p.err != nil {
				if chained != nil {
					return
				}
				if destination := destinations[p.destination]; destination != nil && destination.conn == p.flow {
					_ = destination.conn.Close()
					delete(destinations, p.destination)
				}
				continue
			}
			address, payload, err := socksudp.Decode(p.data)
			if err != nil || source == nil || !s.allowedUDP(address) {
				continue
			}
			destination := udpReplyDestination(address, destinations)
			if destination == nil {
				continue
			}
			if chained == nil {
				destination = destinations[p.destination]
				if destination == nil || destination.conn != p.flow {
					continue
				}
			}
			destination.lastUsed = time.Now()
			_ = packet.SetWriteDeadline(time.Now().Add(s.deps.DialTimeout))
			if _, err := packet.WriteToUDP(p.data, source); err != nil {
				return
			}
			received += int64(len(payload))
			timer.Reset(idle)
		}
	}
}

func (s *SOCKS5Server) allowedUDP(address string) bool {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portText)
	return err == nil && s.deps.Guard.CheckPort(port) == nil && s.deps.Guard.CheckHost(host) == nil
}

func udpReplyDestination(address string, destinations map[string]*udpDestination) *udpDestination {
	if destination := destinations[address]; destination != nil {
		return destination
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil {
		return nil
	}
	for target, destination := range destinations {
		host, targetPort, _ := net.SplitHostPort(target)
		// Chained DNS resolves at the exit; only that relay can supply the IP.
		if net.ParseIP(host) == nil && targetPort == port {
			return destination
		}
	}
	return nil
}
