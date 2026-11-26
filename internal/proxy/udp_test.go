package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/minpeter/global-egress/internal/netguard"
	"github.com/minpeter/global-egress/internal/policy"
	"github.com/minpeter/global-egress/internal/pool"
	"github.com/minpeter/global-egress/internal/socksudp"
)

func TestUDPFrontendPinnedLeaseAndCleanup(t *testing.T) {
	for _, shutdown := range []string{"tcp-close", "cancel", "idle", "wildcard-source"} {
		t.Run(shutdown, func(t *testing.T) { testUDPFrontend(t, shutdown) })
	}
}

func TestUDPRefusalPreservesTCPExit(t *testing.T) {
	testUDPUnfinishedNegotiation(t, false)
}

func TestUDPCancellationPreservesTCPExit(t *testing.T) {
	testUDPUnfinishedNegotiation(t, true)
}

func testUDPUnfinishedNegotiation(t *testing.T, cancelNegotiation bool) {
	t.Helper()
	requests := []byte{3, 1}
	if cancelNegotiation {
		requests = []byte{3, 3, 3, 1}
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	commands := make(chan byte, len(requests))
	go func() {
		for range requests {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var greeting [3]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 2})
				if _, _, err := readUserPass(c); err != nil {
					return
				}
				_, _ = c.Write([]byte{1, 0})
				command, _, _, err := readCommandRequest(c)
				if err != nil {
					return
				}
				commands <- command
				if command == 3 {
					if cancelNegotiation {
						_, _ = io.Copy(io.Discard, c)
						return
					}
					_ = writeReply(c, repCommandNotSupported, nil)
					return
				}
				_ = writeReply(c, repSuccess, nil)
				_, _ = c.Write([]byte("TCP survived"))
			}()
		}
	}()
	u, _ := url.Parse("socks5://user:password@" + upstream.Addr().String())
	spec, err := pool.NewDirectSocksSpec(pool.DirectSocksOptions{ID: "exit", URL: u})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pool.NewWithSpecs([]pool.Spec{spec}, nil, pool.Options{MaxConcurrentConns: 1, IPCheckURL: ""})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	guard, _ := netguard.New(nil, nil)
	server := NewSOCKS5(Deps{Pool: p, Guard: guard, Password: "pw", RequirePolicy: true})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	handled := make(chan struct{}, len(requests))
	go func() {
		for range requests {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			server.handle(ctx, c)
			handled <- struct{}{}
		}
	}()
	for _, command := range requests {
		client, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = client.Write([]byte{5, 1, 2})
		var reply [2]byte
		if _, err := io.ReadFull(client, reply[:]); err != nil {
			t.Fatal(err)
		}
		user := "slot=exit"
		auth := append([]byte{1, byte(len(user))}, user...)
		auth = append(auth, 2, 'p', 'w')
		_, _ = client.Write(auth)
		if _, err := io.ReadFull(client, reply[:]); err != nil || reply[1] != 0 {
			t.Fatalf("authentication failed: %x %v", reply, err)
		}
		address := "0.0.0.0:0"
		if command == 1 {
			address = "1.1.1.1:443"
		}
		request, _ := socksudp.AppendAddress([]byte{5, command, 0}, address)
		_, _ = client.Write(request)
		select {
		case got := <-commands:
			if got != command {
				t.Fatalf("upstream command %d, want %d", got, command)
			}
		case <-ctx.Done():
			client.Close()
			t.Fatal("expected command did not reach the selected exit")
		}
		if cancelNegotiation && command == 3 {
			client.Close()
			select {
			case <-handled:
			case <-ctx.Done():
				t.Fatal("cancelled negotiation did not release its connection")
			}
			slot := p.Slots(pool.SlotFilter{})[0]
			if slot.Failures != 0 || slot.DisabledUntil != nil || p.Stats().Leased != 0 {
				t.Fatal("client cancellation damaged exit health or leaked its lease")
			}
			continue
		}
		var header [3]byte
		if _, err := io.ReadFull(client, header[:]); err != nil {
			t.Fatal(err)
		}
		want := byte(repSuccess)
		if command == 3 {
			want = repCommandNotSupported
		}
		if header[1] != want {
			t.Fatalf("command %d returned %x, want %x; UDP refusal disabled TCP", command, header[1], want)
		}
		if _, err := socksudp.ReadAddress(client); err != nil {
			t.Fatal(err)
		}
		if command == 1 {
			payload := make([]byte, len("TCP survived"))
			if _, err := io.ReadFull(client, payload); err != nil || string(payload) != "TCP survived" {
				t.Fatalf("TCP did not relay after UDP refusal: %q %v", payload, err)
			}
		}
		client.Close()
		select {
		case <-handled:
		case <-ctx.Done():
			t.Fatal("frontend did not release its connection")
		}
		if p.Stats().Leased != 0 {
			t.Fatal("refused association leaked its lease")
		}
	}
}

func testUDPFrontend(t *testing.T, shutdown string) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	upstreamClosed := make(chan struct{})
	go func() {
		defer close(upstreamClosed)
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(c, greeting); err != nil {
			return
		}
		_, _ = c.Write([]byte{5, 2})
		if _, _, err := readUserPass(c); err != nil {
			return
		}
		_, _ = c.Write([]byte{1, 0})
		cmd, _, _, err := readCommandRequest(c)
		if err != nil || cmd != 3 {
			return
		}
		a := relay.LocalAddr().(*net.UDPAddr)
		_ = writeReply(c, 0, &net.TCPAddr{IP: a.IP, Port: a.Port})
		_, _ = io.Copy(io.Discard, c)
	}()
	observed := make(chan []byte, 40)
	go func() {
		buf := make([]byte, socksudp.MaxPacketSize+1)
		for {
			n, addr, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			observed <- append([]byte(nil), buf[:n]...)
			_, _ = relay.WriteToUDP(buf[:n], addr)
		}
	}()
	u, _ := url.Parse("socks5://user:password@" + upstream.Addr().String())
	spec, err := pool.NewDirectSocksSpec(pool.DirectSocksOptions{ID: "exit", URL: u})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pool.NewWithSpecs([]pool.Spec{spec}, nil, pool.Options{MaxConcurrentConns: 1, IPCheckURL: ""})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	guard, _ := netguard.New(nil, nil)
	server := NewSOCKS5(Deps{Pool: p, Guard: guard, Password: "pw", RequirePolicy: true, IdleTimeout: 200 * time.Millisecond})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	handled := make(chan struct{})
	go func() {
		c, err := listener.Accept()
		if err == nil {
			server.handle(ctx, c)
		}
		close(handled)
	}()
	clientUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = client.Write([]byte{5, 1, 2})
	var two [2]byte
	if _, err := io.ReadFull(client, two[:]); err != nil {
		t.Fatal(err)
	}
	user := "slot=exit"
	auth := append([]byte{1, byte(len(user))}, user...)
	auth = append(auth, 2, 'p', 'w')
	_, _ = client.Write(auth)
	if _, err := io.ReadFull(client, two[:]); err != nil || two[1] != 0 {
		t.Fatalf("auth: %x %v", two, err)
	}
	sourceAddress := clientUDP.LocalAddr().String()
	if shutdown == "wildcard-source" {
		sourceAddress = "0.0.0.0:0"
	}
	request, _ := socksudp.AppendAddress([]byte{5, 3, 0}, sourceAddress)
	_, _ = client.Write(request)
	var header [3]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || header[1] != 0 {
		t.Fatalf("associate: %x %v", header, err)
	}
	address, err := socksudp.ReadAddress(client)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	if p.Stats().Leased != 1 {
		t.Fatal("association did not retain lease")
	}
	frame, _ := socksudp.Encode("1.1.1.1:53", []byte("hello"))
	foreign, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if shutdown != "wildcard-source" {
		_, _ = foreign.WriteToUDP(frame, bound)
	}
	bad := append([]byte(nil), frame...)
	bad[2] = 1
	_, _ = clientUDP.WriteToUDP(bad, bound)
	private, _ := socksudp.Encode("127.0.0.1:53", []byte("private"))
	_, _ = clientUDP.WriteToUDP(private, bound)
	_, _ = clientUDP.WriteToUDP(frame, bound)
	_ = clientUDP.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 200)
	n, _, err := clientUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != string(frame) {
		t.Fatalf("echo: %x %v", buf[:n], err)
	}
	select {
	case got := <-observed:
		if string(got) != string(frame) {
			t.Fatalf("forwarded invalid packet: %x", got)
		}
	case <-ctx.Done():
		t.Fatal("no upstream packet")
	}
	if shutdown == "wildcard-source" {
		foreignFrame, _ := socksudp.Encode("1.1.1.1:53", []byte("foreign"))
		_, _ = foreign.WriteToUDP(foreignFrame, bound)
		_, _ = clientUDP.WriteToUDP(frame, bound)
		n, _, err := clientUDP.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != string(frame) {
			t.Fatalf("source port was not pinned: %v", err)
		}
		if got := <-observed; string(got) != string(frame) {
			t.Fatal("accepted a source-port rebind")
		}
	}
	for i := 2; i <= maxUDPDestinations; i++ {
		frame, _ := socksudp.Encode(fmt.Sprintf("1.1.1.%d:53", i), []byte("bounded"))
		_, _ = clientUDP.WriteToUDP(frame, bound)
		n, _, err := clientUDP.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != string(frame) {
			t.Fatalf("destination %d: %v", i, err)
		}
		if got := <-observed; string(got) != string(frame) {
			t.Fatal("unexpected upstream frame")
		}
	}
	extra, _ := socksudp.Encode("1.1.1.100:53", []byte("over-cap"))
	_, _ = clientUDP.WriteToUDP(extra, bound)
	_, _ = clientUDP.WriteToUDP(frame, bound)
	n, _, err = clientUDP.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != string(frame) {
		t.Fatalf("limit did not preserve existing destination: %v", err)
	}
	if got := <-observed; string(got) != string(frame) {
		t.Fatal("destination cap exceeded")
	}
	// The same lease stays at capacity while the authenticated TCP owner is live.
	pol, _ := policy.Parse(user)
	if extra, err := p.Acquire(ctx, pol, ""); err == nil {
		extra.Release()
		t.Fatal("association bypassed client capacity")
	}
	switch shutdown {
	case "tcp-close", "wildcard-source":
		client.Close()
	case "cancel":
		cancel()
	case "idle":
	}
	select {
	case <-handled:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not clean association")
	}
	select {
	case <-upstreamClosed:
	case <-time.After(time.Second):
		t.Fatal("upstream control leaked")
	}
	if p.Stats().Leased != 0 {
		t.Fatal("lease leaked")
	}
}
