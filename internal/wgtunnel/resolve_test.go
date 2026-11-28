package wgtunnel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// A burst of dials to one relay name must not send one DNS query per dial: under
// load those in-tunnel queries timed out and took the only entry down.
func TestBurstOfDialsSharesOneLookup(t *testing.T) {
	ip := netip.MustParseAddr("10.77.0.3")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, []netip.Addr{ip}, 1420)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	var queries atomic.Int32
	dns, err := stack.ListenUDP(&net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go serveDNS(dns, ip, &queries)

	listener, err := stack.ListenTCP(&net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: 1080})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	tunnel := &Tunnel{net: stack}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const dials = 50
	var wg sync.WaitGroup
	errs := make(chan error, dials)
	for range dials {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := tunnel.DialContext(ctx, "tcp", "relay.test:1080")
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("dial: %v", err)
	}
	// One lookup asks for A and AAAA.
	if got := queries.Load(); got > 2 {
		t.Fatalf("DNS queries = %d for %d dials, want one shared lookup", got, dials)
	}
}

func serveDNS(conn net.PacketConn, answer netip.Addr, queries *atomic.Int32) {
	buf := make([]byte, 512)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		queries.Add(1)
		var parser dnsmessage.Parser
		header, err := parser.Start(buf[:n])
		if err != nil {
			continue
		}
		question, err := parser.Question()
		if err != nil {
			continue
		}
		builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true})
		_ = builder.StartQuestions()
		_ = builder.Question(question)
		_ = builder.StartAnswers()
		if question.Type == dnsmessage.TypeA {
			_ = builder.AResource(
				dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: answer.As4()},
			)
		}
		reply, err := builder.Finish()
		if err != nil {
			continue
		}
		_, _ = conn.WriteTo(reply, from)
	}
}
