package wgtunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/minpeter/global-egress/internal/socksdial"
	"github.com/minpeter/global-egress/internal/socksudp"
)

func TestUDPUsesSelectedNetstack(t *testing.T) {
	for _, ip := range []string{"10.77.0.1", "fd00::1"} {
		t.Run(ip, func(t *testing.T) {
			tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(ip)}, nil, 1420)
			if err != nil {
				t.Fatal(err)
			}
			defer tun.Close()
			server, err := stack.ListenUDP(&net.UDPAddr{IP: net.ParseIP(ip)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			tunnel := &Tunnel{net: stack}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			client, err := tunnel.DialContext(ctx, "udp", server.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = server.SetDeadline(time.Now().Add(time.Second))
			if _, err := client.Write([]byte("netstack-only")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			n, source, err := server.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "netstack-only" {
				t.Fatalf("read: %q %v", buf[:n], err)
			}
			if _, err := server.WriteTo(buf[:n], source); err != nil {
				t.Fatal(err)
			}
			n, err = client.Read(buf)
			if err != nil || string(buf[:n]) != "netstack-only" {
				t.Fatalf("reply: %q %v", buf[:n], err)
			}
		})
	}
}

func TestSOCKSUDPStaysInsideEntryNetstack(t *testing.T) {
	ip := netip.MustParseAddr("10.77.0.2")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	listener, err := stack.ListenTCP(&net.TCPAddr{IP: net.IP(ip.AsSlice())})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	relay, err := stack.ListenUDP(&net.UDPAddr{IP: net.IP(ip.AsSlice())})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		var greeting [3]byte
		if _, err := io.ReadFull(c, greeting[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{5, 0})
		var header [3]byte
		if _, err := io.ReadFull(c, header[:]); err != nil || header[1] != 3 {
			return
		}
		if _, err := socksudp.ReadAddress(c); err != nil {
			return
		}
		reply, _ := socksudp.AppendAddress([]byte{5, 0, 0}, relay.LocalAddr().String())
		_, _ = c.Write(reply)
		_, _ = io.Copy(io.Discard, c)
	}()
	go func() {
		var buf [1024]byte
		n, addr, err := relay.ReadFrom(buf[:])
		if err == nil {
			_, _ = relay.WriteTo(buf[:n], addr)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d := socksdial.Dialer{Base: &Tunnel{net: stack}, ProxyAddr: listener.Addr().String(), Timeout: time.Second, TrustedRelay: true}
	association, err := d.Associate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer association.Close()
	frame, _ := socksudp.Encode("unresolved.example:53", []byte("entry-only"))
	_ = association.SetDeadline(time.Now().Add(time.Second))
	if _, err := association.Write(frame); err != nil {
		t.Fatal(err)
	}
	var buf [1024]byte
	n, err := association.Read(buf[:])
	if err != nil || string(buf[:n]) != string(frame) {
		t.Fatalf("encapsulated echo: %x %v", buf[:n], err)
	}
}
