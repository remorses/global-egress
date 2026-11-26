package socksdial

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestUDPAssociationLoopback(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "echo", true: "unsupported"}[refuse], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			packet, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				c, err := listener.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				greeting := make([]byte, 3)
				if _, err := io.ReadFull(c, greeting); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				request := make([]byte, 10)
				if _, err := io.ReadFull(c, request); err != nil {
					return
				}
				if request[1] != 3 {
					return
				}
				reply := byte(0)
				if refuse {
					reply = 7
				}
				a := packet.LocalAddr().(*net.UDPAddr)
				_, _ = c.Write([]byte{5, reply, 0, 1, 127, 0, 0, 1, byte(a.Port >> 8), byte(a.Port)})
				_, _ = io.Copy(io.Discard, c)
			}()
			go func() {
				buf := make([]byte, 65536)
				n, addr, err := packet.ReadFrom(buf)
				if err == nil {
					_, _ = packet.WriteTo(buf[:n], addr)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			d := &Dialer{Base: &net.Dialer{}, ProxyAddr: listener.Addr().String(), Timeout: time.Second}
			c, err := d.Associate(ctx)
			if refuse {
				if err == nil {
					c.Close()
					t.Fatal("unsupported upstream accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			frame := []byte{0, 0, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0, 53, 'a'}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if _, err := c.Write(frame); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != string(frame) {
				t.Fatalf("echo %x: %v", buf[:n], err)
			}
			cancel()
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not close TCP owner")
			}
			c.Close()
		})
	}
}

func TestUDPRelayRedirectValidation(t *testing.T) {
	d := &Dialer{}
	peer := &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 1080}
	for _, address := range []string{"127.0.0.1:53", "10.0.0.1:53", "[::1]:53", "169.254.169.254:80", "relay.example:53", "0.0.0.0:0", "224.0.0.1:53"} {
		if _, err := d.udpRelay(address, peer); err == nil {
			t.Fatalf("accepted unsafe redirect %s", address)
		}
	}
	for _, address := range []string{"0.0.0.0:5555", "203.0.113.9:5555", "203.0.113.10:5555"} {
		if _, err := d.udpRelay(address, peer); err != nil {
			t.Fatalf("rejected valid relay: %v", err)
		}
	}
	d.TrustedRelay = true
	if _, err := d.udpRelay("10.0.0.2:5555", peer); err != nil {
		t.Fatal(err)
	}
}
