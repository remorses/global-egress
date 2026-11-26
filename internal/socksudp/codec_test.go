package socksudp

import (
	"bytes"
	"testing"
)

func TestDatagramCodec(t *testing.T) {
	for _, address := range []string{"1.2.3.4:53", "[2001:db8::1]:443", "example.com:53"} {
		packet, err := Encode(address, []byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		got, payload, err := Decode(packet)
		if err != nil || got != address || !bytes.Equal(payload, []byte("payload")) {
			t.Fatalf("roundtrip %s: %s %q %v", address, got, payload, err)
		}
		for n := 0; n < len(packet)-len("payload"); n++ {
			if _, _, err := Decode(packet[:n]); err == nil {
				t.Fatalf("accepted truncation %d", n)
			}
		}
		packet[2] = 1
		if _, _, err := Decode(packet); err == nil {
			t.Fatal("accepted fragment")
		}
		packet[2], packet[0] = 0, 1
		if _, _, err := Decode(packet); err == nil {
			t.Fatal("accepted reserved bits")
		}
	}
	if _, err := Encode("example.com:0", nil); err == nil {
		t.Fatal("accepted zero port")
	}
	if _, err := Encode("example.com:53", make([]byte, MaxPacketSize)); err == nil {
		t.Fatal("accepted oversized packet")
	}
}
