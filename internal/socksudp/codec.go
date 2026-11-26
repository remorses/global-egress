// Package socksudp encodes SOCKS5 addresses and unfragmented UDP datagrams.
// It performs no name resolution and opens no sockets.
package socksudp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

// MaxPacketSize bounds a complete encapsulated packet below the IPv4 UDP limit.
const MaxPacketSize = 65507

// AppendAddress appends an RFC 1928 address, allowing port zero for ASSOCIATE.
func AppendAddress(dst []byte, address string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("socksudp: invalid address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 || host == "" {
		return nil, errors.New("socksudp: invalid address")
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			dst = append(dst, 1)
			dst = append(dst, v4...)
		} else {
			dst = append(dst, 4)
			dst = append(dst, ip.To16()...)
		}
	} else {
		if len(host) > 255 || strings.ContainsAny(host, "\x00\r\n:%") {
			return nil, errors.New("socksudp: invalid name")
		}
		dst = append(dst, 3, byte(len(host)))
		dst = append(dst, host...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(port)), nil
}

// ReadAddress consumes a SOCKS5 address without resolving domain names.
func ReadAddress(r io.Reader) (string, error) {
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return "", err
	}
	var host string
	switch typ[0] {
	case 1, 4:
		size := 4
		if typ[0] == 4 {
			size = 16
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = net.IP(buf).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		if n[0] == 0 {
			return "", errors.New("socksudp: empty name")
		}
		buf := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		host = string(buf)
		if strings.ContainsAny(host, "\x00\r\n:%") {
			return "", errors.New("socksudp: invalid name")
		}
	default:
		return "", errors.New("socksudp: unknown address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

// Encode builds an unfragmented datagram for a nonzero destination port.
func Encode(address string, payload []byte) ([]byte, error) {
	packet, err := AppendAddress([]byte{0, 0, 0}, address)
	if err != nil {
		return nil, err
	}
	if packet[len(packet)-2] == 0 && packet[len(packet)-1] == 0 {
		return nil, errors.New("socksudp: zero destination port")
	}
	if len(packet)+len(payload) > MaxPacketSize {
		return nil, errors.New("socksudp: packet too large")
	}
	return append(packet, payload...), nil
}

// Decode rejects reserved bits, fragments, truncation, and oversized packets.
// The returned payload references packet.
func Decode(packet []byte) (address string, payload []byte, err error) {
	if len(packet) < 4 || len(packet) > MaxPacketSize || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", nil, errors.New("socksudp: invalid datagram")
	}
	r := bytes.NewReader(packet[3:])
	address, err = ReadAddress(r)
	if err != nil {
		return "", nil, err
	}
	offset := len(packet) - r.Len()
	if packet[offset-2] == 0 && packet[offset-1] == 0 {
		return "", nil, errors.New("socksudp: zero destination port")
	}
	return address, packet[offset:], nil
}
