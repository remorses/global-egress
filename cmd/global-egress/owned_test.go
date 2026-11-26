package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minpeter/global-egress/internal/config"
)

func ownedConfigFile(t *testing.T, control string) string {
	t.Helper()
	dir := t.TempDir()
	conf := `[Interface]
PrivateKey = R0xPQkFMLUVHUkVTUy1URVNULUtFWS1OT1QtUkVBTCE=
Address = 10.64.0.2/32
DNS = 10.64.0.1
[Peer]
PublicKey = ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=
Endpoint = 198.51.100.2:51820
`
	catalog := filepath.Join(dir, "entry.conf")
	if err := os.WriteFile(catalog, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`
mode = "wireguard"
state_dir = %q
[listen]
socks5 = "127.0.0.1:0"
http = ""
control = %q
[access]
password = "local-test-password"
require_auth = true
require_policy = true
control_token = "local-test-token"
[pool]
max_active = 1
max_concurrent_conns = 4
new_tunnels_per_window = 2
new_tunnel_window = "10m"
ip_check_url = ""
[[providers]]
type = "mullvad"
enabled = true
id = "mullvad"
[providers.catalog]
path = %q
[providers.relays]
url = "https://invalid.example/"
cache = "relays.json"
refresh = "0s"
[providers.entries]
slots = ["entry"]
auto = 0
`, dir, control, dir)
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOwnedModeRejectsDirectFallback(t *testing.T) {
	err := runServeIO(context.Background(), []string{"-owner-stdin", "-direct-fallback"}, bytes.NewReader(nil), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("error = %v, want hosted fail-closed rejection", err)
	}
}

func TestOwnedServeEOFAndReadiness(t *testing.T) {
	path := ownedConfigFile(t, "127.0.0.1:0")
	owner, writer := io.Pipe()
	defer owner.Close()
	defer writer.Close()
	readyReader, readyWriter := io.Pipe()
	defer readyReader.Close()
	defer readyWriter.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer readyWriter.Close()
		done <- runServeIO(ctx, []string{"-config", path, "-owner-stdin", "-ready-stdout", "-expected-socks5", "127.0.0.1:0"}, owner, readyWriter)
	}()
	marker := make([]byte, len("global-egress-ready\n"))
	if _, err := io.ReadFull(readyReader, marker); err != nil {
		t.Fatalf("ready read: %v; serve: %v", err, <-done)
	}
	if string(marker) != "global-egress-ready\n" {
		t.Fatalf("unexpected ready: %q", marker)
	}
	writer.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("EOF did not shut service down")
	}
	remaining, err := io.ReadAll(readyReader)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("extra stdout after readiness: %q %v", remaining, err)
	}
}

func TestOwnedServeRejectsBindConflictWithoutReady(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	path := ownedConfigFile(t, occupied.Addr().String())
	owner, writer := io.Pipe()
	defer owner.Close()
	defer writer.Close()
	var output bytes.Buffer
	err = runServeIO(context.Background(), []string{"-config", path, "-owner-stdin", "-ready-stdout", "-expected-socks5", "127.0.0.1:0"}, owner, &output)
	if err == nil || !strings.Contains(err.Error(), "listen control") {
		t.Fatalf("want bind conflict, got %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("false readiness: %q", output.String())
	}
}

func TestOwnedServeRequiresExpectedEndpoint(t *testing.T) {
	for _, expected := range []string{"", "127.0.0.1:12345"} {
		var output bytes.Buffer
		args := []string{"-config", ownedConfigFile(t, ""), "-owner-stdin"}
		if expected != "" {
			args = append(args, "-expected-socks5", expected)
		}
		if err := runServeIO(context.Background(), args, strings.NewReader(""), &output); err == nil {
			t.Fatal("accepted missing or different expected endpoint")
		}
		if output.Len() != 0 {
			t.Fatal("false ready")
		}
	}
}

func TestOwnedSafetyConstraints(t *testing.T) {
	cfg, err := config.Load(ownedConfigFile(t, "127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*config.Config){
		"public socks":        func(c *config.Config) { c.Listen.SOCKS5 = "0.0.0.0:1080" },
		"public http":         func(c *config.Config) { c.Listen.HTTP = "[::]:3128" },
		"public control":      func(c *config.Config) { c.Listen.Control = "192.0.2.1:8080" },
		"hostname":            func(c *config.Config) { c.Listen.SOCKS5 = "localhost:1080" },
		"no password":         func(c *config.Config) { c.Access.Password = "" },
		"no auth":             func(c *config.Config) { c.Access.RequireAuth = false },
		"no policy":           func(c *config.Config) { c.Access.RequirePolicy = false },
		"no token":            func(c *config.Config) { c.Access.ControlToken = "" },
		"unlimited tunnels":   func(c *config.Config) { c.Pool.MaxActive = 0 },
		"too many tunnels":    func(c *config.Config) { c.Pool.MaxActive = 3 },
		"unlimited clients":   func(c *config.Config) { c.Pool.MaxConcurrentConns = 0 },
		"unlimited openings":  func(c *config.Config) { c.Pool.NewTunnelsPerWindow = 0 },
		"no opening window":   func(c *config.Config) { c.Pool.NewTunnelWindow = 0 },
		"sweeping":            func(c *config.Config) { c.Pool.IPCheckURL = "https://invalid.example/" },
		"auto entries":        func(c *config.Config) { c.Mode = config.ModeRelaySocks; c.Entries.Auto = 2 },
		"no explicit entries": func(c *config.Config) { c.Mode = config.ModeRelaySocks; c.Entries.Slots = nil; c.Entries.Auto = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			change(&bad)
			if err := validateOwnedConfig(bad, bad.Listen.SOCKS5); err == nil {
				t.Fatal("unsafe owned config accepted")
			}
		})
	}
}

func TestOwnedRejectsExcessWireGuardEntries(t *testing.T) {
	path := ownedConfigFile(t, "")
	dir := filepath.Dir(path)
	conf, err := os.ReadFile(filepath.Join(dir, "entry.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"entry-two.conf", "entry-three.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), conf, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	err = runServeIO(context.Background(), []string{"-config", path, "-owner-stdin", "-ready-stdout", "-expected-socks5", "127.0.0.1:0"}, strings.NewReader(""), &output)
	if err == nil || !strings.Contains(err.Error(), "one or two WireGuard entries") {
		t.Fatalf("excess entries accepted: %v", err)
	}
	if output.Len() != 0 {
		t.Fatal("false readiness for excess entries")
	}
}
