---
title: Live proxy validation
description: Redacted evidence from an isolated Mullvad SOCKS capability check on the main Mac.
---

# Live proxy validation

The first userspace probes, using old downloaded configs, got no handshake
reply. That did not identify the cause. A later approved registration created
one new device. The reviewed frontend then reached two selected SOCKS exits.
Those later results are in the live frontend section. They do not rewrite the
earlier no-reply measurement.

Checked on 2026-11-26 on `macbook-48GB` (`macbook-48GB.local`, Mac17,9, arm64).
The Mullvad app stayed **Disconnected**. The default route stayed on `en0`.
The `utun` count stayed 11. No host route, VPN app, launchd job, or VM was changed.
No provider hook was run. Nothing was committed or pushed.

## Credential locations

These paths are locations only. Values were not printed.

| Path | Access | Notes |
|---|---|---|
| `/Users/morse/Downloads/mullvad_wireguard_macos_it_mil/` | user-readable, mode `0664` | Five `.conf` files, dated 2025-02-06. No `PostUp` hooks. |
| `/Users/morse/Downloads/mullvad_wireguard_macos_it_mil.zip` | user-readable | Same bundle, dated 2025-02-06. |
| `/Users/morse/Downloads/mullvad_wireguard_macos_us_qas/` | user-readable, mode `0664` | Seven `.conf` files, dated 2025-01-23. No hooks. |
| `/Users/morse/Downloads/mullvad_wireguard_macos_us_qas.zip` | user-readable | Same bundle, dated 2025-01-23. |
| `/Users/morse/Downloads/wireguard-export/` | user-readable | Older export, zip timestamp 1979-11-30. Not used. |
| `/etc/mullvad-vpn/device.json` | root `0600`, not readable | Current daemon device file, 528 bytes. |
| `/etc/mullvad-vpn/account-history.json` | root `0600`, not readable | 16 bytes. Not read. |
| `/etc/mullvad-vpn/settings.json` | world-readable | Relay constraints only. No private key. |
| `/Users/morse/Library/Application Support/Mullvad VPN/gui_settings.json` | user-readable | GUI settings, not a tunnel key. |

No `config.local.toml` or `.secrets/` directory exists in this checkout.
`sudo -n` is not available. The Keychain has no sudo item for this Mac's
hostname, so the root device file was not opened.

## What was run

Scratch probe: `/private/var/folders/8w/wvmrpgms5hngywvs8s99xnmm0000gn/T/opencode/global-egress-udp-probe/`

Redacted result: `result.json` in that directory.

The probe opened a userspace `wireguard-go` netstack. It did not use `wg-quick`.
It read the config files in place. It did not copy keys into arguments or the report.
It used the public relay list only to confirm the peer key and entry address.
It did not scan the catalog. It did not start IP checks.

Entries attempted, one at a time:

| Entry | Result |
|---|---|
| `it-mil-wg-001` | Live relay record exists. File peer key matches that record. File entry address matches that record. Port 51820. Measured `tx=592` `rx=0`. No handshake timestamp. |
| `us-qas-wg-101` | Different private key from the Milan file. Live relay record exists. File peer key matches that record. Measured send with `rx=0`. No handshake timestamp. |

`10.64.0.1:1080` was unreachable from the host before and after the probe.
That is expected while the app is disconnected, and it shows the probe did not
install a route to the internal proxy.

`/private/var/log/mullvad-vpn/wireguard.log` contains a completed handshake
record dated 2026-11-23, then a tunnel stop. That is historical only. It does
not measure today's UDP path, and it does not show whether the daemon device
key works today.

## Measured

- Both readable config bundles contain a private key. Their peer public keys
  match the public relay list fetched on 2026-11-26. The Milan file's entry
  address also matches that list.
- `it-mil-wg-001` sent handshake packets (`tx=592`) and received none (`rx=0`)
  during a 20 second wait. `us-qas-wg-101` also received none. No handshake
  timestamp was set. This proves no reply in that wait. It does not prove the
  private keys are rejected, revoked, or invalid.
- `/etc/mullvad-vpn/device.json` exists, is mode `0600`, and was not readable.
  Its key validity is unknown.
- Host routing and the Mullvad app connection were not changed.
- No selected-exit claim was made from the entry tunnel's own address.
- At the start of this check, the public SOCKS server accepted only CONNECT.
  `socksdial` still accepts only TCP. During the check, another session started
  editing `wgtunnel` and `socks5.go`. Those edits were not reviewed or executed.

## Unknown

- Whether the downloaded private keys are still valid.
- Whether UDP to the selected relays is reachable today. A missing reply is also
  what a dropped return path or a silent relay looks like.
- Whether the unread daemon device key is valid, and whether it would reach a
  relay on today's path.
- The 2026-11-23 log line does not resolve key validity or today's UDP path.

## Approved device

One `POST accounts/v1/devices` returned HTTP 201. No second POST. No device was
deleted or rotated. The device remains.

| Field | Value |
|---|---|
| Name | quiet dingo |
| ID | `0d26ad56-f931-45ee-bdf9-646c12e0447d` |
| Slots after create | 4 of 5 |
| Other names | huge turkey, pure robin, pretty owl |

The account number, token, and keys are not in this file. The local config is
mode `0600` under the scratch `device/catalog/` directory.

## Live frontend

Measured on 2026-11-26 through a fresh `global-egress` build. One entry,
`it-mil-wg-001`. Control API reported `count: 1` and `up: true` for that entry.
`ip_check_url` was empty. Relay refresh was `0s`. `dial_attempts` was 1.
Listeners were `127.0.0.1` only. Default route stayed on `en0`. `utun` count
stayed 11. The Mullvad app stayed disconnected. The process exited when its
stdin pipe closed.

TCP CONNECT to `ipv4.am.i.mullvad.net` through the local SOCKS frontend:

| Requested slot | Country | City | Reported hostname | IP hash | Mullvad exit |
|---|---|---|---|---|---|
| `se-sto-wg-socks5-001` | Sweden | Stockholm | `se-sto-wg-socks5-001` | `8b926308fbe9` | true |
| `jp-tyo-wg-socks5-001` | Japan | Tokyo | `jp-tyo-wg-socks5-001` | `4db49e85fd5e` | true |

The hostnames match the requested slots. The hashes differ. Neither result is
Milan, the entry city. This is selected-exit evidence, not an entry-IP fallback.

UDP ASSOCIATE through the same frontend and the same two slots returned reply
`0`. Each association then received a 71-byte DNS response for `example.com`
from `1.1.1.1:53`. The first STUN parse used a different address family from the
IPv4 check. That hash difference is not a location result. The same-family
comparison is in the UDP exit identity section. The client did not switch to an
entry dial after associate.

A TCP CONNECT to `10.1.2.3:9` was refused with reply `1`.

## UDP exit identity

The earlier hash difference was address family. It was not a different city, and
it was not an unproven NAT claim.

Mullvad's SOCKS guide, updated 2026-07-30, says each proxy has one IPv4 exit and
one IPv6 exit. Those addresses differ from the WireGuard ingress (`ipv4_addr_in`)
and from the address a plain WireGuard tunnel is assigned. The connected server's
proxy is `10.64.0.1:1080`. A proxy reached from another server is in
`10.124.0.0` through `10.124.1.255`, or the `socks_name` hostname on port 1080.
The guide does not mention UDP ASSOCIATE. Source:
https://mullvad.net/en/help/socks5-proxy/

Labelled userspace control, same device, same entry `it-mil-wg-001`, no second
registration. TCP and UDP used the same `socks_name`. They were sibling
connections. SOCKS cannot carry CONNECT and ASSOCIATE on one TCP socket.

| Slot | TCP v4 | TCP v6 | UDP STUN v4 | UDP STUN v6 | Hostname |
|---|---|---|---|---|---|
| `se-sto-wg-socks5-001` | `185.195.233.141` | `2a03:1b20:4:f011::999d` | same | same | `se-sto-wg-socks5-001` |
| `jp-tyo-wg-socks5-001` | `138.199.21.240` | `2a02:6ea0:d31c::a15d` | same | same | `jp-tyo-wg-socks5-001` |

The v4 STUN target was the literal `74.125.250.129:19302`. The v6 STUN target was
`stun.l.google.com:19302`. Both checks used `am.i.mullvad.net`. Both hostnames
match the requested slot. Neither public address is the entry address
`178.249.211.71` (`it-mil-wg-001`, Milan).

RIPE whois: Stockholm addresses are `NET-31173` in SE. Tokyo addresses are
`CDNEXT-TYO` and `TYO-CDN77-IPv6-1` in JP. The entry address is `CDNEXT_MIL` in
IT. PTR exists for `138.199.21.240` (`datapacket.com`) and
`2a02:6ea0:d31c::a15d` (`unn-tyo.cdn77.com`). Stockholm had no PTR.

Published ingress, which is not the exit address:

| Relay | `ipv4_addr_in` | `ipv6_addr_in` |
|---|---|---|
| `se-sto-wg-001` | `185.195.233.76` | `2a03:1b20:4:f011::999f` |
| `jp-tyo-wg-001` | `138.199.21.239` | `2a02:6ea0:d31c::a15f` |
| `it-mil-wg-001` | `178.249.211.66` | `2a02:6ea0:d509:1::a09f` |

UDP ASSOCIATE reply was `0` for both slots. `BND.ADDR` was a provider multihop
address, not `10.64.0.1`, and it equalled the TCP transport peer.

| Slot | BND class | Relay address | Port |
|---|---|---|---|
| `se-sto-wg-socks5-001` | `10.124.0.0/23` | `10.124.1.184` | 60547 |
| `jp-tyo-wg-socks5-001` | `10.124.0.0/23` | `10.124.1.218` | 60310 |

Those `10.124` addresses are provider relay addresses. They are not the account
tunnel address.

The reviewed frontend, same two slots, returned the same four public addresses.
Its client-visible `BND.ADDR` was loopback. The frontend does not expose the
upstream relay address. Control API still reported one entry, `it-mil-wg-001`,
`up: true`. Route stayed on `en0`. `utun` count stayed 11. The app stayed
disconnected.

Verdict for these two slots: the UDP source is the selected proxy's own IPv4
exit and its own IPv6 exit. It is not the Milan entry. It is not a wrong city.

## Outage

Loopback only. One disposable process. No host firewall. No route change.
`utun` count stayed 11. Interface stayed `en0`.

| Check | Result |
|---|---|
| Upstream ASSOCIATE refusal | Client reply `7`. A loopback canary received no datagram. |
| Owner stdin close | Process exited. The listen port closed. |
| Process kill | The client read failed. The listen port closed after the process exited. |
| Entry test peer | A local UDP process received the handshake and did not answer. CONNECT to `1.1.1.1:443` returned reply `4`. The process had no socket to `1.1.1.1`. |

The refusal process had one public TCP socket, port 443, to `45.83.223.193`.
That address is `api.mullvad.net`, the relay-list fetch. It was not the refused
UDP destination.

The live provider accepted ASSOCIATE, so this run did not observe a live
provider refusal. The refusal row is the disposable process, not Mullvad.

## Readiness

| Area | Verdict |
|---|---|
| Local frontend | Proven for TCP CONNECT, UDP ASSOCIATE, DNS, two selected exits, and private TCP refusal. |
| Provider UDP selected exit | Proven for `se-sto-wg-socks5-001` and `jp-tyo-wg-socks5-001` on this entry. Not a claim about every relay. |
| Outage | Proven on the disposable process for refusal, dead entry, stdin close, and kill. Live provider refusal was not available. |
| Hosted VM | Not tested. No mint, no VM, no fleet change. |

## Still unproven

- A live Mullvad UDP ASSOCIATE refusal. The provider accepted the command.
- Any hosted VM path.
- Any claim about the old downloaded keys. Their no-reply result stands, and it
  still does not prove those keys are invalid.

## Source boundaries still relevant

These were true of upstream `bbe17416c1a11561801a5dcef5416b5f03412893` and of
this tree at the start of the check:

- `internal/proxy/socks5.go` rejected every command except CONNECT with reply `0x07`.
- `internal/socksdial/socksdial.go` rejects `udp`.
- `internal/wgtunnel/wgtunnel.go` originally rejected `udp` even though
  `netstack.DialContext` can dial it. A later edit in this working tree added
  `udp` to that switch. That edit is not a completed UDP implementation.
- `internal/pool/spec.go` still describes `Dialer` as a TCP dialer.
- Mullvad's SOCKS guide, as read at the start of the check, shows TCP examples.
  A later read of the same guide documents one IPv4 and one IPv6 proxy exit, and
  the `10.124.0.0/23` multihop range. It still does not document UDP ASSOCIATE.

## Go review, 2026-11-26

Reviewed the uncommitted UDP diff. No provider contact. No Go files were edited.

Measured: `go test -count=1` and `go test -race -count=1` passed for
`internal/socksudp`, `internal/socksdial`, `internal/proxy`, `internal/wgtunnel`,
and `cmd/global-egress`. Those runs use loopback and in-process fakes. They do
not prove live Mullvad TCP, UDP, DNS, or distinct exits.

Source-traced, not executed against Mullvad: a failed relay `Associate` returns
SOCKS reply `0x07` and does not dial the destination through the entry. WireGuard
UDP stays on the selected slot's netstack. The later loopback run observed reply
`7` and no canary datagram. That is process evidence, not a live provider refusal.

Observed, not root-caused, and not edited: an owned `mode = "wireguard"` config
with no entries was rejected with the relay-socks entries error. The outage
checks then used `relay-socks` and one explicit dead entry. The frontend returns
its own loopback `BND.ADDR`. It does not return the upstream relay address.

## Next check

Do not delete or rotate `quiet dingo` without a separate approval. Do not treat
a future UDP refusal as permission to send the datagram through the entry.
