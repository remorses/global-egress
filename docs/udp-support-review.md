---
title: SOCKS5 UDP support review
description: Source review, local UDP implementation checks, connection limits, and remaining provider validation for the socks5-udp branch.
---

# SOCKS5 UDP support review

UDP support is implemented in this uncommitted fork across the public SOCKS server,
the provider SOCKS client, and the WireGuard transport. Live Mullvad support is not verified.

Reviewed upstream `bbe17416c1a11561801a5dcef5416b5f03412893` on 2026-11-26.
The fork is `remorses/global-egress`. The local branch is `socks5-udp`, based on `upstream/main`.
Local tests, race checks, vet, and the native CLI ran after the user authorized execution.
No provider credentials were accessed. No live VPN connection was attempted.
Nothing was deployed, committed, or pushed.

## Fit for the phone fleet

The default relay-SOCKS design matches the requested TCP egress use case.
Many exit relays share a small, explicitly configured set of WireGuard entry tunnels.
An exit catalog containing 500 relays does not create 500 VPN tunnels.

One account's WireGuard bundle can supply the entry tunnels. The software does not purchase
an account per exit or require 500 registered device keys.
However, a device allowance is not permission to resell VPN-backed phone access.
Mullvad's terms allow up to five devices and prohibit services where VPN is a significant part.
Provider permission and a live account test are still required before production use.

### What opens connections

These are source-derived limits, not a measured load test:

| Operation | Source behavior |
|---|---|
| Load the relay list | Creates catalog records, not tunnels or proxy connections to every relay. |
| Default entry selection | Chooses two entries, opened lazily. The non-Docker example names three. |
| Serve a TCP connection | Opens a SOCKS connection to its selected exit through an entry tunnel. |
| Concurrent requests for one entry | Wait on one in-flight entry opening, rather than each opening a tunnel. |
| Default client limit | At most 256 acquired client leases globally, with 8 per exit. Excess work is refused. |
| Default active-tunnel ceiling | 25, but relay mode can open only its configured entry set. |
| New-tunnel rate ceiling | 120 attempts per 10 minutes by default. This is configurable, not a recommendation. |
| Background IP inventory | Every 30 seconds, selects up to two stale or unknown exits, including unused ones. |
| IP-check concurrency | At most four checks at once by default, separate from client lease limits. |
| Explicit `probe` | A separate bulk inventory operation. Do not run it across the full fleet catalog for this use. |

The background inventory is unnecessary for a handful of pinned phones.
It can contact the whole catalog over time even when no phone uses those exits.
Disable automatic IP checks initially and measure only assigned exits deliberately.
Disabling checks also means `uniq=` and `not=` cannot supply fresh-IP guarantees.

`preopen = 0` does not mean an idle service never opens tunnels.
With IP checks enabled, the first maintenance tick can open entries for its measurements.
Also, any positive `preopen` in relay mode warms every configured entry, not only that many entries.

Client lease limits do not cap every accepted TCP connection or unauthenticated handshake.
Do not expose this service to the internet. Keep listeners and the control API on loopback.
WireGuard entries also send 25-second keepalives while open.

The code supporting these findings is `config.Default`, `runServe`, `resolveEntries`,
`ensureEntryOpen`, `warmupEntries`, `maybeCheckIP`, and `housekeep`.

### Proposed restrained configuration

Choose one explicit nearby entry first, or two if entry failover is needed.
Set the active-tunnel ceiling to that entry count, disable automatic IP checks,
and do not run a bulk probe or the entry benchmark.
Lower the tunnel-opening budget for a trial, without setting it to zero, which means unlimited.

Keep a finite global connection limit. The default eight connections per exit can be too low
for a whole iPhone, especially when long-lived connections count against it.
Measure app behavior before choosing a per-phone allowance. Do not confuse TCP sockets with VPN devices.

One local SOCKS endpoint can serve all phones. Each phone's proxy username selects its assigned exact `slot=`.
The HTTP endpoint uses the same policy for clients that speak HTTP proxy.
Separate listener ports per phone are not required.
Different slots need measured public-IP checks before promising different addresses.

VPhone still needs per-phone proxy policy assignment. Its current fleet-wide proxy option is
applied only when cloning a phone, so changing one global option does not migrate existing phones.
Keep the local password nonempty and enforce both authentication and explicit policy.
The proxy username belongs to the operator, not the guest app or tenant.

## Local execution evidence

On 2026-11-26, with Go 1.26.9 on darwin/arm64:

- `go test ./...` passed 12 packages and failed `internal/catalog`.
- `go test -race ./internal/pool ./internal/proxy ./internal/socksdial ./internal/wgtunnel ./internal/config ./cmd/global-egress` passed all six packages.
- `go vet ./...` passed.
- `go run ./cmd/global-egress version` ran and printed `dev`.

The existing `TestLoadDirRejectsDuplicateIDs` writes `relay.conf` and `relay.CONF`.
On this case-insensitive filesystem, the second name overwrites the first.
A separate filesystem check confirmed that only one directory entry exists.
The test expects two files, so it fails here. It dates to upstream's initial commit `4fdaf72`.
The test and production code were not changed or skipped.

These checks prove local compilation and the existing test coverage, not live Mullvad throughput,
account acceptance, a full production macOS service, or provider UDP support.

## Findings

### High: simultaneous new sticky sessions can choose different exits

`internal/pool/pool.go` reserves a pending session count, but does not reserve its chosen slot.
Two first requests with the same session name can pass `pick` before either binds the session.
Each request can choose a different eligible slot. Both can complete and call `bindSession`.
The last completion determines the stored session, but the two live requests retain different exits.

The relevant path is `pick` at lines 664-677, `reserveSessionLocked` at 1278-1293,
and `Acquire` at 571-605. This is a source-traced concurrency flaw, not a reproduced failure.
Before depending on phone affinity, add a channel-synchronized regression and reserve one pending slot per session.
An explicit phone `slot=` policy avoids this particular selection ambiguity.

### Upstream gap now addressed: UDP across three boundaries

The upstream revision accepted only CONNECT in the public proxy and provider client,
and rejected UDP in the WireGuard wrapper. The working tree now supports UDP associations,
shared datagram codecs, selected-exit transport, bounded cleanup, and owner-stdin service lifetime.

The pool lease now exposes SOCKS association setup without losing the selected entry.
Real loopback and userspace-netstack race tests cover these paths.

### Fixed after Grok review: UDP refusal must not disable TCP

The initial UDP implementation treated a protocol refusal as a general slot failure.
A real loopback regression reproduced a refused UDP request disabling the same slot's next TCP request.
The UDP path now leaves TCP health unchanged when the provider returns a protocol refusal.
The regression passes under the race detector and proves TCP payload delivery afterward.
Transport failures still use the existing shared-entry health policy.

Grok also identified ambiguous relay-address documentation.
The README now distinguishes trusted provider-internal `BND.ADDR` inside WireGuard
from external SOCKS relay redirects and their host-originated transport.

### Medium: temporary sessions are not durable phone assignments

`pick` removes an unusable session binding and chooses again.
Session mappings expire and are initialized in memory on startup.
Use persisted exact-slot phone assignments when a failed exit must mean no internet.
Keep the same slot for TCP and UDP. Do not rotate for each datagram.

### Medium: a shared password is not tenant isolation

`internal/proxy/proxy.go` explicitly treats the username as arbitrary selection policy.
Any holder of the shared password can choose another session or slot.
Keep this an internal operator service. Do not hand its password or control API to customers.

### Remaining uncertainty: provider UDP capability

Local SOCKS5 UDP support cannot make a TCP-only upstream relay carry UDP.
The reviewed provider documentation establishes SOCKS relay access, but does not prove
UDP ASSOCIATE and datagram return routing work on the selected relays.

Do not rely on a search summary as proof. Require a permitted live capability check later.
An unsupported relay must refuse the association, never fall back to the entry tunnel's public IP.
Generic WireGuard mode is a separate path and can carry UDP without a provider SOCKS relay.

## Implemented transport boundary

Keep the HTTP listener unchanged. Standard HTTP CONNECT does not carry UDP.
Support RFC 1928 UDP ASSOCIATE on the existing SOCKS5 listener.

One TCP control connection owns each UDP association and its selected exit.
Closing that connection, cancellation, or an idle deadline must close UDP resources and release the lease.
Bind the client UDP relay to the TCP listener's local address, not all host interfaces.

Verify client datagrams against the authenticated TCP peer and the association's permitted source port.
Bound sockets, destination flows, buffers, packet size, and association count.
Reject fragments and malformed address headers. Validate IPv4, IPv6, domains, and reply addresses.
Apply destination and port guards to every datagram destination, with no host DNS fallback.

In WireGuard mode, open UDP only inside the selected userspace tunnel.
In relay-SOCKS mode, establish the provider UDP association and its datagram transport inside the entry tunnel.
The provider relay remains the selected exit.
External SOCKS providers also need verified UDP support and safe relay-address validation.

Retain the existing remote-DNS limitation of chained proxies explicitly.
Do not resolve a destination on the host to work around it.
Do not report TCP IP measurements as proof of UDP exit identity.

## Remaining verification

The user authorized local repository execution on 2026-11-26.
The user also authorized implementation and isolated tests with existing provider credentials.
Grok reviewed the completed source and ran fresh scoped loopback tests with and without the race detector.

Local coverage includes association shutdown, foreign senders, source-port rebinding,
malformed packets, private destinations, cancellation, resource limits, readiness, and owner EOF.
The remaining sticky-session issue above is not fixed. Use explicit slots for phone identity.
The full suite still has the original catalog filesystem test failure.

A provider trial was attempted, but neither downloaded configuration received a handshake reply.
Fresh readable credentials are needed before retrying. The cause is not yet established.
Prove DNS and UDP exit addresses against an owned endpoint before connecting any phone.
Do not change host routing, touch existing VMs, or deploy as part of local development.

Provider references, checked 2026-11-26:
[Mullvad SOCKS proxy behavior](https://mullvad.net/en/help/socks5-proxy) and
[Mullvad terms](https://mullvad.net/en/help/terms-service).
