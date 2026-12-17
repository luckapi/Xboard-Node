# NW3 Node Support

The sing-box backend implements the [NW3 Core wire specification](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md).
It reuses the pinned nowhere-go wire codecs, UDP fragmentation/reassembly,
and Morph key derivation. Egress registration/chaining is not implemented.

Supported combinations:

| Carrier | TCP forwarding | UDP forwarding | Morph |
| --- | --- | --- | --- |
| TLS 1.3 | Dedicated TLS connection | Length-prefixed datagrams | Optional |
| QUIC v1 | Bidirectional streams | QUIC DATAGRAM with fragmentation | Optional |

ALPN is always `nw3`; 0-RTT is disabled. Morph defaults to enabled with
ChaCha20 and Full masking, preserving this backend's legacy wire format.
It supports all combinations of
[AES-128-CTR or ChaCha20](https://github.com/NodePassProject/Nowhere/blob/v3.6.1/docs/cipher.md)
and [Full or Core](https://github.com/NodePassProject/Nowhere/blob/v3.6.1/docs/grade.md).
Both ends must agree on these settings; there is no negotiation. Both
TCP and UDP listeners default to the node port. `network: tcp` enables TLS
only; `network: udp` enables QUIC only; `network: both` enables both.

## Local Configuration

```yaml
kernel:
  type: singbox
cert:
  cert_mode: self
standalone:
  enabled: true
  node:
    protocol: nw3
    server_port: 2077
    network: both
    network_settings:
      morph: true
      cipher: chacha
      grade: full
      udp_mode: target
    tls: 1
  users:
    - id: 1
      uuid: aaaaaaaa-1111-2222-3333-444444444444
```

Replace the example UUID with a randomly generated UUID. A user's NW3 Shared
Key is the UUID with hyphens removed and letters converted to lowercase:
the example becomes `aaaaaaaa111122223333444444444444`. The 32 ASCII text
bytes enter the protocol KDF directly, without hexadecimal decoding. Client
provisioning must use this exact key and the same Morph setting. Clients must
verify the certificate through a trusted CA or an independently verified pin;
the example self-signed certificate requires client trust/pinning setup.

## Panel Integration

The node accepts the panel's `networkSettings` object (`morph` boolean,
`cipher`: `chacha`/`aes`, `grade`: `full`/`core`). Standalone YAML uses
`network_settings`. Missing fields keep the legacy defaults. Settings changes
are applied through the existing node configuration reload and preserve the
UUID-to-user-ID mapping. See [VxxPN contract](docs-vnode.md).

Both carriers support either UDP application format. The default
`udp_mode: target` preserves fixed-target flows. Set `udp_mode: socket`
to use the [3.6.x UDP Socket Extension](https://github.com/NodePassProject/Nowhere/blob/v3.6.1/docs/udp-socket.md).
The latter sends READY before receiving addresses; each destination is
routed separately (up to 64 per association, eight queued packets each).
Do not mix UDP formats on one listener. The TCP application flow is unchanged.
The compatibility-only `nw3_version: "3.6.1"` profile from v1.0.4 defaults
to aes/core/socket and requires the authenticated Morph TCP prelude. Avoid
that field on new nodes; set the three independent options instead.

User updates atomically replace credentials. Removing a user or changing
their key closes that identity's TLS/QUIC sessions without interrupting other
users. Existing cumulative statistics are retained by the node tracker.

## Accounting and Limits

The sing-box tracker counts routed TCP payload and complete UDP payload after
reassembly. Auth frames, TLS/QUIC overhead, Morph preludes, UDP framing, and
fragment headers are excluded. UDP queue reservations include empty datagrams
and are released on consumption/flow closure. The compatibility patch limits
queued payload to 4 MiB per QUIC session, independently of reassembly limits.

The inbound admits at most 1024 connections, 256 simultaneous authentication
attempts, and 4096 business flows. QUIC connection receive windows remain at
64 KiB before authentication and may grow to 4 MiB afterward. Handshake and
flow-setup reads are bounded by five and ten seconds respectively.

By default Morph follows Core section 12: TCP receivers consume the 64-byte prelude
without requiring the newer Nowhere application's authenticated-prelude
extension. TLS/QUIC exporter authentication still authorizes every connection.
Modern client preludes are accepted, but this server does not claim to enforce
the extension's additional replay-window policy.

TCP and fixed-target UDP wait for target setup before READY, so routing uses the declared target
domain/IP rather than waiting for application payload sniffing. Domain rules
cannot discover an additional SNI/Host name hidden behind an IP-only target.

## Build and Verification

Run `make deps` before direct Go commands; `make test` includes protocol
startup/hot-update tests, TLS/QUIC with Morph enabled/disabled, multi-user
accounting, UDP fragmentation, user revocation, and resource-bound tests.
All release builds require `with_quic`; the standard Makefile includes it.

Xray 26.11.9 no longer supports the Shadowsocks `none`/`plain` cipher. Select
a supported cipher or use a compatible sing-box inbound when migrating such
an existing node.
