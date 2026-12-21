# tsubasa outbound

Adds a `type: tsubasa` outbound to the vendored mihomo core
(`core/Clash.Meta/adapter/outbound/tsubasa.go`), using
[tsubasa](https://github.com/AFK-in-RL/tsubasa) `v1.301.1`
(FEC packet-loss recovery, multipath, handshake camouflage) the same
way the official yamabiko client does.

## Node config

```yaml
proxies:
  - name: tsubasa-test
    type: tsubasa
    server: your-server.example.com  # exit address
    port: 15300                      # UDP port; for transport: tcp, the -tcp-listen port
    password: "..."
    udp: true
    fec: true                        # optional, forward error correction
    paths: 2                         # optional, multipath sockets (UDP wire only)
    # transport: udp                 # udp (default) | faketcp | auto | tcp
    # tcp-sni: example.com           # TLS SNI for transport: tcp
    # tcp-insecure: false            # requires tcp-sni
    # obfs: true                     # must match server setting
    # look: quic                     # quic (UDP) | tls (faketcp/tcp) + look-name
    # tun-addr: 10.211.76.2/24       # packet fallback inner addr (IPv4 or IPv4,IPv6; default 10.9.0.2)
    # dns: 1.1.1.1                   # packet fallback IPv4 DNS resolver (default 1.1.1.1)
rules:
  - MATCH,tsubasa-test
```

No UI editor form yet; add the node via YAML profile or subscription.

## Server requirement

Run the tsubasa exit on your server:

```sh
TSUBASA_PASSWORD="..." tsubasa-tun -mode server -listen :15300 -tun-addr 10.9.0.1/24 -gateway -streams -fec
```

(needs root/TUN on the exit; omit `-fec` if disabled on the client, and
set the same password via `TSUBASA_PASSWORD` or peers config). `-streams`
enables per-connection reliable streams: TCP targets are dialed at the
exit (hostnames resolved there) and UDP uses datagram flows. Without
`-streams`, traffic is carried as raw IP packets through a userspace
netstack (using `tun-addr` and `dns`).

If clients use `transport: tcp`, the exit also needs
`-tcp-listen :443` (or another port), the node's `port` must point
at it, and `tun-addr` must match the server's tunnel subnet.

## Transport options

- `udp` (default): native UDP wire; supports `fec`, `paths`
  multipath, and streams/datagrams when the server offers them.
- `faketcp` / `auto`: supported on Linux and Windows only with an IPv4
  server address. They bypass `interface-name`, `routing-mark`, and
  global socket hooks/defaults, so configs combining them with those
  routing constraints are rejected. On `auto`, if the initial UDP
  handshake does not complete within 10s, the client falls back to
  `faketcp`.
- `tcp`: IP packets over a TCP/TLS connection via netstack. Works
  where UDP is blocked, but TCP-over-TCP can degrade badly on lossy
  paths; streams are not used on this wire. Supports `dialer-proxy`
  (rejected on `udp`/`faketcp`/`auto`) and `look: tls`, and rejects
  UDP-only options (`fec`, `obfs`, `obfs-prefix`, `cc`, `paths > 1`,
  `mtu`, `window`, `policy`, `calibrate`, `keepalive`, `look: quic`).

## Build tags & license note

- Build with `-tags no_tsubasa` (enabled by default in Bettbox lite
  builds via `setup.dart`) to exclude the adapter, its netstack
  originator, and the `tsubasa` / `sagernet/gvisor` dependencies.
- Password key derivation (Argon2id) uses ~64 MiB lazily on first
  use.
- Requires Go >= 1.27.3 to build (tsubasa module requirement).
- `tsubasa` and `core/Clash.Meta/component/tsubasanetstack/` (from
  yamabiko's `internal/netstack`) are under the PolyForm
  Noncommercial License 1.0.0. Bettbox/mihomo are GPL-3.0. Keep
  builds containing this adapter for personal noncommercial use or
  build with `-tags no_tsubasa`.
