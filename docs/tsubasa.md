# tsubasa outbound

Adds a `type: tsubasa` outbound to the vendored mihomo core
(`core/Clash.Meta/adapter/outbound/tsubasa.go`), using the
[tsubasa](https://github.com/AFK-in-RL/tsubasa) UDP tunnel protocol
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
    # obfs: true                     # must match server setting
    # look: quic                     # + look-name, must match server setting
rules:
  - MATCH,tsubasa-test
```

No UI editor form yet; add the node via YAML profile or subscription.

## Server requirement

Run the tsubasa exit on your server:

```sh
tsubasa-tun -gateway -streams
```

(needs root/TUN on the exit). `-streams` enables per-connection
reliable streams: TCP targets are dialed at the exit (hostnames
resolved there) and UDP uses datagram flows. Without `-streams`,
traffic is carried as raw IP packets through a userspace netstack.

If clients use `transport: tcp`, the exit also needs
`-tcp-listen :443` (or another port) and the node's `port` must point
at it.

## Transport options

- `udp` (default): native UDP wire; supports `fec`, `paths`
  multipath, and streams/datagrams when the server offers them.
- `faketcp` / `auto`: UDP blocked on the path; fake-TCP or automatic
  fallback.
- `tcp`: IP packets over a TCP/TLS connection via netstack. Works
  where UDP is blocked, but TCP-over-TCP can degrade badly on lossy
  paths; streams are not used on this wire.

## Limitations

- Inner tunnel addresses are fixed at 10.9.0.2/24 with DNS resolver
  1.1.1.1 (yamabiko socks-mode defaults); not configurable yet.
- IPv6 targets only work via the streams path.
- Password key derivation (Argon2id) uses ~64 MiB by design; on
  Android this may need the separate-process derivation yamabiko
  uses. Android build is untested.
- Requires Go >= 1.27.3 to build (tsubasa module requirement); CI
  must provide that toolchain.

## License note

tsubasa and the copied netstack code
(`core/Clash.Meta/component/tsubasanetstack/`, from yamabiko's
`internal/netstack`) are under the PolyForm Noncommercial License
1.0.0. Bettbox/mihomo are GPL-3.0. Personal noncommercial use is
fine; publicly releasing a combined build is legally grey — keep
such a fork private or distribute patches only.
