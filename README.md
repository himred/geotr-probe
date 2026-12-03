# geotr-probe

The probe agent of [GeoTraceroute](https://geotraceroute.com). Anyone can run it with
a single `docker run`: it connects to the GeoTraceroute hub, waits for traceroute tasks
and streams their results back. The Docker image is
[himred/geotr-probe](https://hub.docker.com/r/himred/geotr-probe).

This repository holds the full source of the agent, so that you can read what runs on
your machine, rebuild the image yourself, or check that a published image was built
from this source. Code comments are in French.

## Run a probe

Register a probe on [geotraceroute.com/join](https://geotraceroute.com/join) to get a
key, then:

```
docker run -d --name geotr-probe --restart unless-stopped --network host \
    -e GEOTR_KEY=gtp_... himred/geotr-probe
```

- `--network host` gives the probe the real address of the machine, and its IPv6.
  Without it, traces start from the Docker network (one more hop, usually no IPv6).
- No capability to add: the agent uses an unprivileged ICMP socket when the host
  allows it (`net.ipv4.ping_group_range`), otherwise a raw socket through
  `CAP_NET_RAW`, which Docker grants by default and which is set on the binary
  (`setcap cap_net_raw=+p`). It runs as `nobody`.
- At startup, before connecting, the agent traces the hub. If the hub answers at the
  first hop, the network does not honor the IP TTL (Docker Desktop on Windows or macOS,
  rootless Docker or Podman, VPN or proxy in TUN mode): every trace would jump straight
  to the target, so the agent logs it and does not connect.

| variable | default | role |
|---|---|---|
| `GEOTR_KEY` or `GEOTR_KEY_FILE` | - | key of the probe (required in daemon mode) |
| `GEOTR_HUB` | `https://probes.geotraceroute.com` | address of the hub |
| `GEOTR_HUB_PUBKEY` | built in | public key of the hub (base64 Ed25519) |
| `GEOTR_WORKERS` | 2 | simultaneous traces (1 to 4) |
| `GEOTR_PACE_MS` | 5 | interval between two packets (1 to 100 ms) |
| `GEOTR_INSECURE` | - | `1` allows a plain http hub (tests only) |
| `GEOTR_ICMP` | - | `raw` forces the raw socket (diagnostics) |

Without a key, the agent runs one traceroute from the command line and prints JSON
lines: `docker run --rm --network host himred/geotr-probe www.example.com`
(options `-4`, `-6`, `-c n`).

## What the probe does, and does not do

- It opens no port. All traffic is outgoing HTTPS to the hub: a long poll
  (`GET /v1/poll`, held up to 25 s by the hub) to wait for a task, then
  `POST /v1/result/<id>` to stream the result. `GET /v1/hello`, forced in IPv4 then in
  IPv6, checks which address families work.
- The only task it knows is an ICMP traceroute towards a public address. Each task is
  signed by the hub (Ed25519). The agent refuses a task that is not signed with the
  key built into it, that is older than its expiry (30 s), that was already seen, or
  that is addressed to another probe (see `proto/`).
- It refuses any target that is not a public unicast address: private ranges
  (RFC 1918, CGNAT, link local, loopback, ULA...), documentation and multicast ranges
  are never traced (`forbidden` in `cmd/geotr-probe/trace.go`). The probe cannot be used
  to look at your local network.
- The hub stores only the sha256 of your key, never the key itself.
- The log of the agent contains neither the targets of the traces nor the address of
  the hub.

## Result format

One JSON line per event, sent as soon as the agent has it:

```
{"type":"start","target":"www.example.com","target_ip":"192.0.2.10","family":4,"method":"icmp",...}
{"type":"hop","ttl":1,"ip":"192.0.2.1","rtt_ms":0.412}
{"type":"end","ttl_max":14,"reached":true,"timeouts":[6],"sent":16,"duration_ms":135}
```

or `{"type":"error","message":...}`.

## Build

```
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t geotr-probe .
```

Or without Docker (Go 1.26):

```
CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.hubPubKey=<key> -X main.Version=<version>" ./cmd/geotr-probe
```

The public key of the GeoTraceroute hub is the default value of `HUB_PUBKEY` in the
`Dockerfile`. To run probes against your own hub, build with
`--build-arg HUB_PUBKEY=<your key>` or set `GEOTR_HUB_PUBKEY`.

## Verify an image

The build is reproducible: base images are pinned by digest, and the same source gives
the same binary, byte for byte. Compare the binary of a published image with the one
you build from the matching tag of this repository:

```
git checkout v0.1.3
docker buildx build --platform linux/amd64 --target bin --output type=local,dest=out .
docker create --platform linux/amd64 --name p himred/geotr-probe:0.1.3
docker cp p:/geotr-probe ./from-image && docker rm p
sha256sum out/geotr-probe from-image
```

Use `linux/arm64` or `linux/arm/v7` for the other architectures. Only the binary is
compared: the CA certificates of the image come from the Alpine package of the day.
Images before 0.1.3 were built before this repository existed and cannot be compared.

## License

MIT, see `LICENSE`.
