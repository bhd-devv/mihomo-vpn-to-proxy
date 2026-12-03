# Farm Mihomo build (TF-17 / TF-21)

Farm modified Mihomo v1.19.34 on 2026-11-30 with the local
`patches/0001-farm-traffic.patch`, then added
`patches/0002-farm-socks5-policy.patch` for TF-21. The source archive for upstream commit
`0455d0d28c4526937380505153e65a843d8612e8` is fetched from MetaCubeX GitHub and
checked against the SHA-256 in `Dockerfile`. The pinned Go 1.26.11 image,
upstream `go.mod`/`go.sum`, `CGO_ENABLED=0` and upstream `with_gvisor` build tag
are used. The final binary is built offline from vendored dependencies and
replaces `/mihomo` in the existing pinned official base. `/version` retains
the upstream version; the modified CLI build identifies itself as
`Farm-TF21-socks5-v2` and the Unix control API exposes `farm_socks5_policy: 2`
in `/version`. The controller does not send an active SOCKS5 configuration to a
build without that capability. The patch rejects unexpected SOCKS5 authentication
negotiation and failed or malformed CONNECT responses. It checks the actual peer of a managed outbound before sending any
SOCKS5 data. Private, non-IPv4 and special-use addresses are not accepted.

## Accounting

`GET /farm/traffic` uses the private Unix controller only. Version 1 returns
`version`, a random process `epoch` (32 lowercase hex characters), and a
`counters` object indexed by `farm-socks-<32 lowercase hex characters>`.
Direction is from the authenticated SOCKS client's perspective: `upload` goes
toward the peer, `download` toward the client, both unsigned decimal strings.
The endpoint samples all buckets for this process; directions are read
independently while traffic flows. Buckets do not exist until positive traffic
is counted and are retained even after listener changes/removal. They start
again from zero (absent) on process restart, with a fresh epoch.

This is the existing upstream TCP tracker approximation, not exact delivered
bytes or billing data. It includes use of the normal SOCKS path by probes,
and may count bytes read from the peer before client delivery, or bytes from a
buffered write attempt that fails. It excludes SOCKS negotiation, UDP,
Mihomo-internal DNS and underlying WireGuard/inner traffic. After an attempt
to accumulate a 10,001st distinct name or saturation of a 64-bit byte counter,
the endpoint returns HTTP 503 instead of an incomplete snapshot; routing and
the Unix API otherwise continue unchanged. The bucket limit is per process,
including names removed by reload.

## Source and licence

Upstream declares GPL-3.0 and supplies the text in `LICENSE`; the local patch
to Mihomo is under the same licence. The image includes the licence and this
build notice. Before conveying an image outside the organisation, provide its
matching complete Corresponding Source under GPLv3 (including the patches,
build/install scripts, built dependencies and applicable notices). Do not rely
on a link to the unpatched upstream tree alone. Keep an export for each
conveyed build and make it available alongside the image to its recipients;
also review applicable notices/source for software inherited in the base image
before distributing the full image. No public image or source release is made
by these build commands.

From the repository root, run the pinned tests and export the patched, vendored
source and Farm build inputs to a separate local directory:

```sh
docker build --target mihomo-test infra/mihomo
docker buildx build --target corresponding-source \
  --output type=local,dest=/path/to/matching-mihomo-source infra/mihomo
```

The export contains `mihomo/` (including `LICENSE`, `vendor/` and upstream
build inputs) and `farm/` (including both patches, Dockerfile and bootstrap).
When bumping upstream, recheck the archive and release build pins, review the
TCP tracker call sites, and rerun both the pinned Go tests and
`sh infra/mihomo/smoke/run.sh traffic` and the
[SOCKS5 smoke](smoke/README.md#синтетический-smoke-tf-21) against the rebuilt image.
