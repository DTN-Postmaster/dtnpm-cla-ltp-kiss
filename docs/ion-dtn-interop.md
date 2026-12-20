# ION-DTN ↔ `dtnpm-cla-ltp-kiss` LTP-over-UDP Interoperability Report

**Date**: 2026-12-20  
**Tested Components**:
- **ION-DTN**: `ION 4.2.1-a.2` (git commit `78bcb6d9c`)
- **`dtnpm-cla-ltp-kiss`**: git commit `c676a0f`
- **`dtnpm`**: git commit `664ef41` (prebuilt debug binary `dtnpm/target/debug/dtnpm` with `cla-ltp` feature enabled)

---

## 1. Static Compatibility Analysis (vs. `ION-DTN/LTP_INTEROP_GUIDE.md`)

| Protocol / Config Aspect | ION-DTN (`LTP_INTEROP_GUIDE.md`) | `dtnpm-cla-ltp-kiss` | Compatibility |
|---|---|---|---|
| **Bundle Protocol & EID Scheme** | BPv7 (RFC 9171), `ipn:<node>.<svc>` | Hardy BPv7 (`ipn:` and `dtn:` schemes supported) | Compatible |
| **LTP Core & Framing** | RFC 5326 over UDP (RFC 7122), default port `1113` | `hardy-ltp` RFC 5326 sans-I/O engine + UDP transport (RFC 7122) | Compatible |
| **LTP Client Service ID** | `1` (`BpLtpClientId = 1` in `bpv7/ltp/ltpcla.h`) | `allowed_client_services: Some(vec![1])` in `src/driver.rs`, outbound sends on Client Service ID `1` | Compatible |
| **Red vs. Green Blocks** | `ltpclo` sends all-red; `ltpcli` accepts all-red or all-green (avoid mixed) | `LtpCla` Lane 0 sends all-red (`red_len = data.len()`); `RecvSession` handles all-red and all-green | Compatible |
| **IPv4 vs. IPv6** | Explicit `127.0.0.1` recommended to avoid dual-stack mismatch | Explicit IPv4 `SocketAddr` (`127.0.0.1:2113` / `127.0.0.1:1113`) | Compatible |
| **UDP Ephemeral Source Port (`udplso`)** | `udplso` binds an ephemeral local UDP port (`0.0.0.0:<ephemeral>`) and runs `udplsa_handle_datagrams` on it | `run_udp` (`src/driver.rs`) pins peer IP against `static_peers` and updates `engine_to_addr[peer_engine]` on same-IP port change | Compatible (verified in Test D) |
| **RFC 9171 Strictness** | `bpsource` sends `dtn:none` source EID | `dtnpm` default `rfc9171-validity` accepted `bpsource`, `bpsendfile`, and `bping` bundles | Compatible |
| **Echo Service (`bping` target)** | `LTP_INTEROP_GUIDE.md` uses `bpecho ipn:1.2` and `bping` | `dtnpm/src/server.rs` registers built-in Echo as `Service::Dtn("echo")`, which fails to register when `node-id` is `ipn:2.0` (`No DTN node ID configured`) | Partial gap (no built-in `ipn:2.7` echo when configured with IPN-only `node-id`) |

---

## 2. Test Topology & Configurations

### ION-DTN (`/tmp/ion-ltp-test/ion-ltp-interop.rc`)
- **Node / Engine ID**: `1` (`ipn:1.1` sink, `ipn:1.2` echo)
- **Contact & Range**: `+1 +3600 1 2 100000` (bidirectional), OWLT `0`
- **LTP Span**: `a span 2 32 32 1400 1 1 'udplso 127.0.0.1:2113'` (`agg_size_thresh = 1` for immediate flush, `w 1` enabled)
- **LTP Induct**: `s 'udplsi 127.0.0.1:1113'`
- **IPN Plan**: `a plan 2 ltp/2`

### `dtnpm` (`/tmp/dtnpm-ion-test/dtnpm.yaml`)
- **Node ID**: `ipn:2.0`
- **Storage**: `in-memory: true`
- **gRPC**: `127.0.0.1:50052` (`auth.enabled: false`)
- **LTP CLA**: `engine-id: 2`, `max-segment-payload-len: 1400`, `rtt: "200ms"`, `ack-margin: "200ms"`, `transport: { type: udp, bind-addr: "127.0.0.1:2113" }`, `peers: [{ engine-id: 1, address: "127.0.0.1:1113", node-id: "ipn:1.0" }]`

---

## 3. Live Interoperability Test Results

| Test | Direction | Scenario / Command | Result | Observed Details |
|---|---|---|---|---|
| **A** | `dtnpm` → ION | `dtnsend -p 50052 -r ipn:1.1` (`"hello from dtnpm"`) → `bpsink ipn:1.1` | **PASS** | Delivered `payload length is 16`, `'hello from dtnpm'`; `dtnpm` logged LTP session completed (`89` bytes, `red_len 89`) |
| **B** | `dtnpm` ↔ ION | `dtnping -p 50052 -S 7 -c 3 -i 500ms -W 5s ipn:1.2` ↔ `bpecho ipn:1.2` | **PASS** | `3 bundles transmitted, 3 received, 0.0% loss`, RTT `min/avg/max/stddev = 12.968ms/14.048ms/14.829ms/0.782ms` |
| **C** | ION → `dtnpm` | `bpsource ipn:2.1 "hello from ION"` → `dtnprint -p 50052 -s 1` | **PASS** | Received `From: dtn:none`, `hello from ION` (`90` bytes) with default `rfc9171-validity` |
| **D** | `dtnpm` ↔ ION | `dtnping -p 50052 -S 7 -c 2 -i 500ms -W 5s ipn:1.2` immediately after Test C | **PASS** | `2 bundles transmitted, 2 received, 0.0% loss`, RTT `12.165ms / 14.708ms` — `udplso` ephemeral port update in `driver.rs` worked cleanly |
| **E** | `dtnpm` ↔ ION | Multi-segment (>1400 B): `dtnping -p 50052 -S 7 -c 2 -s 8192 -i 1s -W 10s ipn:1.2` | **PASS** | `2 bundles transmitted, 2 received, 0.0% loss`, RTT `13.242ms / 13.676ms`; `dtnpm` sent `8212` bytes (`6` LTP segments) per ping |
| **E2** | ION → `dtnpm` | Multi-segment (>1400 B): `bpsendfile ipn:1.1 ipn:2.1 payload8k.bin` (8192 B) → `dtnprint -s 1` | **PASS** | `dtnpm` reassembled and delivered `8274`-byte bundle from `EngineId(1)` |
| **E3** | `dtnpm` → ION | Multi-segment (>1400 B): `dtnsend -p 50052 -r ipn:1.1 payload8k_in.bin` (8192 B) → `bpsink ipn:1.1` | **PASS** | `dtnpm` sent `8267` bytes (`red_len 8267`); `bpsink` delivered `payload length is 8192` |
| **F** | ION → `dtnpm` | `bping -c 2 -i 1 -q 3 ipn:1.1 ipn:2.7` | **FAIL (Expected)** | `dtnpm` received both `145`-byte bundles from `EngineId(1)`, but had no `ipn:2.7` echo service (`dtnpm` only registers `Service::Dtn("echo")` when a `dtn://` node ID is configured) |

---

## 4. Findings & Notes

1. **Full RFC 5326 / RFC 7122 / BPv7-over-LTP Compatibility**: Single-segment and multi-segment (>1400-byte MTU) Red-part transfers succeeded in both directions between `ION 4.2.1-a.2` and `dtnpm-cla-ltp-kiss` with 0% bundle loss.
2. **`dtnping` / `dtnprint` CLI Caveat**: In sandboxed/isolated environments without `~/.config/dtn/keystore.toml`, `dtnping` and `dtnprint` require `--keystore <empty-file> --verify-policy ignore`. When `dtnpm` is configured with an IPN-only `node-id` (e.g. `ipn:2.0`), `dtnping` also requires `-S <svc_num>` (e.g. `-S 7`) because omitting `-S` attempts to register a `dtn://` service endpoint.
3. **Echo Service Coverage**: `dtnpm` registers its built-in Echo service only on `Service::Dtn("echo")` (`dtnpm/src/server.rs`), so ION's `bping` targeting `ipn:2.7` receives no reply unless `dtnpm` is given a `dtn://` node ID (or an IPN echo service is registered).
