# Cloudflare Worker WebSocket Reference & Probe Guidance

This document specifies XenZVPN's managed Cloudflare Worker WebSocket runtime requirements, per-host probe concurrency limits, and jitter-weighted node quality scoring.

---

## 1. WebSocket `binaryType` Requirement

On Cloudflare Workers, accepted server-side `WebSocket` instances **must** configure `binaryType = "arraybuffer"` **before** calling `server.accept()` (or registering binary frame listeners):

```javascript
export default {
  async fetch(request, env, ctx) {
    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    const webSocketPair = new WebSocketPair();
    const [client, server] = Object.values(webSocketPair);

    // CRITICAL: Must be set BEFORE server.accept() so binary proxy frames
    // arrive deterministically as ArrayBuffer instances (not Blob/other types).
    server.binaryType = "arraybuffer";
    server.accept();

    const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
    // Pass `earlyDataHeader` into the stream reader when `?ed=2048` is enabled.

    server.addEventListener("message", (event) => {
      if (event.data instanceof ArrayBuffer) {
        const chunk = new Uint8Array(event.data);
        // Forward raw VLESS / VMess / Trojan bytes to upstream TCP socket.
        handleBinaryChunk(chunk);
      } else if (typeof event.data === "string") {
        // Reject or handle unexpected text frames cleanly without crashing.
      }
    });

    server.addEventListener("close", () => {
      // Tear down upstream socket and release buffers promptly.
      closeUpstream();
    });

    server.addEventListener("error", () => {
      closeUpstream();
    });

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  },
};
```

### Why Before `server.accept()`?

- Calling `server.binaryType = "arraybuffer"` **before** `server.accept()` guarantees that the very first binary proxy frame (including queued handshake payloads) is delivered as an `ArrayBuffer`.
- Setting it after `accept()` or omitting it can cause frames to arrive as unexpected types depending on the Worker compatibility date, resulting in handshake stalls, extra async conversions, or Worker runtime errors (`1011`).

### Xray-core v26.12.22 Client Notes

- XenZVPN emits top-level `wsSettings.host` (never inside `wsSettings.headers.Host`), forces TLS ALPN to `["http/1.1"]` for WebSocket/HTTPUpgrade transports, and appends `?ed=2048` when WS Early Data is configured.
- In Gaming Mode, outbound `multiplex` is suppressed and Xray-core v26.12.22 enables native single-stream VLESS XUDP automatically without emitting sing-box `packetEncoding` keys.

---

## 2. Per-Host Probe Concurrency Guidance

Bursting concurrent probes against a single Cloudflare Worker hostname can trigger Worker runtime exceptions (`1011`), temporary overload/rate-limit errors (`1013`), or HTTP `429` throttling.

- **Limit**: Cap concurrent probes at **2–3 per Worker hostname** (XenZVPN enforces **max 2 concurrent probes per host**).
- **Limiter keys**: Key concurrency limits on the **outbound proxy host identity** — normalized Worker/WS/XHTTP/HTTPUpgrade `Host` header, TLS/REALITY `SNI` (`serverName`), server address, and resolved IP — **not** the probe target URL (`www.gstatic.com` / `cp.cloudflare.com`).
- **Avoid bursts across shared domains**: Multiple subscription entries often point to the same Worker hostname across different Clean IPs (or vice versa); enforcing the cap on both hostname and resolved IP prevents saturating either the Worker script isolate or edge endpoint.

---

## 3. Jitter-Weighted 4-Probe Quality Scoring

Single-shot ping checks often rank unstable or throttled Worker routes above steady links. XenZVPN scores candidate nodes with **4 sequential probes** (with a brief inter-probe pause) and preserves **probe order** for jitter calculation:

1. **Valid samples**: Keep only positive round-trip times in original measurement order (`valid = samples.filter { $0 > 0 }`).
2. **Median RTT (ms)**: Sort a copy of `valid` and compute the middle value (average of the two middle values for even counts).
3. **Consecutive jitter (ms)**: Compute the mean absolute difference between adjacent **unsorted** valid samples, rounded to the nearest integer:
   - `jitter = round(sum(|valid[i] - valid[i - 1]|) / (valid.count - 1))` for `valid.count >= 2`, else `0`.
   - Computing jitter on sorted samples artificially under-reports oscillation (for example, `[100, 10, 100, 10]` has true jitter `90 ms`, whereas sorting would falsely report `30 ms`).
4. **Packet/probe loss (%)**:
   - `lossPercent = ((totalProbes - valid.count) / totalProbes) * 100.0` (rounded to 1 decimal place).
5. **Composite cost (lower is better)**:
   - `cost = max(0, medianMs) + 2 * max(0, jitterMs) + 5 * max(0, lossPercent)`
6. **Quality score (0–100, higher is better)**:
   - `qualityScore = clamp(round(100.0 - cost / 10.0), 0, 100)`
   - If no probes succeed, `medianLatencyMs = nil`, `jitterMs = nil`, `lossPercent = 100.0`, and `qualityScore = 0`.
