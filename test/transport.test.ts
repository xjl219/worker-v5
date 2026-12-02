import { describe, expect, it } from "vitest";
import {
  clearIPv4DnsCache,
  computeBackpressureLimits,
  decodeEarlyDataHeader,
  DownlinkGrainSender,
  getCachedIPv4,
  isIPv4Literal,
  isIPv4OnlyEnabled,
  isIPv6Literal,
  parseV1Request,
  resolveIPv4ViaDoH,
  resolveRuntimeSettings,
  SocketReader,
  toBytesSync,
  UplinkCoalescingQueue,
} from "../src/index";

const UUID = "00000000-0000-4000-8000-000000000001";

function toBase64Url(bytes: Uint8Array, withPadding = false): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  const encoded = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_");
  return withPadding ? encoded : encoded.replace(/=+$/, "");
}

function makeV1Frame(host: string, payload: Uint8Array, port = 443): Uint8Array {
  const uuid = UUID.replaceAll("-", "").match(/.{2}/g)!.map((x) => Number.parseInt(x, 16));
  const domain = new TextEncoder().encode(host);
  return new Uint8Array([0, ...uuid, 0, 1, (port >> 8) & 0xff, port & 0xff, 2, domain.length, ...domain, ...payload]);
}

function streamFromChunks(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

function byteStreamFromChunks(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  let index = 0;
  return new ReadableStream({
    type: "bytes",
    pull(controller) {
      if (index >= chunks.length) {
        controller.close();
        controller.byobRequest?.respond(0);
        return;
      }
      const next = chunks[index++];
      const byob = controller.byobRequest;
      if (byob?.view) {
        const target = new Uint8Array(byob.view.buffer, byob.view.byteOffset, byob.view.byteLength);
        const take = Math.min(target.byteLength, next.byteLength);
        target.set(next.subarray(0, take));
        if (take < next.byteLength) {
          chunks.splice(index, 0, next.subarray(take));
        }
        byob.respond(take);
      } else {
        controller.enqueue(next);
      }
    },
  });
}

describe("0-RTT early data header decoding", () => {
  it("decodes an unpadded base64url VLESS frame from Sec-WebSocket-Protocol", () => {
    const payload = new Uint8Array([0x16, 0x03, 0x01, 0xfe, 0xff]);
    const frame = makeV1Frame("example.com", payload);
    const decoded = decodeEarlyDataHeader(toBase64Url(frame, false));
    expect(decoded).not.toBeNull();
    const parsed = parseV1Request(decoded!, UUID);
    expect(parsed.hostname).toBe("example.com");
    expect(parsed.port).toBe(443);
    expect(Array.from(parsed.payload)).toEqual(Array.from(payload));
  });

  it("ignores absent, non-base64url, or short subprotocol tokens", () => {
    expect(decodeEarlyDataHeader(null)).toBeNull();
    expect(decodeEarlyDataHeader("")).toBeNull();
    expect(decodeEarlyDataHeader("vless")).toBeNull();
    expect(decodeEarlyDataHeader("chat, superchat")).toBeNull();
    expect(decodeEarlyDataHeader("not*valid!base64")).toBeNull();
  });
});

describe("synchronous binary frame fast path", () => {
  it("returns Uint8Array synchronously for ArrayBuffer and views, null for Blob or text", () => {
    const source = new Uint8Array([10, 20, 30, 40]);
    expect(Array.from(toBytesSync(source.buffer)!)).toEqual([10, 20, 30, 40]);
    expect(Array.from(toBytesSync(source.subarray(1, 3))!)).toEqual([20, 30]);
    expect(toBytesSync(new Blob([source]))).toBeNull();
    expect(toBytesSync("text")).toBeNull();
  });
});

describe("SocketReader streaming and backpressure", () => {
  it("reads exact handshake byte counts across split and coalesced chunks", async () => {
    const reader = new SocketReader(streamFromChunks([
      new Uint8Array([5, 0, 5, 0]),
      new Uint8Array([0, 1]),
      new Uint8Array([127, 0, 0, 1, 0x01, 0xbb, 0xaa, 0xbb]),
    ]));
    expect(Array.from(await reader.readExactly(2))).toEqual([5, 0]);
    expect(Array.from(await reader.readExactly(4))).toEqual([5, 0, 0, 1]);
    expect(Array.from(await reader.readExactly(6))).toEqual([127, 0, 0, 1, 0x01, 0xbb]);

    const sent: Uint8Array[] = [];
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          sent.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        }
      },
      close: () => { fakeWs.readyState = 3; },
    };
    await reader.pumpTo(fakeWs, () => false, () => {}, new Uint8Array([0, 0]));
    expect(sent).toHaveLength(1);
    expect(Array.from(sent[0])).toEqual([0, 0, 0xaa, 0xbb]);
  });

  it("prepends the VLESS response header only to the first downstream chunk", async () => {
    const reader = new SocketReader(streamFromChunks([
      new Uint8Array([1, 2, 3]),
      new Uint8Array([4, 5]),
    ]));
    const sent: number[][] = [];
    let activities = 0;
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          sent.push(Array.from(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
        }
      },
      close: () => { fakeWs.readyState = 3; },
    };

    await reader.pumpTo(fakeWs, () => false, () => { activities += 1; }, new Uint8Array([0, 0]));
    expect(activities).toBe(2);
    expect(sent).toEqual([[0, 0, 1, 2, 3], [4, 5]]);
  });

  it("pauses under high backpressure with 1ms-starting polling and resumes once drained", async () => {
    const reader = new SocketReader(streamFromChunks([
      new Uint8Array([1, 2]),
      new Uint8Array([3, 4]),
    ]));
    const sent: number[][] = [];
    const sleepSteps: number[] = [];
    let closedCode: number | undefined;
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 2048,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          sent.push(Array.from(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
        }
      },
      close: (code?: number) => {
        closedCode = code;
        fakeWs.readyState = 3;
      },
    };

    await reader.pumpTo(fakeWs, () => false, () => {}, undefined, {
      highWaterBytes: 1024,
      maxBufferedBytes: 4096,
      maxWaitMs: 200,
      sleep: async (ms) => {
        sleepSteps.push(ms);
        if (sleepSteps.length >= 4) fakeWs.bufferedAmount = 0;
      },
    });

    expect(sleepSteps).toEqual([1, 2, 4, 8]);
    expect(closedCode).toBeUndefined();
    expect(sent).toEqual([[1, 2], [3, 4]]);
  });

  it("closes with 1013 when bufferedAmount remains above maxBufferedBytes past maxWaitMs", async () => {
    const reader = new SocketReader(streamFromChunks([new Uint8Array([1, 2, 3])]));
    const sent: number[][] = [];
    let closedCode: number | undefined;
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 8192,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          sent.push(Array.from(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
        }
      },
      close: (code?: number) => {
        closedCode = code;
        fakeWs.readyState = 3;
      },
    };

    await reader.pumpTo(fakeWs, () => false, () => {}, undefined, {
      highWaterBytes: 1024,
      maxBufferedBytes: 4096,
      maxWaitMs: 30,
      sleep: async () => {},
    });

    expect(closedCode).toBe(1013);
    expect(sent).toEqual([]);
  });

  it("reads byte streams via BYOB after SOCKS5 readExactly and preserves all bytes across >64KB payloads", async () => {
    const header = new Uint8Array([5, 0]);
    const bigPayload = new Uint8Array(80 * 1024);
    for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = i & 0xff;
    const tail = new Uint8Array([9, 8, 7]);
    const reader = new SocketReader(byteStreamFromChunks([header, bigPayload, tail]));

    expect(Array.from(await reader.readExactly(2))).toEqual([5, 0]);

    const sentCopies: Uint8Array[] = [];
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          sentCopies.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice());
        }
      },
      close: () => { fakeWs.readyState = 3; },
    };

    await reader.pumpTo(fakeWs, () => false, () => {}, undefined, {
      grainBytes: 32 * 1024,
      adaptiveThresholdBytes: 1024,
      flushDelayMs: 5,
    });

    const total = sentCopies.reduce((acc, part) => acc + part.byteLength, 0);
    expect(total).toBe(bigPayload.length + tail.length);
    const reconstructed = new Uint8Array(total);
    let offset = 0;
    for (const part of sentCopies) {
      reconstructed.set(part, offset);
      offset += part.byteLength;
    }
    expect(Array.from(reconstructed.subarray(0, bigPayload.length))).toEqual(Array.from(bigPayload));
    expect(Array.from(reconstructed.subarray(bigPayload.length))).toEqual([9, 8, 7]);
  });
});

describe("DownlinkGrainSender adaptive coalescing", () => {
  it("bypasses coalescing under adaptiveThresholdBytes, then coalesces small chunks and flushes tail", () => {
    const frames: number[][] = [];
    const ws = {
      readyState: 1,
      send: (data: string | ArrayBuffer | ArrayBufferView) => {
        if (ArrayBuffer.isView(data)) {
          frames.push(Array.from(new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
        }
      },
    };
    const sender = new DownlinkGrainSender(ws, () => false, undefined, 8, 4, 50);

    sender.push(new Uint8Array([1, 2])); // total=2 <= 4 -> immediate
    sender.push(new Uint8Array([3, 4])); // total=4 <= 4 -> immediate
    sender.push(new Uint8Array([5, 6])); // total=6 > 4 -> buffered
    sender.push(new Uint8Array([7, 8])); // buffered (4 bytes)
    expect(frames).toEqual([[1, 2], [3, 4]]);

    sender.push(new Uint8Array([9, 10, 11, 12, 13, 14, 15, 16])); // >=8 -> flushes [5,6,7,8] then emits large chunk
    sender.push(new Uint8Array([17])); // buffered tail
    sender.flush();
    sender.dispose();

    expect(frames).toEqual([
      [1, 2],
      [3, 4],
      [5, 6, 7, 8],
      [9, 10, 11, 12, 13, 14, 15, 16],
      [17],
    ]);
  });
});

describe("UplinkCoalescingQueue", () => {
  it("coalesces backlogged small chunks while an upstream write is in flight", async () => {
    const writes: number[][] = [];
    let releaseFirst!: () => void;
    let writeCount = 0;
    const fakeWriter = {
      write: (chunk: Uint8Array) => {
        writes.push(Array.from(chunk));
        writeCount += 1;
        if (writeCount === 1) {
          return new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
        }
        return Promise.resolve();
      },
    } as unknown as WritableStreamDefaultWriter<Uint8Array>;

    const errors: Array<{ code: number; reason: string }> = [];
    const queue = new UplinkCoalescingQueue(
      1024,
      () => fakeWriter,
      (code, reason) => errors.push({ code, reason }),
      16,
    );

    queue.enqueue(new Uint8Array([1, 2]));
    queue.enqueue(new Uint8Array([3, 4]));
    queue.enqueue(new Uint8Array([5, 6, 7]));
    expect(writes).toEqual([[1, 2]]);

    releaseFirst();
    await new Promise((resolve) => setTimeout(resolve, 10));

    expect(errors).toEqual([]);
    expect(writes).toEqual([[1, 2], [3, 4, 5, 6, 7]]);
  });

  it("rejects with 1013 when queued + in-flight bytes exceed maxQueuedBytes", () => {
    const fakeWriter = {
      write: () => new Promise<void>(() => {}),
    } as unknown as WritableStreamDefaultWriter<Uint8Array>;
    const errors: Array<{ code: number; reason: string }> = [];
    const queue = new UplinkCoalescingQueue(
      5,
      () => fakeWriter,
      (code, reason) => errors.push({ code, reason }),
    );

    queue.enqueue(new Uint8Array([1, 2, 3]));
    queue.enqueue(new Uint8Array([4, 5, 6]));
    expect(errors).toEqual([{ code: 1013, reason: "upstream cannot keep up" }]);
  });
});

describe("dynamic backpressure limits and runtime settings", () => {
  it("scales per-connection high-water limits cleanly within isolate memory budget", () => {
    expect(computeBackpressureLimits(1)).toEqual({
      highWaterBytes: 4 * 1024 * 1024,
      maxBufferedBytes: 8 * 1024 * 1024,
    });
    expect(computeBackpressureLimits(40)).toEqual({
      highWaterBytes: 1024 * 1024,
      maxBufferedBytes: 2 * 1024 * 1024,
    });
    expect(computeBackpressureLimits(120)).toEqual({
      highWaterBytes: 512 * 1024,
      maxBufferedBytes: 1024 * 1024,
    });
  });

  it("resolves defaults, bounds, and zero grain override safely", () => {
    expect(resolveRuntimeSettings({})).toEqual({
      maxConnections: 120,
      maxLifetimeMs: 1_800_000,
      downlinkGrainBytes: 32 * 1024,
    });
    expect(resolveRuntimeSettings({ MAX_CONN: "500", MAX_LIFE_MS: "100", DOWN_GRAIN_KB: "0" })).toEqual({
      maxConnections: 200,
      maxLifetimeMs: 60_000,
      downlinkGrainBytes: 0,
    });
    expect(resolveRuntimeSettings({ MAX_CONN: "-5", MAX_LIFE_MS: "abc", DOWN_GRAIN_KB: "128" })).toEqual({
      maxConnections: 120,
      maxLifetimeMs: 1_800_000,
      downlinkGrainBytes: 64 * 1024,
    });
  });

  it("parses IPV4_ONLY flag and detects IPv4/IPv6 literals", () => {
    expect(isIPv4OnlyEnabled({})).toBe(false);
    expect(isIPv4OnlyEnabled({ IPV4_ONLY: "false" })).toBe(false);
    expect(isIPv4OnlyEnabled({ IPV4_ONLY: " true " })).toBe(true);
    expect(isIPv4Literal("142.250.189.14")).toBe(true);
    expect(isIPv4Literal("999.1.1.1")).toBe(false);
    expect(isIPv4Literal("youtube.com")).toBe(false);
    expect(isIPv6Literal("2001:db8::1")).toBe(true);
    expect(isIPv6Literal("youtube.com")).toBe(false);
  });

  it("resolves public IPv4 A records via DoH, caches them, and rejects private/AAAA-only answers", async () => {
    clearIPv4DnsCache();
    let calls = 0;
    const mockFetch: typeof fetch = async (input) => {
      calls += 1;
      const url = String(input);
      if (url.includes("1.1.1.1") && url.includes("cached.example")) {
        return new Response(JSON.stringify({
          Answer: [
            { type: 5, data: "alias.example.", TTL: 120 },
            { type: 1, data: "93.184.216.34", TTL: 120 },
          ],
        }), { status: 200 });
      }
      if (url.includes("1.1.1.1") && url.includes("fallback.example")) {
        return new Response("upstream error", { status: 503 });
      }
      if (url.includes("dns.google") && url.includes("fallback.example")) {
        return new Response(JSON.stringify({
          Answer: [{ type: 1, data: "1.2.3.4", TTL: 60 }],
        }), { status: 200 });
      }
      if (url.includes("private.example")) {
        return new Response(JSON.stringify({
          Answer: [{ type: 1, data: "127.0.0.1", TTL: 60 }],
        }), { status: 200 });
      }
      return new Response(JSON.stringify({
        Answer: [{ type: 28, data: "2001:db8::1", TTL: 60 }],
      }), { status: 200 });
    };

    const now = 1_000_000;
    expect(await resolveIPv4ViaDoH("cached.example", mockFetch, now)).toBe("93.184.216.34");
    expect(getCachedIPv4("cached.example", now + 10_000)).toBe("93.184.216.34");
    expect(await resolveIPv4ViaDoH("cached.example", mockFetch, now + 10_000)).toBe("93.184.216.34");
    expect(calls).toBe(1);

    expect(await resolveIPv4ViaDoH("fallback.example", mockFetch, now)).toBe("1.2.3.4");
    await expect(resolveIPv4ViaDoH("private.example", mockFetch, now)).rejects.toThrow(
      "Resolved private IPv4 destination is not allowed",
    );
    await expect(resolveIPv4ViaDoH("ipv6only.example", mockFetch, now)).rejects.toThrow(
      "No public IPv4 address resolved for destination",
    );
    clearIPv4DnsCache();
  });
});

