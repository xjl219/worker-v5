export const MAX_SAFE_DOWNLOAD_KB: number;
export const MAX_SAFE_DOWNLOAD_RUNS: number;
export const MAX_SAFE_PROBE_CONCURRENCY: number;

export function parseUuidBytes(uuid: string): Buffer;
export function buildV1Request(
  uuid: string,
  targetHost: string,
  targetPort: number,
  payload?: Buffer,
): Buffer;
export function encodeWsClientFrame(payload: Uint8Array | Buffer, opcode?: number): Buffer;
export function parseWsServerFrames(buffer: Buffer): {
  frames: Array<{ opcode: number; payload: Buffer }>;
  remaining: Buffer;
};
export function clampBenchSafetyOptions(options: {
  downloadKb?: number;
  downloadRuns?: number;
  probeConcurrency?: number;
}): {
  downloadKb: number;
  downloadRuns: number;
  probeConcurrency: number;
  clampedDownload: boolean;
  clampedRuns: boolean;
  clampedConcurrency: boolean;
};
export function computeThroughputStats(input: {
  bytes: number;
  ttfbMs: number;
  totalMs: number;
  frameCount: number;
  chunkGapsMs: number[];
}): {
  bytes: number;
  ttfbMs: number;
  totalMs: number;
  transferMs: number;
  mbPerSec: number;
  mbps: number;
  frameCount: number;
  avgFrameKb: number;
  p95GapMs: number;
  maxGapMs: number;
};
