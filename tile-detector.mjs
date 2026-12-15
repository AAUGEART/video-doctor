#!/usr/bin/env node
// Video Doctor v0.3.3 — Streaming Tile-Based Local Motion & Black-Frame Detector
// Pure Node.js + FFmpeg raw grayvideo pipe (zero third-party npm dependencies).
// Features:
//   - Orientation-adaptive 576-tile square grid (160x90 / 90x160 / 120x120, 5x5 px/tile)
//   - Anchor-frame local max tile mean delta + intra-tile texture MAD (D_texture)
//   - 1-frame isolated weak-glitch confirmation with retroactive cooldown truncation & finite per-run cap
//   - Full-range gray black-frame detection (Math.floor(blackPixTh * 255), zero magic offsets)
//   - Exact integer-frame duration gates (zero -0.03 magic tolerance)
//   - O(1) memory streaming consumer (fixed 14,400-byte frame buffer, backpressure via for-await,
//     bounded 64 KiB stderr ring, full-frame first-frame/stall/total timeouts, strict EOF & coverage guards)

import { spawn } from 'node:child_process';

export const DEFAULT_TILE_DIFF = 2.5;
export const DEFAULT_SAMPLE_FPS = 15;
export const TILE_SIZE = 5;
export const NUM_TILES = 576; // 32x18 = 18x32 = 24x24 = 576
export const FRAME_BYTES = 14400; // 160x90 = 90x160 = 120x120 = 14400

// Internal versioned algorithm constants (recorded in v3 JSON schema for reproducibility)
export const TILE_ALGO_CONSTANTS = Object.freeze({
  sampleFps: DEFAULT_SAMPLE_FPS,
  tileSize: TILE_SIZE,
  numTiles: NUM_TILES,
  strongMeanMultiplier: 3.5, // >= max(tileDiff * 3.5, 10) breaks anchor immediately without 1-frame wait
  strongMeanFloor: 10.0,
  textureDiffThreshold: 10.0, // High-contrast intra-tile structural shift (immune to alls=8 noise < 4.5)
  strongTextureThreshold: 18.0,
  glitchCooldownFrames: 12, // Cannot swallow repeated weak glitches within 12 frames (0.8s)
  maxSwallowedGlitchesPerRun: 2, // Hard cap: at most 2 swallowed weak glitches per continuous static run
  blackDarkRatioMin: 0.98
});

export function computeMinRequiredCoverage(videoDuration, sampleFps = DEFAULT_SAMPLE_FPS) {
  if (!Number.isFinite(videoDuration) || videoDuration <= 0) return 0;
  // Minimum acceptable decoded coverage: allow minor container/VFR slack up to 1.0s
  const allowedShortfall = Math.min(1.0, Math.max(0.25, (3 / sampleFps) + videoDuration * 0.02));
  return Math.max(1 / sampleFps, +(videoDuration - allowedShortfall).toFixed(3));
}

// Separate strict EOF coverage threshold (<= max(0.15s, 2 frames)): never grant EOF/whole_clip
// semantics from a loose 1.0s coverage tolerance when the tail second was not actually decoded!
export function computeMinEofCoverage(videoDuration, sampleFps = DEFAULT_SAMPLE_FPS) {
  if (!Number.isFinite(videoDuration) || videoDuration <= 0) return 0;
  const eofSlack = Math.max(0.15, +(2 / sampleFps).toFixed(3));
  return Math.max(0, +(videoDuration - eofSlack).toFixed(3));
}

export class TileDetectError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// Select orientation-aware sample resolution so all orientations yield 576 uniform 5x5 square tiles
export function selectSampleGeometry(width, height, rotationDeg = 0) {
  const rot = Math.abs(Number(rotationDeg) || 0) % 180;
  const swap = rot === 90;
  const dispW = swap ? Number(height) : Number(width);
  const dispH = swap ? Number(width) : Number(height);

  if (Number.isFinite(dispW) && Number.isFinite(dispH) && dispW > 0 && dispH > 0) {
    const ratio = dispW / dispH;
    if (ratio < 0.87) {
      return { sampleW: 90, sampleH: 160, gridX: 18, gridY: 32, frameBytes: FRAME_BYTES };
    }
    if (ratio <= 1.15) {
      return { sampleW: 120, sampleH: 120, gridX: 24, gridY: 24, frameBytes: FRAME_BYTES };
    }
  }
  return { sampleW: 160, sampleH: 90, gridX: 32, gridY: 18, frameBytes: FRAME_BYTES };
}

export function computeTileMeans(frame, sampleW, sampleH, gridX, outMeans) {
  outMeans.fill(0);
  for (let y = 0; y < sampleH; y++) {
    const ty = (y / TILE_SIZE) | 0;
    const rowOff = y * sampleW;
    const tileRow = ty * gridX;
    for (let x = 0; x < sampleW; x++) {
      outMeans[tileRow + ((x / TILE_SIZE) | 0)] += frame[rowOff + x];
    }
  }
  const inv = 1 / (TILE_SIZE * TILE_SIZE);
  for (let i = 0; i < NUM_TILES; i++) outMeans[i] *= inv;
}

// Compute max single-tile mean delta AND max intra-tile pixel MAD (D_texture) vs anchor frame
export function compareFrameToAnchor(curGray, curMeans, anchorGray, anchorMeans, sampleW, sampleH, gridX, tileTexScratch) {
  let maxMeanDelta = 0;
  for (let i = 0; i < NUM_TILES; i++) {
    const d = Math.abs(curMeans[i] - anchorMeans[i]);
    if (d > maxMeanDelta) maxMeanDelta = d;
  }

  tileTexScratch.fill(0);
  for (let y = 0; y < sampleH; y++) {
    const ty = (y / TILE_SIZE) | 0;
    const rowOff = y * sampleW;
    const tileRow = ty * gridX;
    for (let x = 0; x < sampleW; x++) {
      const idx = rowOff + x;
      const diff = curGray[idx] - anchorGray[idx];
      tileTexScratch[tileRow + ((x / TILE_SIZE) | 0)] += diff < 0 ? -diff : diff;
    }
  }
  const inv = 1 / (TILE_SIZE * TILE_SIZE);
  let maxTexDelta = 0;
  for (let i = 0; i < NUM_TILES; i++) {
    const td = tileTexScratch[i] * inv;
    if (td > maxTexDelta) maxTexDelta = td;
  }
  return { maxMeanDelta, maxTexDelta };
}

export function isBlackFrame(frame, blackPixTh = 0.06, darkRatioMin = TILE_ALGO_CONSTANTS.blackDarkRatioMin) {
  const pixLimit = Math.floor(blackPixTh * 255);
  let dark = 0;
  for (let i = 0; i < frame.length; i++) {
    if (frame[i] <= pixLimit) dark++;
  }
  // Exact integer comparison for darkRatioMin (avoid float drift at exact 98% boundary!)
  const ratioPermille = Math.round(darkRatioMin * 1000);
  return dark * 1000 >= frame.length * ratioPermille;
}

// Pure streaming frame-stream state machine (unit-testable directly in memory without FFmpeg!)
export function createTileStreamAnalyzer({
  sampleW = 160,
  sampleH = 90,
  gridX = 32,
  gridY = 18,
  sampleFps = DEFAULT_SAMPLE_FPS,
  tileDiff = DEFAULT_TILE_DIFF,
  freezeDur = 0.5,
  blackDur = 0.3,
  blackPixTh = 0.06
} = {}) {
  const frameBytes = sampleW * sampleH;
  const minFreezeMs = Math.round(freezeDur * 1000);
  const minBlackMs = Math.round(blackDur * 1000);
  const strongMeanTh = Math.max(tileDiff * TILE_ALGO_CONSTANTS.strongMeanMultiplier, TILE_ALGO_CONSTANTS.strongMeanFloor);
  const texTh = TILE_ALGO_CONSTANTS.textureDiffThreshold;
  const strongTexTh = TILE_ALGO_CONSTANTS.strongTextureThreshold;
  const glitchCooldown = TILE_ALGO_CONSTANTS.glitchCooldownFrames;
  const maxSwallowedPerRun = TILE_ALGO_CONSTANTS.maxSwallowedGlitchesPerRun;

  const anchorGray = new Uint8Array(frameBytes);
  const anchorMeans = new Float32Array(NUM_TILES);
  const curMeans = new Float32Array(NUM_TILES);
  const pendingGray = new Uint8Array(frameBytes);
  const pendingMeans = new Float32Array(NUM_TILES);
  const texScratch = new Float32Array(NUM_TILES);

  let frameIdx = 0;
  let hasAnchor = false;
  let freezeStartIdx = 0;
  let peakMeanDelta = 0;
  let peakTexDelta = 0;

  let hasPendingBreak = false;
  let pendingBreakIdx = -1;
  let pendingPeakMean = 0;
  let pendingPeakTex = 0;
  let swallowedInRun = 0;
  let runLastSwallowedIdx = -1;
  let peakMeanBeforeLastSwallow = 0;
  let peakTexBeforeLastSwallow = 0;
  let lastWeakAnomalyIdx = -9999;

  let blackStartIdx = -1;

  const freezes = [];
  const blacks = [];

  const meetsDuration = (frameCount, minMs) => frameCount * 1000 >= minMs * sampleFps;

  const closeFreeze = (endIdx, inferredEnd) => {
    const count = endIdx - freezeStartIdx;
    if (count > 0 && meetsDuration(count, minFreezeMs)) {
      freezes.push({
        type: 'freeze',
        startFrame: freezeStartIdx,
        endFrame: endIdx,
        start: +(freezeStartIdx / sampleFps).toFixed(3),
        end: +(endIdx / sampleFps).toFixed(3),
        startsAtClipStart: freezeStartIdx === 0,
        inferredEnd: Boolean(inferredEnd),
        peakTileDelta: +peakMeanDelta.toFixed(2),
        peakTexDelta: +peakTexDelta.toFixed(2)
      });
    }
  };

  const closeBlack = (endIdx, inferredEnd) => {
    if (blackStartIdx < 0) return;
    const count = endIdx - blackStartIdx;
    if (count > 0 && meetsDuration(count, minBlackMs)) {
      blacks.push({
        type: 'black',
        startFrame: blackStartIdx,
        endFrame: endIdx,
        start: +(blackStartIdx / sampleFps).toFixed(3),
        end: +(endIdx / sampleFps).toFixed(3),
        startsAtClipStart: blackStartIdx === 0,
        inferredEnd: Boolean(inferredEnd)
      });
    }
    blackStartIdx = -1;
  };

  const resetAnchor = (graySrc, meansSrc, startIdx) => {
    anchorGray.set(graySrc);
    anchorMeans.set(meansSrc);
    freezeStartIdx = startIdx;
    peakMeanDelta = 0;
    peakTexDelta = 0;
    hasPendingBreak = false;
    pendingBreakIdx = -1;
    pendingPeakMean = 0;
    pendingPeakTex = 0;
    swallowedInRun = 0;
    runLastSwallowedIdx = -1;
    peakMeanBeforeLastSwallow = 0;
    peakTexBeforeLastSwallow = 0;
  };

  function pushFrame(grayFrame) {
    if (grayFrame.length !== frameBytes) {
      throw new TileDetectError('TRUNCATED_FRAME', 'Received frame buffer with unexpected byte length.');
    }

    // 1. Independent black-frame tracking (never coupled to freeze deglitching)
    const black = isBlackFrame(grayFrame, blackPixTh);
    if (black && blackStartIdx < 0) {
      blackStartIdx = frameIdx;
    } else if (!black && blackStartIdx >= 0) {
      closeBlack(frameIdx, false);
    }

    // 2. Tile-mean + intra-tile texture tracking with 1-frame weak-glitch confirmation
    computeTileMeans(grayFrame, sampleW, sampleH, gridX, curMeans);

    if (!hasAnchor) {
      hasAnchor = true;
      resetAnchor(grayFrame, curMeans, frameIdx);
      frameIdx++;
      return;
    }

    const cmp = compareFrameToAnchor(grayFrame, curMeans, anchorGray, anchorMeans, sampleW, sampleH, gridX, texScratch);
    const isChanged = cmp.maxMeanDelta >= tileDiff || cmp.maxTexDelta >= texTh;
    const isStrong = cmp.maxMeanDelta >= strongMeanTh || cmp.maxTexDelta >= strongTexTh;

    if (!hasPendingBreak) {
      if (!isChanged) {
        if (cmp.maxMeanDelta > peakMeanDelta) peakMeanDelta = cmp.maxMeanDelta;
        if (cmp.maxTexDelta > peakTexDelta) peakTexDelta = cmp.maxTexDelta;
      } else if (isStrong) {
        // Strong real visual change -> break immediately!
        closeFreeze(frameIdx, false);
        resetAnchor(grayFrame, curMeans, frameIdx);
      } else {
        const withinCooldown = (frameIdx - lastWeakAnomalyIdx) <= glitchCooldown;
        const hitRunCap = swallowedInRun >= maxSwallowedPerRun;
        if (withinCooldown || hitRunCap) {
          // Repeated weak glitch within cooldown or past finite per-run budget -> break immediately!
          // If a weak glitch was already tentatively swallowed in this run within cooldown, retroactively
          // close at that earlier pulse AND restore pre-glitch peak stats so out-of-range deltas never leak!
          lastWeakAnomalyIdx = frameIdx;
          if (withinCooldown && runLastSwallowedIdx >= 0) {
            peakMeanDelta = peakMeanBeforeLastSwallow;
            peakTexDelta = peakTexBeforeLastSwallow;
            closeFreeze(runLastSwallowedIdx, false);
          } else {
            closeFreeze(frameIdx, false);
          }
          resetAnchor(grayFrame, curMeans, frameIdx);
        } else {
          // First isolated weak deviation -> stage for 1-frame confirmation
          hasPendingBreak = true;
          pendingBreakIdx = frameIdx;
          pendingPeakMean = cmp.maxMeanDelta;
          pendingPeakTex = cmp.maxTexDelta;
          pendingGray.set(grayFrame);
          pendingMeans.set(curMeans);
        }
      }
    } else {
      if (isChanged) {
        // Next frame STILL deviates from original anchor -> confirm real change at pendingBreakIdx!
        closeFreeze(pendingBreakIdx, false);
        // Check if current frame also moved significantly relative to pendingBreak frame
        const cmpToPending = compareFrameToAnchor(grayFrame, curMeans, pendingGray, pendingMeans, sampleW, sampleH, gridX, texScratch);
        if (cmpToPending.maxMeanDelta >= tileDiff || cmpToPending.maxTexDelta >= texTh) {
          // Continuous motion across both frames -> start new anchor at current frame
          resetAnchor(grayFrame, curMeans, frameIdx);
        } else {
          // Stepped into a new static state starting at pendingBreakIdx -> anchor there!
          resetAnchor(pendingGray, pendingMeans, pendingBreakIdx);
          if (cmpToPending.maxMeanDelta > peakMeanDelta) peakMeanDelta = cmpToPending.maxMeanDelta;
          if (cmpToPending.maxTexDelta > peakTexDelta) peakTexDelta = cmpToPending.maxTexDelta;
        }
      } else {
        // Snapped right back to original anchor -> swallow 1 isolated weak glitch (bounded by cooldown + per-run cap)
        peakMeanBeforeLastSwallow = peakMeanDelta;
        peakTexBeforeLastSwallow = peakTexDelta;
        lastWeakAnomalyIdx = pendingBreakIdx;
        runLastSwallowedIdx = pendingBreakIdx;
        swallowedInRun++;
        if (pendingPeakMean > peakMeanDelta) peakMeanDelta = pendingPeakMean;
        if (pendingPeakTex > peakTexDelta) peakTexDelta = pendingPeakTex;
        if (cmp.maxMeanDelta > peakMeanDelta) peakMeanDelta = cmp.maxMeanDelta;
        if (cmp.maxTexDelta > peakTexDelta) peakTexDelta = cmp.maxTexDelta;
        hasPendingBreak = false;
        pendingBreakIdx = -1;
        pendingPeakMean = 0;
        pendingPeakTex = 0;
      }
    }

    frameIdx++;
  }

  function finish() {
    if (frameIdx === 0) {
      throw new TileDetectError('EMPTY_FRAME_STREAM', 'Video decoder produced zero frames.');
    }
    if (hasPendingBreak) {
      // Weak deviation on the very last frame -> close previous static run cleanly at pendingBreakIdx
      closeFreeze(pendingBreakIdx, false);
    } else if (hasAnchor) {
      closeFreeze(frameIdx, true);
    }
    if (blackStartIdx >= 0) {
      closeBlack(frameIdx, true);
    }
    return {
      frameCount: frameIdx,
      sampledDuration: +(frameIdx / sampleFps).toFixed(3),
      sampleSize: [sampleW, sampleH],
      grid: [gridX, gridY],
      blacks,
      freezes
    };
  }

  return { pushFrame, finish, frameBytes };
}

// Feed arbitrary chunk stream into fixed pre-allocated 14,400-byte frame buffer (O(1) memory)
export async function consumeFrameStream(asyncIterable, analyzer, { signal = null, onFrame = null } = {}) {
  const frameBytes = analyzer.frameBytes;
  const frameBuf = Buffer.allocUnsafe(frameBytes);
  let fill = 0;

  for await (const rawChunk of asyncIterable) {
    if (signal && signal.aborted) {
      throw new TileDetectError('DETECT_ABORTED', 'Tile detection was aborted.');
    }
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
    let offset = 0;
    while (offset < chunk.length) {
      const need = frameBytes - fill;
      const take = Math.min(need, chunk.length - offset);
      chunk.copy(frameBuf, fill, offset, offset + take);
      fill += take;
      offset += take;
      if (fill === frameBytes) {
        analyzer.pushFrame(frameBuf);
        fill = 0;
        if (onFrame) onFrame();
      }
    }
  }

  if (fill !== 0) {
    throw new TileDetectError('TRUNCATED_FRAME', `Incomplete trailing frame (${fill}/${frameBytes} bytes).`);
  }
  return analyzer.finish();
}

// Full streaming FFmpeg runner with backpressure, bounded stderr, timeouts, and strict exit checks
export async function detectTileIntervals(videoPath, meta, opts = {}, { spawnFn = spawn, signal = null } = {}) {
  const sampleFps = opts.sampleFps ?? DEFAULT_SAMPLE_FPS;
  const tileDiff = opts.tileDiff ?? DEFAULT_TILE_DIFF;
  const freezeDur = opts.freezeDur ?? 0.5;
  const blackDur = opts.blackDur ?? 0.3;
  const blackPixTh = opts.blackPixTh ?? 0.06;

  const firstFrameTimeoutMs = opts.firstFrameTimeoutMs ?? 30_000;
  const stallTimeoutMs = opts.stallTimeoutMs ?? 30_000;
  const totalTimeoutMs = opts.totalTimeoutMs ?? 600_000;

  const geom = selectSampleGeometry(meta.width, meta.height, meta.rotationDeg || 0);
  const vMap = Number.isInteger(meta.videoStreamIndex) ? `0:${meta.videoStreamIndex}` : '0:v:0';
  const vf = `setpts=PTS-STARTPTS,fps=${sampleFps}:start_time=0,scale=${geom.sampleW}:${geom.sampleH}:flags=area:out_range=full,format=gray`;

  const ff = spawnFn('ffmpeg', [
    '-nostdin',
    '-hide_banner',
    '-loglevel', 'error',
    '-xerror',
    '-i', videoPath,
    '-map', vMap,
    '-vf', vf,
    '-an', '-sn', '-dn',
    '-f', 'rawvideo',
    'pipe:1'
  ], { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });

  // Bounded 64 KiB stderr buffer so noisy stderr can never cause OOM or deadlock
  const MAX_STDERR_BYTES = 64 * 1024;
  let stderrBytes = 0;
  let stderrTruncated = false;
  if (ff.stderr) {
    ff.stderr.on('data', (chunk) => {
      stderrBytes += chunk.length;
      if (stderrBytes > MAX_STDERR_BYTES) stderrTruncated = true;
    });
  }

  let settledError = null;
  let receivedFirstFrame = false;
  let timedOutReason = null;
  let firstTimer = null;
  let stallTimer = null;
  let totalTimer = null;

  const killChildSafely = () => {
    try { ff.kill('SIGTERM'); } catch { /* ignore */ }
    const fk = setTimeout(() => {
      try { ff.kill('SIGKILL'); } catch { /* ignore */ }
    }, 1500);
    if (fk.unref) fk.unref();
  };

  const triggerTimeout = (code, msg) => {
    if (!timedOutReason) {
      timedOutReason = new TileDetectError(code, msg);
      killChildSafely();
      if (ff.stdout && !ff.stdout.destroyed) ff.stdout.destroy(timedOutReason);
    }
  };

  const resetStallTimer = () => {
    if (stallTimer) clearTimeout(stallTimer);
    stallTimer = setTimeout(() => triggerTimeout('DETECT_TIMEOUT', 'FFmpeg frame stream stalled before completing next frame.'), stallTimeoutMs);
    if (stallTimer.unref) stallTimer.unref();
  };

  // Both first-frame and stall timers advance ONLY when a complete 14,400-byte frame finishes!
  const onFrame = () => {
    if (!receivedFirstFrame) {
      receivedFirstFrame = true;
      if (firstTimer) { clearTimeout(firstTimer); firstTimer = null; }
    }
    resetStallTimer();
  };

  firstTimer = setTimeout(() => {
    if (!receivedFirstFrame) triggerTimeout('DETECT_TIMEOUT', 'Timed out waiting for first complete decoded video frame.');
  }, firstFrameTimeoutMs);
  if (firstTimer.unref) firstTimer.unref();

  totalTimer = setTimeout(() => {
    triggerTimeout('DETECT_TIMEOUT', 'Tile detection exceeded total time budget.');
  }, totalTimeoutMs);
  if (totalTimer.unref) totalTimer.unref();

  const onAbort = () => {
    triggerTimeout('DETECT_ABORTED', 'Tile detection aborted by caller.');
  };
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }

  const closePromise = new Promise((resolve) => {
    ff.once('error', (err) => {
      settledError = new TileDetectError('DETECT_FAILED', `Failed to start FFmpeg tile stream (${err.code || 'SPAWN_ERROR'}).`);
      if (ff.stdout && !ff.stdout.destroyed) ff.stdout.destroy();
      resolve({ code: null, signal: null });
    });
    ff.once('close', (code, sig) => resolve({ code, signal: sig }));
  });

  const analyzer = createTileStreamAnalyzer({
    sampleW: geom.sampleW,
    sampleH: geom.sampleH,
    gridX: geom.gridX,
    gridY: geom.gridY,
    sampleFps,
    tileDiff,
    freezeDur,
    blackDur,
    blackPixTh
  });

  let streamResult = null;
  let streamErr = null;
  try {
    streamResult = await consumeFrameStream(ff.stdout, analyzer, { signal, onFrame });
  } catch (err) {
    streamErr = err;
    killChildSafely();
  }

  const exitInfo = await closePromise;

  if (firstTimer) clearTimeout(firstTimer);
  if (stallTimer) clearTimeout(stallTimer);
  if (totalTimer) clearTimeout(totalTimer);
  if (signal) signal.removeEventListener('abort', onAbort);

  if (timedOutReason) throw timedOutReason;
  if (settledError) throw settledError;
  if (exitInfo.signal) {
    throw new TileDetectError('DETECT_FAILED', `FFmpeg tile stream terminated by signal (${exitInfo.signal}).`);
  }
  if (exitInfo.code !== 0) {
    throw new TileDetectError('DETECT_FAILED', `FFmpeg tile detection exited with non-zero status (${exitInfo.code}).`);
  }
  if (streamErr) {
    if (streamErr instanceof TileDetectError) throw streamErr;
    throw new TileDetectError('DETECT_FAILED', 'Tile stream processing failed.');
  }

  // 1. Coverage gate: reject significantly truncated streams with INCOMPLETE_COVERAGE
  let reachedEof = true;
  if (Number.isFinite(meta.videoDuration) && meta.videoDuration > 0) {
    const minExpected = computeMinRequiredCoverage(meta.videoDuration, sampleFps);
    if (streamResult.sampledDuration < minExpected) {
      throw new TileDetectError(
        'INCOMPLETE_COVERAGE',
        `Decoded frame coverage (${streamResult.sampledDuration}s) fell short of required video coverage (${minExpected}s of ${meta.videoDuration}s).`
      );
    }
    // 2. Separate strict EOF gate: ONLY grant inferredEnd/EOF semantics when decoded tail reaches within ~2 frames of videoDuration!
    const minEof = computeMinEofCoverage(meta.videoDuration, sampleFps);
    reachedEof = streamResult.sampledDuration >= minEof;
    if (!reachedEof) {
      for (const f of streamResult.freezes) {
        if (f.inferredEnd) {
          f.inferredEnd = false;
          f.stoppedAtDecodedEnd = true;
        }
      }
      for (const b of streamResult.blacks) {
        if (b.inferredEnd) {
          b.inferredEnd = false;
          b.stoppedAtDecodedEnd = true;
        }
      }
    }
  }

  return {
    ...streamResult,
    reachedEof,
    stderrTruncated
  };
}
