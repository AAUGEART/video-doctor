#!/usr/bin/env node
// Video Doctor v0.3.3 — Tile Engine Specialized Regression Suite (T01–T08)
// Zero third-party dependencies (built-in node:test).
// Covers every algorithmic, streaming, geometry, black-threshold, and CLI-compatibility gate from Codex design review.

import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';

import {
  FRAME_BYTES,
  TileDetectError,
  selectSampleGeometry,
  isBlackFrame,
  createTileStreamAnalyzer,
  consumeFrameStream,
  detectTileIntervals
} from './tile-detector.mjs';
import {
  VideoDoctorError,
  mergeEvents,
  validateOptions,
  parseCliArgs,
  renderSingleHtml,
  probeMedia,
  probeMediaAsync
} from './video-doctor.mjs';

function makeSolidFrame(val, size = FRAME_BYTES) {
  const b = Buffer.alloc(size);
  b.fill(val);
  return b;
}

function setTileRect(buf, sampleW, tx, ty, val) {
  for (let dy = 0; dy < 5; dy++) {
    const y = ty * 5 + dy;
    for (let dx = 0; dx < 5; dx++) {
      buf[y * sampleW + (tx * 5 + dx)] = val;
    }
  }
}

function drawVerticalLineInTile(buf, sampleW, tx, ty, colOffset, bgVal, lineVal) {
  setTileRect(buf, sampleW, tx, ty, bgVal);
  for (let dy = 0; dy < 5; dy++) {
    const y = ty * 5 + dy;
    buf[y * sampleW + (tx * 5 + colOffset)] = lineVal;
  }
}

// =========================================================================
// T01: 1-frame weak glitch deglitching vs 2-frame real change vs periodic glitches
// =========================================================================
test('T01: isolated 1-frame weak glitch preserved, real 2-frame change breaks cleanly, periodic glitches not infinitely swallowed', () => {
  // 1) 7 static + 1 frame with weak +3 mean bump in 1 tile + 7 static -> 1 intact 15-frame freeze (1.0s)!
  const a1 = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  const base = makeSolidFrame(80);
  const weakGlitch = Buffer.from(base);
  setTileRect(weakGlitch, 160, 4, 4, 83); // mean delta = 3.0 (weak: >= 2.5, < strong 10.0)

  for (let i = 0; i < 7; i++) a1.pushFrame(base);
  a1.pushFrame(weakGlitch);
  for (let i = 0; i < 7; i++) a1.pushFrame(base);
  const r1 = a1.finish();
  assert.equal(r1.freezes.length, 1, `Isolated 1-frame weak glitch must not break freeze: ${JSON.stringify(r1.freezes)}`);
  assert.equal(r1.freezes[0].startFrame, 0);
  assert.equal(r1.freezes[0].endFrame, 15);
  assert.ok(r1.freezes[0].peakTileDelta >= 3, `Swallowed weak glitch delta must be reflected in peakTileDelta, got ${r1.freezes[0].peakTileDelta}`);

  // 2) 8 static + 2 frames with sustained +3 mean bump -> MUST break at frame 8!
  const a2 = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  for (let i = 0; i < 8; i++) a2.pushFrame(base);
  a2.pushFrame(weakGlitch);
  a2.pushFrame(weakGlitch);
  const r2 = a2.finish();
  assert.equal(r2.freezes.length, 1);
  assert.equal(r2.freezes[0].startFrame, 0);
  assert.equal(r2.freezes[0].endFrame, 8, 'Confirmed 2-frame change must backdate boundary to first changed frame');

  // 3) Periodic weak glitches every 2, 5, 6, 7 frames over 420 frames (28s) -> MUST emit ZERO freezes!
  for (const period of [2, 5, 6, 7]) {
    const ap = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
    for (let i = 0; i < 420; i++) {
      ap.pushFrame(i > 0 && i % period === 0 ? weakGlitch : base);
    }
    const rp = ap.finish();
    assert.equal(rp.freezes.length, 0, `Periodic weak glitches every ${period} frames must not emit fake freezes: ${JSON.stringify(rp.freezes)}`);
  }

  // 4) Longer-period weak glitches (every 15 & 20 frames over 420 frames = 28s) -> NEVER swallowed into one 28s freeze!
  for (const period of [15, 20]) {
    const ap = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
    for (let i = 0; i < 420; i++) {
      ap.pushFrame(i > 0 && i % period === 0 ? weakGlitch : base);
    }
    const rp = ap.finish();
    const maxDur = rp.freezes.reduce((m, f) => Math.max(m, f.end - f.start), 0);
    assert.ok(maxDur < 6.0, `Period-${period} weak glitches were swallowed too long (max freeze ${maxDur}s)`);
  }

  // 5) P1-01 (r2): Retroactive truncation at frame 10 (weak glitches at frames 10 & 15) MUST restore peakTileDelta=0 for [0,10)!
  const aRetro = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  for (let i = 0; i < 20; i++) {
    aRetro.pushFrame((i === 10 || i === 15) ? weakGlitch : base);
  }
  const rRetro = aRetro.finish();
  assert.equal(rRetro.freezes.length, 1);
  assert.equal(rRetro.freezes[0].startFrame, 0);
  assert.equal(rRetro.freezes[0].endFrame, 10);
  assert.equal(rRetro.freezes[0].peakTileDelta, 0, `Retroactively truncated [0,10) had identical frames and must report peakTileDelta=0, got ${rRetro.freezes[0].peakTileDelta}`);
});

// =========================================================================
// T02: Intra-tile high-contrast motion (mean unchanged!) & single-tile typing
// =========================================================================
test('T02: high-contrast line moving inside single 5x5 tile & single-tile typing must NOT be flagged as freeze', () => {
  // Moving vertical bar inside tile (10, 8): tile mean is IDENTICAL on every frame (1*200 + 4*40)/5 = 72!
  const a1 = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  for (let i = 0; i < 20; i++) {
    const f = makeSolidFrame(40);
    drawVerticalLineInTile(f, 160, 10, 8, i % 5, 40, 200);
    a1.pushFrame(f);
  }
  const r1 = a1.finish();
  assert.equal(r1.freezes.length, 0, `Intra-tile line motion was falsely frozen: ${JSON.stringify(r1.freezes)}`);

  // Single-tile typing (adding bright pixels every 3 frames in one tile)
  const a2 = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  const cur = makeSolidFrame(15);
  for (let i = 0; i < 30; i++) {
    if (i % 3 === 0) {
      const k = (i / 3) | 0;
      const tileX = 6 + ((k / 5) | 0);
      const px = k % 5;
      cur[(4 * 5 + 2) * 160 + (tileX * 5 + px)] = 230;
    }
    a2.pushFrame(cur);
  }
  const r2 = a2.finish();
  assert.equal(r2.freezes.length, 0, `Single-tile typing was falsely frozen: ${JSON.stringify(r2.freezes)}`);
});

// =========================================================================
// T03: Three distinct 1s static slides directly switching must stay 3 separate events (never merged to [0, 3])
// =========================================================================
test('T03: 3 distinct 1s static slides keep 3 separate intervals through mergeEvents(preserveFreezeBoundaries=true)', () => {
  const a = createTileStreamAnalyzer({ tileDiff: 2.5, freezeDur: 0.5 });
  const s1 = makeSolidFrame(40);
  const s2 = makeSolidFrame(110);
  const s3 = makeSolidFrame(180);
  for (let i = 0; i < 15; i++) a.pushFrame(s1);
  for (let i = 0; i < 15; i++) a.pushFrame(s2);
  for (let i = 0; i < 15; i++) a.pushFrame(s3);
  const raw = a.finish();
  assert.equal(raw.freezes.length, 3);

  const merged = mergeEvents(raw.blacks, raw.freezes, 3.0, { preserveFreezeBoundaries: true });
  assert.equal(merged.length, 3, `Slides were wrongly collapsed: ${JSON.stringify(merged)}`);
  assert.deepEqual(
    merged.map((e) => [e.start, e.end, e.position]),
    [[0, 1, 'opening'], [1, 2, 'middle'], [2, 3, 'ending']]
  );
});

// =========================================================================
// T04: Orientation-adaptive square 5x5 grid across 16:9, 9:16, rotated 90deg, 1:1
// =========================================================================
test('T04: orientation-adaptive 576-tile geometry across landscape, portrait, rotated, and square videos', () => {
  const gLand = selectSampleGeometry(1920, 1080, 0);
  assert.deepEqual([gLand.sampleW, gLand.sampleH, gLand.gridX, gLand.gridY], [160, 90, 32, 18]);

  const gPort = selectSampleGeometry(1080, 1920, 0);
  assert.deepEqual([gPort.sampleW, gPort.sampleH, gPort.gridX, gPort.gridY], [90, 160, 18, 32]);

  const gRot = selectSampleGeometry(1920, 1080, -90);
  assert.deepEqual([gRot.sampleW, gRot.sampleH, gRot.gridX, gRot.gridY], [90, 160, 18, 32]);

  const gSq = selectSampleGeometry(960, 960, 0);
  assert.deepEqual([gSq.sampleW, gSq.sampleH, gSq.gridX, gSq.gridY], [120, 120, 24, 24]);

  // Same 1-tile motion behaves identically on 9:16 portrait analyzer!
  const aPort = createTileStreamAnalyzer({ sampleW: 90, sampleH: 160, gridX: 18, gridY: 32, tileDiff: 2.5, freezeDur: 0.5 });
  for (let i = 0; i < 20; i++) {
    const f = makeSolidFrame(50);
    drawVerticalLineInTile(f, 90, 5, 10, i % 5, 50, 210);
    aPort.pushFrame(f);
  }
  assert.equal(aPort.finish().freezes.length, 0);
});

// =========================================================================
// T05: Exact integer frame-count duration boundary (zero -0.03 magic tolerance!) & opening/whole_clip UI roles
// =========================================================================
test('T05: exact integer frame duration gates (7 vs 8 frames at 0.5s, 8 vs 9 at 0.55s) and clip_start/eof UI captions', () => {
  // freezeDur = 0.5s at 15fps -> 7 frames (0.467s) MUST be rejected; 8 frames (0.533s) MUST be accepted!
  const a7 = createTileStreamAnalyzer({ freezeDur: 0.5 });
  for (let i = 0; i < 7; i++) a7.pushFrame(makeSolidFrame(70));
  assert.equal(a7.finish().freezes.length, 0);

  const a8 = createTileStreamAnalyzer({ freezeDur: 0.5 });
  for (let i = 0; i < 8; i++) a8.pushFrame(makeSolidFrame(70));
  assert.equal(a8.finish().freezes.length, 1);

  // freezeDur = 0.55s at 15fps -> 8 frames (0.533s) MUST be rejected (old -0.03 magic accepted it!), 9 frames (0.600s) accepted!
  const a55_8 = createTileStreamAnalyzer({ freezeDur: 0.55 });
  for (let i = 0; i < 8; i++) a55_8.pushFrame(makeSolidFrame(70));
  assert.equal(a55_8.finish().freezes.length, 0);

  const a55_9 = createTileStreamAnalyzer({ freezeDur: 0.55 });
  for (let i = 0; i < 9; i++) a55_9.pushFrame(makeSolidFrame(70));
  assert.equal(a55_9.finish().freezes.length, 1);

  // Whole-clip static event renders BOTH clip_start ("无前置帧") and eof_tail ("无恢复帧") + missing-frame placeholder!
  const html = renderSingleHtml({
    schema: 'video-doctor-analysis-v3',
    version: '0.3.0',
    params: { engine: 'tile', tileDiff: 2.5, sampleFps: 15, grid: [32, 18], freezeDur: 0.5, blackDur: 0.3, blackPixTh: 0.06 },
    meta: { file: 'clip-t05', videoDuration: 2.0, containerDuration: 2.0, audioDuration: null, hasAudio: false, width: 640, height: 360, videoCodec: 'h264', avgFps: 15, vfrStatus: 'cfr', isVfr: false, durationDiff: 0, durationMismatchWarning: false },
    events: [{
      id: 'E01', type: 'freeze', start: 0, end: 2.0, duration: 2.0, position: 'whole_clip', startsAtClipStart: true, inferredEnd: true,
      audioStatus: 'no_audio', audioActive: null, meanDb: null, maxDb: null,
      frames: {
        before: { t: 0, role: 'clip_start', uri: null },
        during: { t: 1.0, role: 'during', uri: 'data:image/jpeg;base64,AA==' },
        after: { t: 1.94, role: 'eof_tail', uri: 'data:image/jpeg;base64,AA==' }
      }
    }],
    baselineText: 'E01 freeze: 0.00s -> 2.00s',
    elapsedMs: 12
  });
  assert.ok(html.includes('片头起始 · 0.00s（无前置帧）'));
  assert.ok(html.includes('片尾末端 · 1.94s（持续至片尾，无恢复帧）'));
  assert.ok(html.includes('全片静止候选'));
  assert.ok(html.includes('截图获取失败'));
});

// =========================================================================
// T06: Exact full-range black-frame pixel threshold & 98% integer dark-pixel boundary
// =========================================================================
test('T06: full-range black threshold (th=0 rejects 16, th=0.06 maps to 15) and exact 98% pixel boundary', () => {
  assert.equal(isBlackFrame(makeSolidFrame(0), 0), true);
  assert.equal(isBlackFrame(makeSolidFrame(1), 0), false);
  assert.equal(isBlackFrame(makeSolidFrame(16), 0), false); // Old spike wrongly accepted 16!

  // blackPixTh = 0.06 -> floor(0.06 * 255) = 15
  assert.equal(isBlackFrame(makeSolidFrame(15), 0.06), true);
  assert.equal(isBlackFrame(makeSolidFrame(16), 0.06), false);

  // Exact 98% boundary on 14,400 pixels: 98% = 14,112 pixels
  const fExact = makeSolidFrame(10);
  for (let i = 0; i < 288; i++) fExact[i] = 200; // 14400 - 288 = 14112 = exactly 98.0%
  assert.equal(isBlackFrame(fExact, 0.06), true);

  const fUnder = Buffer.from(fExact);
  fUnder[288] = 200; // 14111/14400 = 97.993% < 98%
  assert.equal(isBlackFrame(fUnder, 0.06), false);
});

// =========================================================================
// T07: Exact integer-ms 60% black-overlap deduplication (59.9% / 60.0% / 60.1%)
// =========================================================================
test('T07: two-pointer integer-ms black overlap dedup at 59.9%, 60.0% (0.200..1.200 vs 0.467..1.067), and 60.1%', () => {
  // Codex exact counterexample: freeze [0.200, 1.200] (1000ms) + black [0.467, 1.067] (600ms = exact 60.0%) -> deduped!
  const mExact = mergeEvents(
    [{ type: 'black', start: 0.467, end: 1.067 }],
    [{ type: 'freeze', start: 0.2, end: 1.2 }],
    5.0,
    { preserveFreezeBoundaries: true }
  );
  assert.equal(mExact.length, 1);
  assert.equal(mExact[0].type, 'black');

  // 59.9% (599ms / 1000ms) -> freeze kept!
  const mUnder = mergeEvents(
    [{ type: 'black', start: 0.467, end: 1.066 }],
    [{ type: 'freeze', start: 0.2, end: 1.2 }],
    5.0,
    { preserveFreezeBoundaries: true }
  );
  assert.equal(mUnder.length, 2);

  // 60.1% (601ms / 1000ms) -> freeze deduped!
  const mOver = mergeEvents(
    [{ type: 'black', start: 0.467, end: 1.068 }],
    [{ type: 'freeze', start: 0.2, end: 1.2 }],
    5.0,
    { preserveFreezeBoundaries: true }
  );
  assert.equal(mOver.length, 1);
  assert.equal(mOver[0].type, 'black');
});

// =========================================================================
// T08: Arbitrary chunking, truncated frame, empty stream, non-zero exit, timeout, abort, option conflicts
// =========================================================================
test('T08: streaming frame assembly (arbitrary chunks, truncated/empty stream, exit!=0, timeout, abort) & CLI conflicts', async () => {
  // 1) Arbitrary 17-byte chunks produce exact same output as aligned frames
  const totalFrames = 12;
  const fullStreamBuf = Buffer.concat(Array.from({ length: totalFrames }, () => makeSolidFrame(90)));
  async function* oddChunks(buf, step) {
    for (let i = 0; i < buf.length; i += step) yield buf.subarray(i, Math.min(buf.length, i + step));
  }
  const rOdd = await consumeFrameStream(oddChunks(fullStreamBuf, 17), createTileStreamAnalyzer({ freezeDur: 0.5 }));
  assert.equal(rOdd.frameCount, 12);
  assert.equal(rOdd.freezes.length, 1);

  // 2) Empty stream (0 bytes) -> EMPTY_FRAME_STREAM
  await assert.rejects(
    () => consumeFrameStream(oddChunks(Buffer.alloc(0), 17), createTileStreamAnalyzer()),
    (err) => err instanceof TileDetectError && err.code === 'EMPTY_FRAME_STREAM'
  );

  // 3) Truncated stream (14,399 bytes & 1 full frame + 1 trailing byte) -> TRUNCATED_FRAME
  await assert.rejects(
    () => consumeFrameStream(oddChunks(Buffer.alloc(FRAME_BYTES - 1), 500), createTileStreamAnalyzer()),
    (err) => err instanceof TileDetectError && err.code === 'TRUNCATED_FRAME'
  );
  await assert.rejects(
    () => consumeFrameStream(oddChunks(Buffer.alloc(FRAME_BYTES + 1), 1000), createTileStreamAnalyzer()),
    (err) => err instanceof TileDetectError && err.code === 'TRUNCATED_FRAME'
  );

  // 4) Non-zero FFmpeg exit -> DETECT_FAILED (never returns 0-event success)
  const makeFakeChild = ({ exitCode = 0, chunks = [], stall = false }) => {
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.killed = false;
    child.kill = () => {
      child.killed = true;
      child.stdout.end();
      child.stderr.end();
      setImmediate(() => child.emit('close', null, 'SIGTERM'));
    };
    if (!stall) {
      setImmediate(() => {
        for (const c of chunks) child.stdout.write(c);
        child.stdout.end();
        child.stderr.write('simulated noisy error ' + 'x'.repeat(80_000));
        child.stderr.end();
        child.emit('close', exitCode, null);
      });
    }
    return child;
  };

  await assert.rejects(
    () => detectTileIntervals('mock.mp4', { width: 640, height: 360, videoDuration: 1 }, {}, {
      spawnFn: () => makeFakeChild({ exitCode: 1, chunks: [makeSolidFrame(50)] })
    }),
    (err) => err instanceof TileDetectError && err.code === 'DETECT_FAILED'
  );

  // 5) Timeout on stalled stream -> DETECT_TIMEOUT + child killed
  let stalledChild;
  await assert.rejects(
    () => detectTileIntervals('mock.mp4', { width: 640, height: 360, videoDuration: 1 }, { firstFrameTimeoutMs: 60 }, {
      spawnFn: () => { stalledChild = makeFakeChild({ stall: true }); return stalledChild; }
    }),
    (err) => err instanceof TileDetectError && err.code === 'DETECT_TIMEOUT'
  );
  assert.equal(stalledChild.killed, true);

  // 5b) P1-02: 1-byte immediate output then stall past firstFrameTimeoutMs -> MUST still timeout!
  let oneByteChild;
  await assert.rejects(
    () => detectTileIntervals('mock.mp4', { width: 640, height: 360, videoDuration: 1 }, { firstFrameTimeoutMs: 70, stallTimeoutMs: 500 }, {
      spawnFn: () => {
        oneByteChild = makeFakeChild({ stall: true });
        setImmediate(() => oneByteChild.stdout.write(Buffer.from([0x20])));
        return oneByteChild;
      }
    }),
    (err) => err instanceof TileDetectError && err.code === 'DETECT_TIMEOUT'
  );
  assert.equal(oneByteChild.killed, true);

  // 5c) P1-02: 1 complete frame followed by 1-byte dribbles every 15ms forever -> MUST hit stallTimeoutMs!
  let dribbleChild;
  let dribbleIv = null;
  await assert.rejects(
    () => detectTileIntervals('mock.mp4', { width: 640, height: 360, videoDuration: 1 }, { firstFrameTimeoutMs: 200, stallTimeoutMs: 80 }, {
      spawnFn: () => {
        dribbleChild = makeFakeChild({ stall: true });
        const origKill = dribbleChild.kill;
        dribbleChild.kill = () => {
          if (dribbleIv) { clearInterval(dribbleIv); dribbleIv = null; }
          origKill();
        };
        setImmediate(() => {
          dribbleChild.stdout.write(makeSolidFrame(60));
          dribbleIv = setInterval(() => {
            if (!dribbleChild.stdout.destroyed) dribbleChild.stdout.write(Buffer.from([0x20]));
          }, 15);
        });
        return dribbleChild;
      }
    }),
    (err) => err instanceof TileDetectError && err.code === 'DETECT_TIMEOUT'
  );
  if (dribbleIv) clearInterval(dribbleIv);
  assert.equal(dribbleChild.killed, true);

  // 5d) P0-04: Clean early EOF at 45s or 58.93s of a 60s clip -> MUST throw INCOMPLETE_COVERAGE!
  for (const badFrames of [675, 884]) {
    await assert.rejects(
      () => detectTileIntervals('mock60.mp4', { width: 640, height: 360, videoDuration: 60 }, {}, {
        spawnFn: () => makeFakeChild({ exitCode: 0, chunks: Array.from({ length: badFrames }, () => makeSolidFrame(50)) })
      }),
      (err) => err instanceof TileDetectError && err.code === 'INCOMPLETE_COVERAGE'
    );
  }

  // 5d-2) P0-04 (r2 + r3): 59.0s (885 frames) & 59.4s (891 frames) on 60s clip pass coverage BUT MUST NOT grant EOF / whole_clip,
  // AND must report endReason='decoded_stream_end' (never falsely claiming visual_change!)
  for (const shortTailFrames of [885, 891]) {
    const partialRes = await detectTileIntervals('mock60.mp4', { width: 640, height: 360, videoDuration: 60 }, {}, {
      spawnFn: () => makeFakeChild({ exitCode: 0, chunks: Array.from({ length: shortTailFrames }, () => makeSolidFrame(50)) })
    });
    assert.equal(partialRes.reachedEof, false, `${shortTailFrames} frames of 60s clip must NOT claim reachedEof`);
    assert.equal(partialRes.freezes[0].inferredEnd, false);
    assert.equal(partialRes.freezes[0].stoppedAtDecodedEnd, true);
    const mergedPartial = mergeEvents(partialRes.blacks, partialRes.freezes, 60, {
      preserveFreezeBoundaries: true,
      reachedEof: partialRes.reachedEof
    });
    assert.equal(mergedPartial[0].inferredEnd, false);
    assert.equal(mergedPartial[0].endReason, 'decoded_stream_end');
    assert.notEqual(mergedPartial[0].position, 'whole_clip');
    const partialHtml = renderSingleHtml({
      schema: 'video-doctor-analysis-v3',
      version: '0.3.3',
      params: { engine: 'tile', tileDiff: 2.5, sampleFps: 15, grid: [32, 18], freezeDur: 0.5, blackDur: 0.3, blackPixTh: 0.06 },
      meta: { file: 'clip-partial', videoDuration: 60, containerDuration: 60, audioDuration: null, hasAudio: false, width: 640, height: 360, videoCodec: 'h264', avgFps: 15, vfrStatus: 'cfr', isVfr: false, durationDiff: 0, durationMismatchWarning: false },
      events: [{
        ...mergedPartial[0],
        audioStatus: 'no_audio', audioActive: null, meanDb: null, maxDb: null,
        frames: {
          before: { t: 0, role: 'clip_start', uri: 'data:image/jpeg;base64,AA==' },
          during: { t: 29.5, role: 'during', uri: 'data:image/jpeg;base64,AA==' },
          after: { t: +(partialRes.sampledDuration - 0.06).toFixed(2), role: 'decoded_end_unverified', uri: 'data:image/jpeg;base64,AA==' }
        }
      }],
      baselineText: 'E01 freeze',
      elapsedMs: 10
    });
    assert.ok(partialHtml.includes('已解码末端'), 'Truncated tail frame must explicitly display decoded_end caption');
    assert.ok(!partialHtml.includes('画面变化后'), 'Truncated tail frame must NOT falsely claim visual change');
  }

  // 5d-3) P0-04 (r2): Full 900 frames (60.0s) on 60s clip cleanly grants reachedEof=true & whole_clip!
  const full60Res = await detectTileIntervals('mock60.mp4', { width: 640, height: 360, videoDuration: 60 }, {}, {
    spawnFn: () => makeFakeChild({ exitCode: 0, chunks: Array.from({ length: 900 }, () => makeSolidFrame(50)) })
  });
  assert.equal(full60Res.reachedEof, true);
  assert.equal(full60Res.freezes[0].inferredEnd, true);
  const mergedFull60 = mergeEvents(full60Res.blacks, full60Res.freezes, 60, {
    preserveFreezeBoundaries: true,
    reachedEof: full60Res.reachedEof
  });
  assert.equal(mergedFull60[0].position, 'whole_clip');
  assert.equal(mergedFull60[0].inferredEnd, true);

  // 5e) P0-04 defense-in-depth: mergeEvents must NEVER mark [0, 45] or [0, 59] on a 60s video as whole_clip / eof!
  for (const endSec of [45, 59.0, 59.4]) {
    const nonEofMerged = mergeEvents(
      [],
      [{ type: 'freeze', start: 0, end: endSec, startsAtClipStart: true, inferredEnd: true }],
      60,
      { preserveFreezeBoundaries: true }
    );
    assert.equal(nonEofMerged[0].inferredEnd, false);
    assert.notEqual(nonEofMerged[0].position, 'whole_clip');
  }

  // 6) AbortController cancellation -> DETECT_ABORTED (both tile stream AND pre-probe packet streaming!)
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 30);
  await assert.rejects(
    () => detectTileIntervals('mock.mp4', { width: 640, height: 360, videoDuration: 1 }, {}, {
      spawnFn: () => makeFakeChild({ stall: true }),
      signal: ac.signal
    }),
    (err) => err instanceof TileDetectError && err.code === 'DETECT_ABORTED'
  );

  let probePktChild;
  const acProbe = new AbortController();
  setTimeout(() => acProbe.abort(), 30);
  await assert.rejects(
    () => probeMediaAsync('mock.mp4', {}, {
      runner: () => ({
        status: 0,
        stdout: JSON.stringify({
          format: { duration: '10.0', size: '100' },
          streams: [{ index: 0, codec_type: 'video', codec_name: 'h264', width: 640, height: 360, r_frame_rate: '30/1', avg_frame_rate: '30/1', duration: '10.0' }]
        })
      }),
      spawnFn: () => { probePktChild = makeFakeChild({ stall: true }); return probePktChild; },
      signal: acProbe.signal
    }),
    (err) => err instanceof VideoDoctorError && err.code === 'DETECT_ABORTED'
  );
  assert.equal(probePktChild.killed, true);

  // 6b) P1-02: Audio + attached_pic cover-art stream ONLY -> MUST throw NO_VIDEO_STREAM (never select cover art!)
  const coverArtOnlyRunner = () => ({
    status: 0,
    stdout: JSON.stringify({
      format: { duration: '180.0', size: '4000000' },
      streams: [
        { index: 0, codec_type: 'audio', codec_name: 'mp3', duration: '180.0' },
        { index: 1, codec_type: 'video', codec_name: 'mjpeg', width: 600, height: 600, disposition: { attached_pic: 1 }, duration: '180.0' }
      ]
    })
  });
  assert.throws(
    () => probeMedia('album.mp3', {}, coverArtOnlyRunner),
    (err) => err instanceof VideoDoctorError && err.code === 'NO_VIDEO_STREAM'
  );
  await assert.rejects(
    () => probeMediaAsync('album.mp3', {}, { runner: coverArtOnlyRunner }),
    (err) => err instanceof VideoDoctorError && err.code === 'NO_VIDEO_STREAM'
  );

  // 7) CLI engine & threshold option conflicts + deprecation fallback
  assert.equal(validateOptions(parseCliArgs(['a.mp4'])).engine, 'tile');
  const dep = validateOptions(parseCliArgs(['a.mp4', '--noise', '-50dB']));
  assert.equal(dep.engine, 'legacy');
  assert.equal(dep.deprecatedNoiseFallback, true);

  for (const bad of [
    ['a.mp4', '--engine', 'tile', '--noise', '-50dB'],
    ['a.mp4', '--engine', 'legacy', '--tile-diff', '2.5'],
    ['a.mp4', '--tile-diff', '2.5', '--noise', '-50dB']
  ]) {
    assert.throws(
      () => validateOptions(parseCliArgs(bad)),
      (err) => err instanceof VideoDoctorError && err.code === 'OPTION_CONFLICT'
    );
  }
});
