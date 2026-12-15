#!/usr/bin/env node
// Video Doctor v0.3.3 Full Regression, Mandatory B02 High-Noise Gate & 60s A/B Blind Kit Builder
// Uses default streaming 'tile' engine (analyzeVideoAsync), exact integer-ms scoring, fixed canonical
// release-gate specs (12 dual cases + E01-E03 + A/B truth + <=300ms tolerance + strict tile engine),
// path-free error recording, and integer-ms cross-over blind A/B batch evaluator.

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { analyzeVideoAsync, renderSingleHtml, esc, VideoDoctorError, VERSION } from './video-doctor.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_LAB_ROOT = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(__dirname, 'video-doctor.mjs');

export const MAX_RELEASE_TOLERANCE_SEC = 0.3;
export const REQUIRED_DUAL_BENCHMARK_SPECS = Object.freeze([
  { id: 'V01a', file: 'V01a_single_freeze.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 3.0, end: 5.0, audioActive: true }] },
  { id: 'V01b', file: 'V01b_single_freeze.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 5.2, end: 6.8, audioActive: true }] },
  { id: 'V02a', file: 'V02a_double_freeze.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 2.0, end: 3.8, audioActive: true }, { type: 'freeze', start: 7.0, end: 9.0, audioActive: true }] },
  { id: 'V02b', file: 'V02b_double_freeze.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 1.5, end: 3.0, audioActive: true }, { type: 'freeze', start: 9.2, end: 11.0, audioActive: true }] },
  { id: 'V03a', file: 'V03a_title_card.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 8.0, end: 10.0, audioActive: false }] },
  { id: 'V03b', file: 'V03b_title_card.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 6.5, end: 9.0, audioActive: false }] },
  { id: 'V04a', file: 'V04a_black_gap.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'black', start: 4.2, end: 4.8, audioActive: true }] },
  { id: 'V04b', file: 'V04b_black_gap.mp4', expectVfr: false, expectMismatch: false, expected: [{ type: 'black', start: 6.4, end: 7.1, audioActive: true }] },
  { id: 'V05a', file: 'V05a_vfr_long_audio.mp4', expectVfr: true, expectMismatch: true, expected: [{ type: 'freeze', start: 2.5, end: 4.0, audioActive: true }] },
  { id: 'V05b', file: 'V05b_vfr_long_audio.mp4', expectVfr: true, expectMismatch: true, expected: [{ type: 'freeze', start: 1.8, end: 3.2, audioActive: true }] },
  { id: 'V06a', file: 'V06a_smooth_pan.mp4', expectVfr: false, expectMismatch: false, expected: [] },
  { id: 'V06b', file: 'V06b_smooth_pan.mp4', expectVfr: false, expectMismatch: false, expected: [] }
]);
export const REQUIRED_EDGE_CASE_SPECS = Object.freeze([
  { id: 'E01', file: '中文 目录 空格/测试 样片（中文 空格）.mp4', expected: [{ type: 'freeze', start: 2.0, end: 3.6, audioActive: true }] },
  { id: 'E02', file: 'E02_no_audio_freeze.mp4', expected: [{ type: 'freeze', start: 2.0, end: 3.5, audioActive: null }] },
  { id: 'E03', file: 'E03_short_1.5s.mp4', expected: [{ type: 'freeze', start: 0.4, end: 1.1, audioActive: true }] }
]);
export const REQUIRED_AB_SPECS = Object.freeze({
  clipX: {
    file: 'media/clip_x.mp4',
    answers: [
      { type: 'freeze', start: 9.0, end: 11.2, verdict: 'rework' },
      { type: 'black', start: 21.0, end: 21.6, verdict: 'rework' },
      { type: 'freeze', start: 31.5, end: 33.8, verdict: 'rework' },
      { type: 'freeze', start: 44.0, end: 47.0, verdict: 'intentional' }
    ]
  },
  clipY: {
    file: 'media/clip_y.mp4',
    answers: [
      { type: 'freeze', start: 12.5, end: 14.7, verdict: 'rework' },
      { type: 'black', start: 26.4, end: 27.0, verdict: 'rework' },
      { type: 'freeze', start: 38.0, end: 40.3, verdict: 'rework' },
      { type: 'freeze', start: 48.0, end: 51.0, verdict: 'intentional' }
    ]
  }
});
export const REQUIRED_DUAL_BENCHMARK_IDS = Object.freeze(REQUIRED_DUAL_BENCHMARK_SPECS.map((s) => s.id));
export const REQUIRED_EDGE_CASE_IDS = Object.freeze(REQUIRED_EDGE_CASE_SPECS.map((s) => s.id));
const EXPECTED_E04_STDERR_RE = /^\[VideoDoctor DEPENDENCY_MISSING\] Required tool "(?:ffmpeg|ffprobe)" was not found in PATH\. Please install FFmpeg \(which includes ffprobe\) and retry\.$/;

function canonicalEventListMatch(actualList, expectedList, { checkAudio = true, checkVerdict = false } = {}) {
  if (!Array.isArray(actualList) || actualList.length !== expectedList.length) return false;
  for (let i = 0; i < expectedList.length; i++) {
    const a = actualList[i];
    const e = expectedList[i];
    if (!a || typeof a !== 'object' || a.type !== e.type) return false;
    if (typeof a.start !== 'number' || !Number.isFinite(a.start)) return false;
    if (typeof a.end !== 'number' || !Number.isFinite(a.end)) return false;
    if (Math.round(a.start * 1000) !== Math.round(e.start * 1000)) return false;
    if (Math.round(a.end * 1000) !== Math.round(e.end * 1000)) return false;
    if (checkAudio && a.audioActive !== e.audioActive) return false;
    if (checkVerdict && a.verdict !== e.verdict) return false;
  }
  return true;
}

export function validateReleaseManifest(manifest) {
  if (!manifest || typeof manifest !== 'object') return false;

  // Enforce exact count, strict unique IDs (rejects duplicate IDs in ANY order!), and canonical specs
  if (!Array.isArray(manifest.dualBenchmark) || manifest.dualBenchmark.length !== REQUIRED_DUAL_BENCHMARK_SPECS.length) {
    return false;
  }
  const dualMap = new Map();
  for (const c of manifest.dualBenchmark) {
    if (!c || typeof c !== 'object' || typeof c.id !== 'string' || !c.id || dualMap.has(c.id)) {
      return false;
    }
    dualMap.set(c.id, c);
  }
  for (const spec of REQUIRED_DUAL_BENCHMARK_SPECS) {
    const item = dualMap.get(spec.id);
    if (!item || item.file !== spec.file || item.expectVfr !== spec.expectVfr || item.expectMismatch !== spec.expectMismatch) {
      return false;
    }
    if (!canonicalEventListMatch(item.expected, spec.expected, { checkAudio: true })) return false;
  }

  if (!Array.isArray(manifest.edgeCases) || manifest.edgeCases.length !== REQUIRED_EDGE_CASE_SPECS.length) {
    return false;
  }
  const edgeMap = new Map();
  for (const e of manifest.edgeCases) {
    if (!e || typeof e !== 'object' || typeof e.id !== 'string' || !e.id || edgeMap.has(e.id)) {
      return false;
    }
    edgeMap.set(e.id, e);
  }
  for (const spec of REQUIRED_EDGE_CASE_SPECS) {
    const item = edgeMap.get(spec.id);
    if (!item || item.file !== spec.file) return false;
    if (!canonicalEventListMatch(item.expected, spec.expected, { checkAudio: true })) return false;
  }

  for (const k of ['clipX', 'clipY']) {
    const item = manifest.abBlindTrial?.[k];
    const spec = REQUIRED_AB_SPECS[k];
    if (!item || item.file !== spec.file) return false;
    if (!canonicalEventListMatch(item.answers, spec.answers, { checkAudio: false, checkVerdict: true })) return false;
  }
  return true;
}

function parseArgs(argv) {
  let samplesDir = path.join(DEFAULT_LAB_ROOT, 'scratch', 'video-doctor-samples');
  let reportsDir = path.join(DEFAULT_LAB_ROOT, 'reports');
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--samples-dir' && argv[i + 1]) {
      samplesDir = path.resolve(argv[++i]);
    } else if (a === '--reports-dir' && argv[i + 1]) {
      reportsDir = path.resolve(argv[++i]);
    } else if (a === '--help' || a === '-h') {
      console.log('Usage: node run-benchmark.mjs [--samples-dir <dir>] [--reports-dir <dir>]');
      process.exit(0);
    } else {
      console.error('Unknown or incomplete CLI option.');
      process.exit(2);
    }
  }
  return { samplesDir, reportsDir };
}

function sanitizeBenchmarkError(err) {
  if (err instanceof VideoDoctorError) {
    return { code: err.code, message: err.message };
  }
  const code = (err && typeof err.code === 'string' && /^[A-Z0-9_]+$/.test(err.code)) ? err.code : 'RUNTIME_ERROR';
  return { code, message: `Operation failed (${code}; local path details suppressed).` };
}

export function scoreCase(res, expectedEvents, tolSec = 0.3) {
  const tolMs = Math.round(tolSec * 1000);
  const used = new Set();
  const matches = [];
  let missed = 0;
  let maxStartErrMs = 0;
  let maxEndErrMs = 0;

  for (const exp of expectedEvents) {
    const expStartMs = Math.round(exp.start * 1000);
    const expEndMs = Math.round(exp.end * 1000);
    let bestIdx = -1;
    let bestErrMs = Infinity;

    for (let i = 0; i < res.events.length; i++) {
      if (used.has(i)) continue;
      const det = res.events[i];
      if (det.type !== exp.type) continue;
      const seMs = Math.abs(Math.round(det.start * 1000) - expStartMs);
      const eeMs = Math.abs(Math.round(det.end * 1000) - expEndMs);
      const worstMs = Math.max(seMs, eeMs);
      if (seMs <= tolMs && eeMs <= tolMs && worstMs < bestErrMs) {
        bestErrMs = worstMs;
        bestIdx = i;
      }
    }

    if (bestIdx >= 0) {
      used.add(bestIdx);
      const det = res.events[bestIdx];
      const seMs = Math.abs(Math.round(det.start * 1000) - expStartMs);
      const eeMs = Math.abs(Math.round(det.end * 1000) - expEndMs);
      maxStartErrMs = Math.max(maxStartErrMs, seMs);
      maxEndErrMs = Math.max(maxEndErrMs, eeMs);
      matches.push({
        expected: `${exp.type} [${exp.start}, ${exp.end}]`,
        detected: `${det.type} [${det.start}, ${det.end}]`,
        startErr: +(seMs / 1000).toFixed(3),
        endErr: +(eeMs / 1000).toFixed(3),
        audioMatch: exp.audioActive === undefined ? true : det.audioActive === exp.audioActive,
        framesOk: Boolean(det.frames?.before?.uri && det.frames?.during?.uri && det.frames?.after?.uri)
      });
    } else {
      missed++;
    }
  }

  const falsePositives = res.events.length - used.size;
  return {
    matches,
    missed,
    falsePositives,
    maxStartErr: +(maxStartErrMs / 1000).toFixed(3),
    maxEndErr: +(maxEndErrMs / 1000).toFixed(3)
  };
}

// B02 (high-noise alls=8) is now a MANDATORY PASS GATE on default v0.3 tile engine!
export function evaluateBoundaryProbeResults({ b01, b02Tile, b02Legacy, b03, b04, tolSec = MAX_RELEASE_TOLERANCE_SEC }) {
  const effectiveTol = (Number.isFinite(tolSec) && tolSec > 0) ? Math.min(MAX_RELEASE_TOLERANCE_SEC, tolSec) : MAX_RELEASE_TOLERANCE_SEC;
  const probes = [];

  // B01: BGM title card [7.0, 10.0]
  if (b01 && b01.error) {
    probes.push({ id: 'B01', desc: '带持续 BGM 的片尾字幕卡（7.0–10.0s）', passed: false, error: b01.error, finding: `运行异常：${b01.errorMessage || b01.error}` });
  } else {
    const evs = b01?.events || [];
    const sc = scoreCase({ events: evs }, [{ type: 'freeze', start: 7.0, end: 10.0, audioActive: true }], effectiveTol);
    const matched = sc.missed === 0 && sc.falsePositives === 0 && sc.matches.length === 1;
    const ev0 = evs[0];
    const audioActive = ev0?.audioStatus === 'active';
    const eofOk = ev0?.inferredEnd === true;
    const framesOk = Boolean(ev0?.frames?.before?.uri && ev0?.frames?.during?.uri && ev0?.frames?.after?.uri);
    const engineOk = b01?.params?.engine === 'tile';
    const passed = engineOk && matched && audioActive && eofOk && framesOk;
    let finding;
    if (evs.length === 0) {
      finding = '实测漏检：实际检出 0 处，未检出片尾字幕卡。';
    } else if (passed) {
      finding = `实测检出 1 处片尾静止（${ev0.start}–${ev0.end}s），音频线索客观标为“声音持续（均值 ${ev0.meanDb} dB）”，3 帧提取完整且片尾第三帧标明无恢复帧；是否保留完全交由人工判定。`;
    } else {
      const reasons = [];
      if (!engineOk) reasons.push(`引擎非默认 tile（实际 ${b01?.params?.engine ?? 'unknown'}）`);
      if (!matched) reasons.push(`区间/数量不匹配（检出 ${evs.length} 处）`);
      if (!audioActive) reasons.push(`音频状态为 ${ev0?.audioStatus ?? 'unknown'}`);
      if (!eofOk) reasons.push('未触发片尾持续闭合（inferredEnd=false）');
      if (!framesOk) reasons.push('证据缩略图抽帧不完整');
      finding = `实测未通过：${reasons.join('；')}。`;
    }
    probes.push({
      id: 'B01',
      desc: '带持续 BGM 的片尾字幕卡（7.0–10.0s）',
      passed,
      framesOk,
      detected: evs.map((e) => ({ type: e.type, start: e.start, end: e.end, audioStatus: e.audioStatus, meanDb: e.meanDb, inferredEnd: e.inferredEnd })),
      finding
    });
  }

  // B02: Noisy freeze [3.0, 5.5] — MANDATORY PASS GATE on default tile engine!
  if (b02Tile && b02Tile.error) {
    probes.push({
      id: 'B02',
      desc: '带连续像素噪点（alls=8）的冻结（3.0–5.5s，v0.3 升级为必过硬门槛）',
      passed: false,
      error: b02Tile.error,
      finding: `运行异常：${b02Tile.errorMessage || b02Tile.error}`
    });
  } else {
    const tileEvs = b02Tile?.events || [];
    const legacyEvs = b02Legacy?.events || [];
    const engineOk = b02Tile?.params?.engine === 'tile';
    const sc = scoreCase({ events: tileEvs }, [{ type: 'freeze', start: 3.0, end: 5.5, audioActive: true }], effectiveTol);
    const framesOk = sc.matches.length === 1 && sc.matches[0].framesOk;
    const audioOk = sc.matches.length === 1 && sc.matches[0].audioMatch;
    const passed = engineOk && sc.missed === 0 && sc.falsePositives === 0 && framesOk && audioOk;
    const fmt = (arr) => arr.length === 0 ? '0 处（漏检）' : `${arr.length} 处（${arr.map((e) => `${e.type}[${e.start},${e.end}]`).join(', ')}）`;
    const finding = passed
      ? `通过（硬门槛达标）：默认分块引擎精准命中 ${fmt(tileEvs)}（最大误差 ±${Math.max(sc.maxStartErr, sc.maxEndErr).toFixed(3)}s，3 帧完整）；同片旧版全局 -50dB 检出 ${fmt(legacyEvs)}。`
      : `失败：${!engineOk ? `引擎必须为 tile（实际 ${b02Tile?.params?.engine ?? 'unknown'}）；` : ''}强噪点（alls=8）探针检出 ${fmt(tileEvs)}（missed=${sc.missed}, fp=${sc.falsePositives}, framesOk=${framesOk}, audioOk=${audioOk}），未满足 [3.0, 5.5] 必过硬门槛。`;
    probes.push({
      id: 'B02',
      desc: '带连续像素噪点（alls=8）的冻结（3.0–5.5s，v0.3 升级为必过硬门槛）',
      passed,
      engineOk,
      framesOk,
      tileDetected: tileEvs.map((e) => ({ type: e.type, start: e.start, end: e.end, audioStatus: e.audioStatus })),
      legacyMinus50dB: legacyEvs.map((e) => ({ type: e.type, start: e.start, end: e.end })),
      matches: sc.matches,
      finding
    });
  }

  // B03: Dark non-black scene control (expect 0)
  if (b03 && b03.error) {
    probes.push({ id: 'B03', desc: '暗色夜景移动画面对照（非纯黑）', passed: false, error: b03.error, finding: `运行异常：${b03.errorMessage || b03.error}` });
  } else {
    const evs = b03?.events || [];
    const engineOk = b03?.params?.engine === 'tile';
    const passed = engineOk && evs.length === 0;
    probes.push({
      id: 'B03',
      desc: '暗色夜景移动画面对照（非纯黑）',
      detectedCount: evs.length,
      detected: evs.map((e) => ({ type: e.type, start: e.start, end: e.end })),
      passed,
      finding: passed
        ? '通过：full-range 黑场阈值未对暗色非纯黑移动画面产生误报。'
        : (!engineOk ? `失败：引擎非默认 tile（实际 ${b03?.params?.engine ?? 'unknown'}）。` : `失败：产生 ${evs.length} 处误报（${evs.map((e) => `${e.type}[${e.start},${e.end}]`).join(', ')}）。`)
    });
  }

  // B04: 5fps low-fps animation control (expect 0)
  if (b04 && b04.error) {
    probes.push({ id: 'B04', desc: '5fps 低帧率步进动画对照（每 0.2s 换一帧）', passed: false, error: b04.error, finding: `运行异常：${b04.errorMessage || b04.error}` });
  } else {
    const evs = b04?.events || [];
    const engineOk = b04?.params?.engine === 'tile';
    const passed = engineOk && evs.length === 0;
    probes.push({
      id: 'B04',
      desc: '5fps 低帧率步进动画对照（每 0.2s 换一帧）',
      detectedCount: evs.length,
      detected: evs.map((e) => ({ type: e.type, start: e.start, end: e.end })),
      passed,
      finding: passed
        ? '通过：0.5s 静止门槛未对 5fps 正常步进动画产生误报。'
        : (!engineOk ? `失败：引擎非默认 tile（实际 ${b04?.params?.engine ?? 'unknown'}）。` : `失败：产生 ${evs.length} 处误报（${evs.map((e) => `${e.type}[${e.start},${e.end}]`).join(', ')}）。`)
    });
  }

  return probes;
}

export function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

export function validateAnswerKey(keyObj) {
  if (!keyObj || typeof keyObj !== 'object') return { ok: false, error: '答案文件不是有效对象' };
  for (const k of ['clipX', 'clipY']) {
    const item = keyObj[k];
    if (!item || !Array.isArray(item.answers) || item.answers.length === 0) {
      return { ok: false, error: `答案文件缺少非空 ${k}.answers` };
    }
    for (const ans of item.answers) {
      if (!ans || (ans.type !== 'freeze' && ans.type !== 'black')) {
        return { ok: false, error: `${k}.answers 包含非法事件类型` };
      }
      if (!(typeof ans.start === 'number' && typeof ans.end === 'number' && Number.isFinite(ans.start) && Number.isFinite(ans.end) && ans.end > ans.start)) {
        return { ok: false, error: `${k}.answers 包含非法起止时间` };
      }
      if (ans.verdict !== 'rework' && ans.verdict !== 'intentional') {
        return { ok: false, error: `${k}.answers 包含非法真值结论` };
      }
    }
  }
  return { ok: true, error: null };
}

export function evaluateAbBatch(recs, answerKey) {
  if (!Array.isArray(recs) || recs.length === 0) {
    return { gatePass: false, errors: ['复核记录列表为空'], summaryLines: ['复核记录列表为空'] };
  }
  const errors = [];
  const VALID_TRIALS = { AX: 'a', AY: 'a', BX: 'b', BY: 'b' };
  const VALID_VERDICTS = new Set(['rework', 'intentional', 'unsure']);

  let keyValid = false;
  if (answerKey !== null && answerKey !== undefined) {
    const kv = validateAnswerKey(answerKey);
    if (!kv.ok) {
      return { gatePass: false, errors: ['答案文件无效：' + kv.error], summaryLines: ['答案文件无效：' + kv.error] };
    }
    keyValid = true;
  }

  const timesAMs = [];
  const timesBMs = [];
  const trialCounts = { AX: 0, AY: 0, BX: 0, BY: 0 };
  const seenSessionIds = new Set();
  const seenSessionStarts = new Set();
  const seenRecordKeys = new Set();
  let totalMisCut = 0;
  let totalMissed = 0;
  let totalUnsure = 0;
  let accuracyChecked = 0;

  // Exact integer 2x-median helper (inline so evaluateAbBatch.toString() stays self-contained in HTML!)
  const medianTimes2Int = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 === 1 ? s[mid] * 2 : (s[mid - 1] + s[mid]);
  };

  recs.forEach((r, idx) => {
    const tag = '第 ' + (idx + 1) + ' 条';
    if (!r || typeof r !== 'object') { errors.push(tag + '不是有效对象'); return; }
    if (r.schema !== 'video-doctor-review-v2') { errors.push(tag + '缺少 schema=video-doctor-review-v2'); return; }
    if (r.blindMode !== true) { errors.push(tag + '（' + (r.trialId || '未知') + '）非盲测模式记录（blindMode 必须为 true）'); return; }
    const tid = String(r.trialId || '').toUpperCase();
    if (!Object.prototype.hasOwnProperty.call(VALID_TRIALS, tid)) {
      errors.push(tag + '（' + (r.trialId || '未知') + '）trialId 非法，必须为 AX/AY/BX/BY');
      return;
    }
    if (r.mode !== VALID_TRIALS[tid]) {
      errors.push(tag + '（' + tid + '）mode 与卷别不匹配（期望 ' + VALID_TRIALS[tid] + '）');
      return;
    }
    const sid = typeof r.sessionId === 'string' ? r.sessionId.trim() : '';
    if (sid.length < 8) {
      errors.push(tag + '（' + tid + '）缺少有效的稳定会话标识 sessionId');
      return;
    }
    if (seenSessionIds.has(sid)) {
      errors.push(tag + '（' + tid + '）与已有记录共享同一 sessionId（同一会话修订/重复导出不可重复计入）');
      return;
    }
    seenSessionIds.add(sid);

    if (!(typeof r.elapsedSec === 'number' && Number.isFinite(r.elapsedSec) && r.elapsedSec > 0)) {
      errors.push(tag + '（' + tid + '）耗时无效（必须为大于 0 的有限数）');
      return;
    }
    const openMs = typeof r.openedAt === 'string' ? Date.parse(r.openedAt) : NaN;
    const subMs = typeof r.submittedAt === 'string' ? Date.parse(r.submittedAt) : NaN;
    if (!Number.isFinite(openMs) || !Number.isFinite(subMs) || subMs <= openMs) {
      errors.push(tag + '（' + tid + '）缺少有效的打开/提交时间戳（拒绝未正式提交的草稿记录）');
      return;
    }
    // Reject importing multiple revisions from the same blind session even if sessionId were altered
    const sessionStartKey = tid + '|' + openMs;
    if (seenSessionStarts.has(sessionStartKey)) {
      errors.push(tag + '（' + tid + '）与已有记录共享同一卷别打开时间（同一会话改判前后记录不可重复计入）');
      return;
    }
    seenSessionStarts.add(sessionStartKey);

    // Exact integer-millisecond wall-clock consistency (<= 500ms rounding tolerance, zero IEEE-754 drift!)
    const wallSpanMs = subMs - openMs;
    const reportedMs = Math.round(r.elapsedSec * 1000);
    const wallSpanSec = wallSpanMs / 1000;
    if (Math.abs(wallSpanMs - reportedMs) > 500) {
      errors.push(tag + '（' + tid + '）elapsedSec（' + r.elapsedSec + 's）与打开至提交实际时间差（' + wallSpanSec.toFixed(2) + 's）偏差超过 0.5s 容差');
      return;
    }

    if (!(Number.isInteger(r.totalEvents) && r.totalEvents > 0)) {
      errors.push(tag + '（' + tid + '）totalEvents 必须为正整数（拒绝零事件记录）');
      return;
    }
    if (r.completedAll !== true || !Array.isArray(r.verdicts) || r.verdicts.length !== r.totalEvents) {
      errors.push(tag + '（' + tid + '）未完成全部区间判定或数量不一致');
      return;
    }
    const seenIds = new Set();
    for (const v of r.verdicts) {
      if (!v || typeof v.id !== 'string' || !v.id || seenIds.has(v.id)) {
        errors.push(tag + '（' + tid + '）存在缺失或重复的事件编号');
        return;
      }
      seenIds.add(v.id);
      if (!VALID_VERDICTS.has(v.verdict)) {
        errors.push(tag + '（' + tid + '）事件 ' + v.id + ' 结论无效');
        return;
      }
      if (!(typeof v.start === 'number' && typeof v.end === 'number' && Number.isFinite(v.start) && Number.isFinite(v.end) && v.end > v.start)) {
        errors.push(tag + '（' + tid + '）事件 ' + v.id + ' 起止时间非法');
        return;
      }
    }

    // Canonical key-order-independent content dedup (defeats JSON key reordering & ISO string formatting tricks)
    const canonVerdicts = r.verdicts
      .map((v) => [String(v.id), String(v.type), Math.round(Number(v.start) * 1000), Math.round(Number(v.end) * 1000), String(v.verdict)])
      .sort((a, b) => a[0].localeCompare(b[0]));
    const dedupKey = [tid, openMs, subMs, wallSpanMs, JSON.stringify(canonVerdicts)].join('|');
    if (seenRecordKeys.has(dedupKey)) {
      errors.push(tag + '（' + tid + '）属于重复导入的同一份复核记录，已拒收');
      return;
    }
    seenRecordKeys.add(dedupKey);

    if (keyValid) {
      const keySet = tid.endsWith('X') ? answerKey.clipX : answerKey.clipY;
      if (r.verdicts.length !== keySet.answers.length) {
        errors.push(tag + '（' + tid + '）事件总数（' + r.verdicts.length + '）与标准答案数量（' + keySet.answers.length + '）不一致');
        return;
      }
      const usedIdx = new Set();
      let misCut = 0;
      let missed = 0;
      let unsure = 0;
      for (const ans of keySet.answers) {
        const ansStartMs = Math.round(ans.start * 1000);
        const ansEndMs = Math.round(ans.end * 1000);
        let best = -1;
        let bestDiffMs = Infinity;
        for (let vi = 0; vi < r.verdicts.length; vi++) {
          if (usedIdx.has(vi)) continue;
          const v = r.verdicts[vi];
          if (v.type !== ans.type) continue;
          const dsMs = Math.abs(Math.round(v.start * 1000) - ansStartMs);
          const deMs = Math.abs(Math.round(v.end * 1000) - ansEndMs);
          if (dsMs <= 350 && deMs <= 350 && Math.max(dsMs, deMs) < bestDiffMs) {
            bestDiffMs = Math.max(dsMs, deMs);
            best = vi;
          }
        }
        if (best < 0) {
          errors.push(tag + '（' + tid + '）缺少与答案 ' + ans.type + '[' + ans.start + ',' + ans.end + '] 对应的独立判定项');
          return;
        }
        usedIdx.add(best);
        const v = r.verdicts[best];
        if (v.verdict === 'unsure') unsure++;
        if (ans.verdict === 'intentional' && v.verdict === 'rework') misCut++;
        if (ans.verdict === 'rework' && v.verdict !== 'rework') missed++;
      }
      if (usedIdx.size !== r.verdicts.length) {
        errors.push(tag + '（' + tid + '）存在无法与标准答案一一对应的多余事件');
        return;
      }
      accuracyChecked++;
      totalMisCut += misCut;
      totalMissed += missed;
      totalUnsure += unsure;
    }

    trialCounts[tid]++;
    // Always compute formal median from verified open-to-submit integer-ms wall-clock span!
    if (r.mode === 'a') timesAMs.push(wallSpanMs);
    else timesBMs.push(wallSpanMs);
  });

  if (errors.length > 0) {
    return {
      gatePass: false,
      errors,
      summaryLines: ['存在无效、重复或篡改记录，拒绝计算准入结论：', ...errors.map((e) => '- ' + e)]
    };
  }
  if (timesAMs.length === 0 || timesBMs.length === 0) {
    const msg = '数据不足：A 组有效记录 ' + timesAMs.length + ' 条，B 组有效记录 ' + timesBMs.length + ' 条（正式准入须交叉覆盖 AX/AY/BX/BY 全部四卷）。';
    return { gatePass: false, errors: [msg], summaryLines: [msg] };
  }

  const crossoverComplete = trialCounts.AX >= 1 && trialCounts.AY >= 1 && trialCounts.BX >= 1 && trialCounts.BY >= 1;
  const medAMs2 = medianTimes2Int(timesAMs);
  const medBMs2 = medianTimes2Int(timesBMs);
  const medA = medAMs2 / 2000;
  const medB = medBMs2 / 2000;
  const pct = ((medAMs2 - medBMs2) / medAMs2) * 100;
  // Exact integer cross-multiplication for >= 20% savings (medB <= 0.8 * medA <=> 5 * medB <= 4 * medA)
  const speedOk = medBMs2 * 5 <= medAMs2 * 4;
  const allChecked = keyValid && accuracyChecked === recs.length;
  const accuracyOk = allChecked && totalMisCut === 0 && totalMissed === 0;
  const gatePass = crossoverComplete && speedOk && accuracyOk;

  const timesA = timesAMs.map((ms) => ms / 1000);
  const timesB = timesBMs.map((ms) => ms / 1000);
  const coverageText = 'AX:' + trialCounts.AX + ' / AY:' + trialCounts.AY + ' / BX:' + trialCounts.BX + ' / BY:' + trialCounts.BY;
  const summaryLines = [
    '交叉排班覆盖：' + coverageText + '（' + (crossoverComplete ? '四卷齐全' : '交叉样本未齐，仅作非正式参考') + '）',
    'A 组有效盲测样本：' + timesA.length + ' 条，实际起止中位耗时 ' + medA.toFixed(2) + 's',
    'B 组有效盲测样本：' + timesB.length + ' 条，实际起止中位耗时 ' + medB.toFixed(2) + 's',
    '中位耗时降幅：' + pct.toFixed(2) + '%（门槛 ≥ 20.00%：' + (speedOk ? '达标' : '未达标') + '）',
    allChecked
      ? ('全量答案核对（' + accuracyChecked + '/' + recs.length + ' 条）：刻意字幕卡误剪 ' + totalMisCut + ' 次，异常漏判 ' + totalMissed + ' 次，无法判断 ' + totalUnsure + ' 次（' + (accuracyOk ? '准确率达标' : '准确率不达标') + '）')
      : '尚未载入有效答案文件，未完成全量一一对应核对（暂不可判为正式准入通过）。',
    '最终准入结论：' + (!allChecked
      ? '待补答案核对'
      : (!crossoverComplete
        ? '⚠️ 交叉样本未齐（须至少覆盖 AX/AY/BX/BY 全部四卷，当前仅作阶段参考，不可判正式通过）'
        : (gatePass ? '✅ 满足交叉排班、省时与准确率全部正式准入门槛' : '❌ 未达到正式准入标准，建议收缩为轻量 Skill')))
  ];

  return {
    gatePass, crossoverComplete, trialCounts, errors: [], timesA, timesB, medA, medB, pct,
    accuracyChecked, totalMisCut, totalMissed, totalUnsure, summaryLines
  };
}

function buildAbIndexHtml() {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Video Doctor · 60秒素材 A/B 交叉盲测套件</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#101114;color:#f3f0e8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;line-height:1.55}
  .wrap{max-width:980px;margin:0 auto;padding:28px 20px 56px}
  h1{margin:0 0 8px;font-size:22px}
  p{color:#b4b8c2;font-size:14px;margin:0 0 16px}
  .card{background:#181a20;border:1px solid #2b2d34;border-radius:10px;padding:18px;margin-bottom:16px}
  .grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-top:12px}
  a.btn{display:block;text-decoration:none;background:#22242a;color:#f3f0e8;border:1px solid #353844;padding:12px 14px;border-radius:8px;font-size:14px;font-weight:600}
  a.btn:hover{border-color:#41e2f9;background:#262933}
  a.btn span{display:block;font-size:12px;font-weight:400;color:#9ea3ae;margin-top:4px}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}
  th,td{padding:8px 10px;border-bottom:1px solid #262830;text-align:left}
  th{color:#9ea3ae}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:12px}
  input[type=number]{background:#111318;border:1px solid #353844;color:#f3f0e8;padding:7px 10px;border-radius:6px;width:130px;font-size:13px}
  textarea{width:100%;min-height:110px;background:#111318;border:1px solid #353844;color:#f3f0e8;padding:10px;border-radius:6px;font-family:Consolas,monospace;font-size:12px;margin-top:8px}
  button{background:#f3f0e8;color:#141518;border:none;padding:7px 14px;border-radius:6px;font-weight:600;cursor:pointer;font-size:13px}
  button.sec{background:#22242a;color:#f3f0e8;border:1px solid #353844}
  .file-btn{background:#22242a;color:#f3f0e8;border:1px solid #353844;padding:6px 12px;border-radius:6px;cursor:pointer;font-size:12px}
  .file-btn input{display:none}
  .res{margin-top:12px;font-size:13px;padding:10px 12px;border-radius:8px;background:#111318;border:1px solid #2b2d34;white-space:pre-wrap}
  .res.pass{border-color:#10b981;color:#a7f3d0}
  .res.fail{border-color:#ef4444;color:#fecaca}
</style></head><body><div class="wrap">
  <h1>Video Doctor · 60 秒等难度素材 A/B 交叉盲测套件（v${VERSION}）</h1>
  <p>盲测规则：入口隐藏异常数量；打开单卷即自动起表至提交（改判续计全程）；对照 A 卷与报告 B 卷使用完全相同的合并区间清单，且 A 卷不含任何缩略图、时间轴或音频线索 DOM。</p>

  <div class="card">
    <strong>交叉排班（消除顺序与熟悉度偏见，每人不重复看同一条片）</strong>
    <table>
      <thead><tr><th>复核人</th><th>先做（第 1 卷）</th><th>后做（第 2 卷）</th></tr></thead>
      <tbody>
        <tr><td>复核人 1</td><td>AX（素材 X · 纯时间对照 A）</td><td>BY（素材 Y · 三帧证据 B）</td></tr>
        <tr><td>复核人 2</td><td>BY（素材 Y · 三帧证据 B）</td><td>AX（素材 X · 纯时间对照 A）</td></tr>
        <tr><td>复核人 3</td><td>AY（素材 Y · 纯时间对照 A）</td><td>BX（素材 X · 三帧证据 B）</td></tr>
        <tr><td>复核人 4</td><td>BX（素材 X · 三帧证据 B）</td><td>AY（素材 Y · 纯时间对照 A）</td></tr>
      </tbody>
    </table>
    <div class="grid">
      <a class="btn" href="trial_AX.html" target="_blank">打开盲测卷 AX<span>素材 X（60s）· 纯时间戳对照 A</span></a>
      <a class="btn" href="trial_BX.html" target="_blank">打开盲测卷 BX<span>素材 X（60s）· 三帧证据报告 B</span></a>
      <a class="btn" href="trial_AY.html" target="_blank">打开盲测卷 AY<span>素材 Y（60s）· 纯时间戳对照 A</span></a>
      <a class="btn" href="trial_BY.html" target="_blank">打开盲测卷 BY<span>素材 Y（60s）· 三帧证据报告 B</span></a>
    </div>
  </div>

  <div class="card">
    <strong>正式盲测汇总核账（导入多份 blindMode=true 复核 JSON + 必须载入 answer-key.json 做全量一一对应核对）</strong>
    <p style="margin-top:6px;margin-bottom:8px;font-size:12px">正式准入硬条件：每条记录必须来自盲测卷（AX/AY/BX/BY）、含唯一 sessionId、已正式提交且无同会话修订重复导入、elapsedSec 与起止墙钟差 ≤ 0.5s、覆盖全部四卷交叉排班；B 组实际中位耗时较 A 组降低 ≥ 20%；且刻意字幕卡误剪 = 0、异常漏判 = 0。</p>
    <div class="row">
      <label class="file-btn">批量载入复核 JSON（可多选）<input type="file" accept=".json,application/json" multiple onchange="loadReviewFiles(this)"></label>
      <label class="file-btn">载入答案文件（answer-key.json）<input type="file" accept=".json,application/json" onchange="loadAnswerKey(this)"></label>
      <button onclick="evaluateBatch()">计算中位数与准入判定</button>
      <button class="sec" onclick="clearBatch()">清空</button>
    </div>
    <div id="keyStatus" style="font-size:12px;color:#9ea3ae;margin-top:8px">尚未载入答案文件（正式准入必须载入 answer-key.json 做全量一一对应校验）。</div>
    <textarea id="recordsInput" placeholder="可点击上方按钮批量载入 *_review.json，或直接粘贴 JSON 数组 [{...}, {...}]"></textarea>
    <div class="res" id="batchOut">等待导入盲测复核记录。</div>
  </div>

  <div class="card">
    <strong>单对耗时速算（仅作非正式参考，不可替代上方多组中位数与准确率核账）</strong>
    <div class="row">
      <label>A 组耗时(秒 &gt;0): <input id="tA" type="number" step="0.1" min="0.1" placeholder="例如 52.0"></label>
      <label>B 组耗时(秒 &gt;0): <input id="tB" type="number" step="0.1" min="0.1" placeholder="例如 24.5"></label>
      <label style="font-size:12px;color:#cbd5e1"><input id="chkDone" type="checkbox"> 已确认全部区间完成判定且零误剪/零漏判</label>
      <button onclick="calcSingle()">单对试算</button>
    </div>
    <div class="res" id="diffOut">输入有效正数秒数后点击试算。</div>
  </div>
</div>
<script>
let answerKey = null;
let loadedRecords = [];

${median.toString()}
${validateAnswerKey.toString()}
${evaluateAbBatch.toString()}

function loadReviewFiles(input){
  const files = Array.from(input.files || []);
  if(!files.length) return;
  Promise.all(files.map(f => f.text().then(t => JSON.parse(t)))).then(list => {
    loadedRecords = loadedRecords.concat(list);
    document.getElementById('recordsInput').value = JSON.stringify(loadedRecords, null, 2);
  }).catch(() => {
    const out = document.getElementById('batchOut');
    out.className = 'res fail';
    out.textContent = '读取复核 JSON 失败：请确认选择的是有效的 video-doctor-review-v2 JSON 文件。';
  });
}
function loadAnswerKey(input){
  const f = input.files && input.files[0];
  if(!f) return;
  f.text().then(t => {
    const parsed = JSON.parse(t);
    const v = validateAnswerKey(parsed);
    if(!v.ok){
      answerKey = null;
      document.getElementById('keyStatus').textContent = '答案文件校验失败：' + v.error;
      return;
    }
    answerKey = parsed;
    document.getElementById('keyStatus').textContent = '已载入有效答案文件：将对全部盲测记录执行一一对应校验（误剪/漏判/增删/重复导入拦截）。';
  }).catch(() => {
    answerKey = null;
    document.getElementById('keyStatus').textContent = '答案文件解析失败，请检查 JSON 格式。';
  });
}
function clearBatch(){
  loadedRecords = [];
  document.getElementById('recordsInput').value = '';
  const out = document.getElementById('batchOut');
  out.className = 'res';
  out.textContent = '已清空。';
}
function evaluateBatch(){
  const out = document.getElementById('batchOut');
  let recs;
  try {
    const raw = document.getElementById('recordsInput').value.trim();
    if(!raw) throw new Error('EMPTY');
    const parsed = JSON.parse(raw);
    recs = Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    out.className = 'res fail';
    out.textContent = 'JSON 格式无效或为空。请导入或粘贴复核记录数组。';
    return;
  }
  const res = evaluateAbBatch(recs, answerKey);
  out.className = 'res ' + (res.gatePass ? 'pass' : 'fail');
  out.textContent = res.summaryLines.join('\\n');
}
function calcSingle(){
  const out = document.getElementById('diffOut');
  const a = parseFloat(document.getElementById('tA').value);
  const b = parseFloat(document.getElementById('tB').value);
  const chk = document.getElementById('chkDone').checked;
  if(!(Number.isFinite(a) && a > 0) || !(Number.isFinite(b) && b > 0)){
    out.className = 'res fail';
    out.textContent = '拒绝计算：A 组与 B 组耗时均必须为大于 0 的有限秒数。';
    return;
  }
  if(!chk){
    out.className = 'res fail';
    out.textContent = '请先勾选确认全部区间已完成判定且刻意字幕卡零误剪、零漏判。';
    return;
  }
  const aMs = Math.round(a * 1000);
  const bMs = Math.round(b * 1000);
  const pct = ((aMs - bMs) / aMs) * 100;
  const ok20 = bMs * 5 <= aMs * 4;
  out.className = 'res ' + (ok20 ? 'pass' : 'fail');
  out.textContent = '单对试算（非正式准入）：耗时降低 ' + pct.toFixed(1) + '%（' + (ok20 ? '单对达 20% 线，正式准入仍须上方多组中位数与答案核对' : '未达 20% 线') + '）';
}
</script></body></html>`;
}

export async function runFullBenchmark({
  samplesDir,
  reportsDir,
  analyzeFn = analyzeVideoAsync,
  writeFileFn = (p, content) => fs.writeFileSync(p, content, 'utf8'),
  spawnFn = spawnSync
}) {
  const abDir = path.join(reportsDir, 'ab-blind-kit');
  let manifest;
  try {
    fs.mkdirSync(reportsDir, { recursive: true });
    fs.mkdirSync(abDir, { recursive: true });
    manifest = JSON.parse(fs.readFileSync(path.join(samplesDir, 'manifest.json'), 'utf8'));
  } catch (err) {
    const se = sanitizeBenchmarkError(err);
    return {
      version: VERSION,
      runAt: new Date().toISOString(),
      overallPassed: false,
      setupError: se.code,
      setupErrorMessage: se.message
    };
  }
  // Fixed release-gate invariants: tolerance hard-capped at 300ms, full canonical manifest specs verified
  const rawTol = Number(manifest.toleranceSec);
  const tol = (Number.isFinite(rawTol) && rawTol > 0) ? Math.min(MAX_RELEASE_TOLERANCE_SEC, rawTol) : MAX_RELEASE_TOLERANCE_SEC;
  const dualList = Array.isArray(manifest.dualBenchmark) ? manifest.dualBenchmark : [];
  const edgeList = Array.isArray(manifest.edgeCases) ? manifest.edgeCases : [];
  const requiredCasesPresent = validateReleaseManifest(manifest);

  const report = {
    version: VERSION,
    engine: 'tile',
    runAt: new Date().toISOString(),
    toleranceSec: tol,
    requiredCasesPresent,
    overallPassed: false,
    showcaseWritten: false,
    dualBenchmark: { totalCases: 0, passedCases: 0, totalExpected: 0, totalMatched: 0, totalMissed: 0, totalFP: 0, maxStartErr: 0, maxEndErr: 0, cases: [] },
    edgeCases: { total: 0, passed: 0, cases: [] },
    boundaryProbes: [],
    abBlindKit: {
      clipXEvents: 0, clipYEvents: 0,
      clipXPassed: false, clipYPassed: false,
      clipXFramesOk: false, clipYFramesOk: false,
      clipXAudioOk: false, clipYAudioOk: false,
      indexGenerated: false,
      allReportsWritten: false,
      clipXDetected: [], clipXMatches: [],
      clipYDetected: [], clipYMatches: [],
      reportsGenerated: []
    }
  };

  // 1. Run 12 Dual-Variant Benchmark Cases (V01a..V06b)
  for (const c of dualList) {
    report.dualBenchmark.totalCases++;
    report.dualBenchmark.totalExpected += c.expected.length;
    try {
      const fullPath = path.join(samplesDir, c.file);
      const res = await analyzeFn(fullPath, { label: c.id });
      writeFileFn(path.join(reportsDir, `${c.id}_report.html`), renderSingleHtml(res, { trialId: c.id }));
      writeFileFn(path.join(reportsDir, `${c.id}_baseline_a.txt`), res.baselineText);

      const sc = scoreCase(res, c.expected, tol);
      const engineOk = res.params?.engine === 'tile';
      const vfrOk = res.meta.isVfr === c.expectVfr;
      const mismatchOk = res.meta.durationMismatchWarning === c.expectMismatch;
      const framesOk = sc.matches.every((m) => m.framesOk);
      const audioOk = sc.matches.every((m) => m.audioMatch);
      const passed = engineOk && sc.missed === 0 && sc.falsePositives === 0 && vfrOk && mismatchOk && framesOk && audioOk;

      if (passed) report.dualBenchmark.passedCases++;
      report.dualBenchmark.totalMatched += sc.matches.length;
      report.dualBenchmark.totalMissed += sc.missed;
      report.dualBenchmark.totalFP += sc.falsePositives;
      report.dualBenchmark.maxStartErr = Math.max(report.dualBenchmark.maxStartErr, sc.maxStartErr);
      report.dualBenchmark.maxEndErr = Math.max(report.dualBenchmark.maxEndErr, sc.maxEndErr);
      report.dualBenchmark.cases.push({
        id: c.id,
        desc: c.desc,
        passed,
        engine: res.params?.engine,
        elapsedMs: res.elapsedMs,
        videoDuration: res.meta.videoDuration,
        audioDuration: res.meta.audioDuration,
        durationDiff: res.meta.durationDiff,
        vfrStatus: res.meta.vfrStatus,
        isVfr: res.meta.isVfr,
        durationMismatchWarning: res.meta.durationMismatchWarning,
        expectedCount: c.expected.length,
        detectedCount: res.events.length,
        missed: sc.missed,
        falsePositives: sc.falsePositives,
        maxErr: Math.max(sc.maxStartErr, sc.maxEndErr),
        matches: sc.matches
      });
    } catch (err) {
      const se = sanitizeBenchmarkError(err);
      report.dualBenchmark.totalMissed += c.expected.length;
      report.dualBenchmark.cases.push({
        id: c.id,
        desc: c.desc,
        passed: false,
        error: se.code,
        errorMessage: se.message
      });
    }
  }

  // 2. Run Media Edge Cases + CLI Security/Error Edge Cases (E01..E05)
  for (const e of edgeList) {
    report.edgeCases.total++;
    try {
      const fullPath = path.join(samplesDir, e.file);
      const res = await analyzeFn(fullPath, { label: e.id });
      const sc = scoreCase(res, e.expected, tol);
      const engineOk = res.params?.engine === 'tile';
      const passed = engineOk && sc.missed === 0 && sc.falsePositives === 0 && sc.matches.every((m) => m.framesOk && m.audioMatch);
      if (passed) report.edgeCases.passed++;
      report.edgeCases.cases.push({
        id: e.id,
        desc: e.desc,
        passed,
        engine: res.params?.engine,
        elapsedMs: res.elapsedMs,
        hasAudio: res.meta.hasAudio,
        videoDuration: res.meta.videoDuration,
        matches: sc.matches,
        missed: sc.missed,
        falsePositives: sc.falsePositives
      });
    } catch (err) {
      const se = sanitizeBenchmarkError(err);
      report.edgeCases.cases.push({
        id: e.id,
        desc: e.desc,
        passed: false,
        error: se.code,
        errorMessage: se.message
      });
    }
  }

  // E04: Missing FFmpeg clean error test (empty PATH) — strictly match fixed message, NEVER record raw stderr!
  {
    report.edgeCases.total++;
    const res = spawnFn(process.execPath, [CLI_PATH, path.join(samplesDir, 'V01a_single_freeze.mp4')], {
      encoding: 'utf8',
      env: { PATH: '' }
    });
    const stderr = (res.stderr || '').trim();
    const passed = res.status === 2 && EXPECTED_E04_STDERR_RE.test(stderr);
    if (passed) report.edgeCases.passed++;
    report.edgeCases.cases.push({
      id: 'E04',
      desc: '缺少 FFmpeg 时的清晰报错（严格匹配固定文案，禁止写入原始 stderr）',
      passed,
      exitCode: res.status,
      errorCategory: passed ? 'DEPENDENCY_MISSING' : 'UNEXPECTED_OR_UNSAFE_STDERR',
      message: passed
        ? 'DEPENDENCY_MISSING_CLEAN'
        : 'Unexpected or unsafe stderr output (raw text suppressed)'
    });
  }

  // E05: Multi-vector unsafe --video-src rejection (including underscore/seamless/Stripe keys & assignment secrets)
  {
    report.edgeCases.total++;
    const vectors = [
      ['file:', '//', '/D:', '/secret/video.mp4'].join(''),
      '../escape.mp4',
      '%2e%2e/escape.mp4',
      '..\\escape.mp4',
      '\\/evil.invalid/a.mp4',
      'javascript:alert(1)',
      'ht\ttp://evil.invalid/a.mp4',
      'media/take_' + ['sk', 'proj', '1234567890abcdef'].join('-') + '.mp4',
      'media/take' + ['sk', 'proj', '1234567890abcdef'].join('-') + '.mp4',
      'media/take_' + ['sk', 'live', '1234567890abcdef'].join('_') + '.mp4',
      'media/take_' + ['api', 'secret'].join('_') + '=abc$!def999.mp4'
    ];
    const probeOut = path.join(reportsDir, '_should_not_exist.html');
    const results = [];
    for (const vec of vectors) {
      const r = spawnFn(process.execPath, [
        CLI_PATH,
        path.join(samplesDir, 'V01a_single_freeze.mp4'),
        '--out', probeOut,
        '--video-src', vec
      ], { encoding: 'utf8' });
      results.push({
        blocked: r.status === 2 && (r.stderr || '').includes('UNSAFE_VIDEO_SRC') && !fs.existsSync(probeOut),
        exitCode: r.status
      });
    }
    const passed = results.every((x) => x.blocked);
    if (passed) report.edgeCases.passed++;
    report.edgeCases.cases.push({
      id: 'E05',
      desc: '多向量阻断 --video-src（file://、../、%2e%2e、反斜杠、协议头、控制字符、下划线与无缝粘连密钥）',
      passed,
      vectorsTested: vectors.length,
      vectorsBlocked: results.filter((x) => x.blocked).length
    });
  }

  // 3. Run 4 Real-World Boundary Probes (B01..B04) — EACH in its OWN independent try/catch!
  const runProbeSafe = async (fn) => {
    try {
      return await fn();
    } catch (err) {
      const se = sanitizeBenchmarkError(err);
      return { error: se.code, errorMessage: se.message };
    }
  };

  const b01Res = await runProbeSafe(async () => {
    const r = await analyzeFn(path.join(samplesDir, 'B01_bgm_title_card.mp4'), { label: 'B01' });
    writeFileFn(path.join(reportsDir, 'B01_bgm_title_card_report.html'), renderSingleHtml(r, { trialId: 'B01' }));
    return r;
  });
  const b02TileRes = await runProbeSafe(async () => {
    const r = await analyzeFn(path.join(samplesDir, 'B02_noisy_freeze_probe.mp4'), { label: 'B02-tile' });
    writeFileFn(path.join(reportsDir, 'B02_noisy_freeze_report.html'), renderSingleHtml(r, { trialId: 'B02' }));
    return r;
  });
  const b02LegacyRes = await runProbeSafe(() => analyzeFn(path.join(samplesDir, 'B02_noisy_freeze_probe.mp4'), { label: 'B02-legacy', engine: 'legacy', freezeNoise: '-50dB' }));
  const b03Res = await runProbeSafe(() => analyzeFn(path.join(samplesDir, 'B03_dark_scene_control.mp4'), { label: 'B03' }));
  const b04Res = await runProbeSafe(() => analyzeFn(path.join(samplesDir, 'B04_low_fps_5fps_anim.mp4'), { label: 'B04' }));

  report.boundaryProbes = evaluateBoundaryProbeResults({
    b01: b01Res,
    b02Tile: b02TileRes,
    b02Legacy: b02LegacyRes,
    b03: b03Res,
    b04: b04Res,
    tolSec: tol
  });

  // 4. Build 60-Second Equal-Difficulty A/B Blind Review Kit (AX, AY, BX, BY + Hub index.html)
  try {
    const resX = await analyzeFn(path.join(abDir, 'media', 'clip_x.mp4'), { label: 'clip-X' });
    const resY = await analyzeFn(path.join(abDir, 'media', 'clip_y.mp4'), { label: 'clip-Y' });
    const expX = manifest.abBlindTrial.clipX.answers.map((a) => ({ type: a.type, start: a.start, end: a.end, audioActive: true }));
    const expY = manifest.abBlindTrial.clipY.answers.map((a) => ({ type: a.type, start: a.start, end: a.end, audioActive: true }));
    const scX = scoreCase(resX, expX, tol);
    const scY = scoreCase(resY, expY, tol);

    report.abBlindKit.clipXEvents = resX.events.length;
    report.abBlindKit.clipYEvents = resY.events.length;
    report.abBlindKit.clipXFramesOk = scX.matches.length === expX.length && scX.matches.every((m) => m.framesOk);
    report.abBlindKit.clipYFramesOk = scY.matches.length === expY.length && scY.matches.every((m) => m.framesOk);
    report.abBlindKit.clipXAudioOk = scX.matches.length === expX.length && scX.matches.every((m) => m.audioMatch);
    report.abBlindKit.clipYAudioOk = scY.matches.length === expY.length && scY.matches.every((m) => m.audioMatch);
    report.abBlindKit.clipXPassed = resX.params?.engine === 'tile' && scX.missed === 0 && scX.falsePositives === 0 && report.abBlindKit.clipXFramesOk && report.abBlindKit.clipXAudioOk;
    report.abBlindKit.clipYPassed = resY.params?.engine === 'tile' && scY.missed === 0 && scY.falsePositives === 0 && report.abBlindKit.clipYFramesOk && report.abBlindKit.clipYAudioOk;
    report.abBlindKit.clipXDetected = resX.events.map((e) => ({ id: e.id, type: e.type, start: e.start, end: e.end, audioStatus: e.audioStatus, meanDb: e.meanDb }));
    report.abBlindKit.clipXMatches = scX.matches;
    report.abBlindKit.clipYDetected = resY.events.map((e) => ({ id: e.id, type: e.type, start: e.start, end: e.end, audioStatus: e.audioStatus, meanDb: e.meanDb }));
    report.abBlindKit.clipYMatches = scY.matches;

    const abFiles = [
      ['trial_AX.html', resX, 'media/clip_x.mp4', 'a', 'AX', '盲测卷 AX（60s 素材 X · 纯时间对照 A）'],
      ['trial_BX.html', resX, 'media/clip_x.mp4', 'b', 'BX', '盲测卷 BX（60s 素材 X · 三帧证据报告 B）'],
      ['trial_AY.html', resY, 'media/clip_y.mp4', 'a', 'AY', '盲测卷 AY（60s 素材 Y · 纯时间对照 A）'],
      ['trial_BY.html', resY, 'media/clip_y.mp4', 'b', 'BY', '盲测卷 BY（60s 素材 Y · 三帧证据报告 B）']
    ];
    for (const [fname, res, relVideo, mode, tid, title] of abFiles) {
      writeFileFn(
        path.join(abDir, fname),
        renderSingleHtml(res, { videoSrc: relVideo, blindMode: true, modeDefault: mode, trialId: tid, trialLabel: title })
      );
      report.abBlindKit.reportsGenerated.push(fname);
    }
    writeFileFn(path.join(abDir, 'index.html'), buildAbIndexHtml());
    report.abBlindKit.indexGenerated = true;
    report.abBlindKit.allReportsWritten = report.abBlindKit.reportsGenerated.length === 4 && report.abBlindKit.indexGenerated;
  } catch (err) {
    const se = sanitizeBenchmarkError(err);
    report.abBlindKit.error = se.code;
    report.abBlindKit.errorMessage = se.message;
    report.abBlindKit.allReportsWritten = false;
  }

  // 5. Rebuild clean privacy-safe 12-case Showcase HTML
  const navBtns = report.dualBenchmark.cases.map((c, i) =>
    `<button class="case-btn ${i === 0 ? 'active' : ''}" onclick="selectCase(${i},this)">${esc(c.id)} ${c.passed ? '✓' : '✗'}</button>`
  ).join('');
  const summaryRows = report.dualBenchmark.cases.map((c) => `
  <tr>
    <td><strong>${esc(c.id)}</strong></td>
    <td>${esc(c.desc)}</td>
    <td>${c.expectedCount ?? '—'} / ${c.detectedCount ?? '—'}</td>
    <td>${c.missed ?? '—'} / ${c.falsePositives ?? '—'}</td>
    <td>${c.matches && c.matches.length ? '±' + c.maxErr.toFixed(3) + 's' : '—'}</td>
    <td>${c.elapsedMs ?? '—'} ms</td>
    <td><span class="st ${c.passed ? 'pass' : 'fail'}">${c.passed ? '通过' : '未过'}</span></td>
  </tr>`).join('');
  const iframes = report.dualBenchmark.cases.map((c, i) =>
    `<iframe class="case-frame ${i === 0 ? '' : 'hidden'}" id="frame-${i}" src="${esc(c.id)}_report.html" title="${esc(c.id)}"></iframe>`
  ).join('');

  const showcaseHtml = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Video Doctor v${VERSION} · 分块局部检测 12 例回归看板</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#101114;color:#f3f0e8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif}
  .top{max-width:1200px;margin:0 auto;padding:22px 20px 14px}
  h1{margin:0 0 6px;font-size:20px}
  .meta{font-size:13px;color:#9ea3ae;margin-bottom:14px}
  .meta a{color:#41e2f9}
  table{width:100%;border-collapse:collapse;font-size:13px;background:#181a20;border:1px solid #2b2d34;border-radius:8px;overflow:hidden;margin-bottom:16px}
  th,td{padding:8px 12px;border-bottom:1px solid #262830;text-align:left}
  th{color:#9ea3ae;font-weight:600;background:#14161b}
  tr:last-child td{border-bottom:none}
  .st{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}
  .st.pass{background:rgba(16,185,129,0.18);color:#6ee7b7}
  .st.fail{background:rgba(239,68,68,0.18);color:#fca5a5}
  .tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
  .case-btn{background:#1c1e24;color:#d6d8df;border:1px solid #30333d;padding:6px 11px;border-radius:6px;cursor:pointer;font-size:12px;font-weight:600}
  .case-btn.active{background:#f3f0e8;color:#141518;border-color:#f3f0e8}
  .frame-wrap{max-width:1200px;margin:0 auto 40px;padding:0 20px}
  .case-frame{width:100%;height:880px;border:1px solid #2b2d34;border-radius:10px;background:#141518}
  .hidden{display:none}
</style></head><body>
  <div class="top">
    <h1>Video Doctor v${VERSION} · 分块局部检测双版本 12 例回归看板（B02 强噪点升级必过）</h1>
    <div class="meta">双版本通过 ${report.dualBenchmark.passedCases}/${report.dualBenchmark.totalCases} · 命中 ${report.dualBenchmark.totalMatched}/${report.dualBenchmark.totalExpected} · 漏报 ${report.dualBenchmark.totalMissed} · 误报 ${report.dualBenchmark.totalFP} · 最大误差 ±${Math.max(report.dualBenchmark.maxStartErr, report.dualBenchmark.maxEndErr).toFixed(3)}s · 边界健壮性 ${report.edgeCases.passed}/${report.edgeCases.total} · <a href="ab-blind-kit/index.html">打开 60 秒 A/B 交叉盲测套件 →</a></div>
    <table>
      <thead><tr><th>样例</th><th>场景</th><th>应检 / 实检</th><th>漏 / 误</th><th>最大误差</th><th>耗时</th><th>结果</th></tr></thead>
      <tbody>${summaryRows}</tbody>
    </table>
    <div class="tabs">${navBtns}</div>
  </div>
  <div class="frame-wrap">${iframes}</div>
<script>
function selectCase(idx, btn){
  document.querySelectorAll('.case-frame').forEach((f,i)=>f.classList.toggle('hidden', i!==idx));
  document.querySelectorAll('.case-btn').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
}
</script></body></html>`;

  try {
    writeFileFn(path.join(reportsDir, 'video-doctor-v01-v06-showcase.html'), showcaseHtml);
    report.showcaseWritten = true;
  } catch (err) {
    const se = sanitizeBenchmarkError(err);
    report.showcaseWritten = false;
    report.showcaseError = se.code;
  }

  const probesOk = report.boundaryProbes.length === 4 &&
    report.boundaryProbes.every((p) => !p.error && p.passed === true);
  report.overallPassed = Boolean(
    report.requiredCasesPresent &&
    report.dualBenchmark.totalCases >= REQUIRED_DUAL_BENCHMARK_IDS.length &&
    report.dualBenchmark.passedCases === report.dualBenchmark.totalCases &&
    report.edgeCases.total >= REQUIRED_EDGE_CASE_IDS.length + 2 &&
    report.edgeCases.passed === report.edgeCases.total &&
    probesOk &&
    report.abBlindKit.clipXPassed &&
    report.abBlindKit.clipYPassed &&
    report.abBlindKit.clipXFramesOk &&
    report.abBlindKit.clipYFramesOk &&
    report.abBlindKit.clipXAudioOk &&
    report.abBlindKit.clipYAudioOk &&
    report.abBlindKit.allReportsWritten &&
    !report.abBlindKit.error &&
    report.showcaseWritten
  );

  try {
    writeFileFn(path.join(reportsDir, 'benchmark-v02-full.json'), JSON.stringify(report, null, 2));
  } catch (err) {
    const se = sanitizeBenchmarkError(err);
    report.overallPassed = false;
    report.reportJsonError = se.code;
  }

  return report;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    const report = await runFullBenchmark(opts);
    console.log(JSON.stringify(report, null, 2));
    if (!report.overallPassed) {
      process.exitCode = 1;
    }
  })();
}
