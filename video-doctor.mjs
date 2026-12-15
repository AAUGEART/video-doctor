#!/usr/bin/env node
// Video Doctor v0.3.3 — Local Video Freeze & Black-Gap Review Helper
// Zero third-party npm packages (requires local Node.js >=20, FFmpeg, FFprobe).
// Engines:
//   - tile (default): Streaming orientation-adaptive 576-tile local motion + texture + full-range black detector
//   - legacy (--engine legacy / deprecated --noise): Original FFmpeg blackdetect + freezedetect filter pipeline
// Privacy-first by design:
//   - Defaults to anonymized clip IDs (clip-<hash>) across HTML/JSON/TXT/CLI output.
//   - Unified secret/path detector (aligned with privacy-guard v2.5) blocks hyphen & underscore API keys,
//     whole-value assignment/JSON/object secrets, emails, phones, drive/UNC/user/temp paths & file-scheme URIs.
//   - Enforces strict input-overwrite, output-collision & NTFS alternate-data-stream protection.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import {
  DEFAULT_TILE_DIFF,
  DEFAULT_SAMPLE_FPS,
  TILE_ALGO_CONSTANTS,
  TileDetectError,
  detectTileIntervals
} from './tile-detector.mjs';

export const VERSION = '0.3.3';
export const ANALYSIS_SCHEMA = 'video-doctor-analysis-v3';
const MAX_THUMBNAIL_EVENTS = 60;

// Unified privacy & secret detection rules (strictly synchronized with privacy-guard v2.5)
const SENSITIVE_BASENAME_RE = /^(?:\.env(?:\..+)?|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|\.npmrc|\.netrc|credentials\.json|secrets?\.(?:json|ya?ml|env|txt))$/i;
const BENIGN_PLACEHOLDER_RE = /^(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])$/i;
const SENSITIVE_ASSIGN_PREFIX_RE = /(?<![A-Za-z0-9])(?:[A-Za-z0-9_]*?(?:API_?KEY|API_?SECRET|SECRET_?KEY|CLIENT_?SECRET|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD)|SECRET|TOKEN)\s*=\s*(.+)$/i;

function hasSensitiveAssignment(value) {
  const m = SENSITIVE_ASSIGN_PREFIX_RE.exec(String(value ?? ''));
  if (!m) return false;
  let val = m[1].trim();
  if (!val) return false;
  if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
    val = val.slice(1, -1).trim();
  }
  if (!val) return false;
  return !BENIGN_PLACEHOLDER_RE.test(val);
}

export const SENSITIVE_TEXT_RULES = [
  /(?:sk[-_](?:proj|ant|live|test)[-_][A-Za-z0-9_\-]{12,}|(?<![A-Za-z0-9])sk[-_][A-Za-z0-9_\-]{12,})/,
  /(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{12,}/,
  /(?:(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,}|shpat_[A-Za-z0-9]{16,}|shpss_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{12,}|glpat-[A-Za-z0-9_\-]{12,}|(?:pk|rk)[-_](?:live|test)[-_][A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|sq0[a-z]{3}-[A-Za-z0-9_\-]{16,}|Bearer\s+[A-Za-z0-9_\-\.]{20,})|(?<![A-Za-z0-9])(?:xai-[A-Za-z0-9_\-]{12,}|hf_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_\-]{16,}|gsk_[A-Za-z0-9]{16,}|pplx-[A-Za-z0-9]{16,}))/,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/,
  /["'](?:[A-Za-z0-9_]*?(?:api_?key|api_?secret|secret_?key|client_?secret|access_?token|refresh_?token|auth_?token|private_?key|password|passwd|apiKey|apiSecret|accessToken|refreshToken|authToken|clientSecret|privateKey|secretKey)|token|secret)["']\s*:\s*["'](?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])["'])[^\s"'\\]{6,}["']/i,
  /(?<![A-Za-z0-9])(?:api_?key|api_?secret|secret_?key|client_?secret|access_?token|refresh_?token|auth_?token|private_?key|password|passwd|apiKey|apiSecret|accessToken|refreshToken|authToken|clientSecret|privateKey|secretKey)\s*:\s*["'](?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])["'])[^\s"'\\]{6,}["']/i,
  /(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@(?!users\.noreply\.github\.com\b|example\.com\b|example\.org\b|local\.invalid\b|\d+x\.(?:png|jpe?g|webp|svg)\b)[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/i,
  /(?<!\d)1[3-9]\d(?:\d{8}|-\d{4}-\d{4}| \d{4} \d{4}|-\d{8})(?!\d)/,
  /(?:[A-Za-z]:[\\/]|\/Users\/|\/home\/|\/tmp\/|file:\/\/|\\\\[^\s\\/"'<>`|:*?^$()\[\]{}+]{2,}\\|\.gemini[\\/]+antigravity[\\/]+brain)/i
];

// Backward-compatible combined regex export
export const SENSITIVE_TEXT_RE = new RegExp(SENSITIVE_TEXT_RULES.map((r) => `(?:${r.source})`).join('|'), 'i');

export function hasSensitiveText(value) {
  const s = String(value ?? '');
  if (!s) return false;
  if (SENSITIVE_BASENAME_RE.test(s.trim())) return true;
  if (hasSensitiveAssignment(s)) return true;
  for (const re of SENSITIVE_TEXT_RULES) {
    if (re.test(s)) return true;
  }
  return false;
}

export class VideoDoctorError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function anonymizeClipLabel(videoPath) {
  const base = path.basename(String(videoPath || 'clip'));
  const hash = crypto.createHash('sha256').update(base).digest('hex').slice(0, 8);
  return `clip-${hash}`;
}

export function sanitizeDisplayLabel(label) {
  const raw = String(label ?? '');
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new VideoDoctorError('UNSAFE_LABEL', 'Display label must not contain control characters.');
  }
  const s = raw.trim();
  if (!s || s.length > 96) {
    throw new VideoDoctorError('UNSAFE_LABEL', 'Display label must be 1 to 96 characters long.');
  }
  if (/[\\/]/.test(s) || hasSensitiveText(s)) {
    throw new VideoDoctorError('UNSAFE_LABEL', 'Display label must not contain paths, emails, phone numbers, or API keys/secrets.');
  }
  return s;
}

function parseStrictFiniteNumber(val, defaultVal, flagName) {
  if (val === undefined) return defaultVal;
  if (typeof val === 'number') {
    if (Number.isFinite(val)) return val;
    throw new VideoDoctorError('INVALID_OPTION', `Invalid ${flagName}: expected a finite number.`);
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed || !/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) {
      throw new VideoDoctorError('INVALID_OPTION', `Invalid ${flagName}: expected a valid numeric value.`);
    }
    const n = Number(trimmed);
    if (Number.isFinite(n)) return n;
  }
  throw new VideoDoctorError('INVALID_OPTION', `Invalid ${flagName}: expected a finite number.`);
}

export function validateOptions(opts = {}) {
  const explicitEngine = opts.engine !== undefined && opts.engine !== null;
  const explicitNoise = opts.freezeNoise !== undefined && opts.freezeNoise !== null;
  const explicitTileDiff = opts.tileDiff !== undefined && opts.tileDiff !== null;

  let engine;
  let deprecatedNoiseFallback = false;

  if (explicitEngine) {
    if (opts.engine !== 'tile' && opts.engine !== 'legacy') {
      throw new VideoDoctorError('INVALID_OPTION', 'Invalid --engine: expected "tile" or "legacy".');
    }
    engine = opts.engine;
  } else if (explicitNoise && !explicitTileDiff) {
    engine = 'legacy';
    deprecatedNoiseFallback = true;
  } else {
    engine = 'tile';
  }

  if (explicitTileDiff && explicitNoise) {
    throw new VideoDoctorError('OPTION_CONFLICT', 'Cannot combine --tile-diff (tile engine) with --noise (legacy engine).');
  }
  if (engine === 'tile' && explicitNoise) {
    throw new VideoDoctorError('OPTION_CONFLICT', 'Option --noise is only valid with --engine legacy.');
  }
  if (engine === 'legacy' && explicitTileDiff) {
    throw new VideoDoctorError('OPTION_CONFLICT', 'Option --tile-diff is only valid with --engine tile.');
  }

  const freezeDur = parseStrictFiniteNumber(opts.freezeDur, 0.5, '--freeze-dur');
  const blackDur = parseStrictFiniteNumber(opts.blackDur, 0.3, '--black-dur');
  const blackPixTh = parseStrictFiniteNumber(opts.blackPixTh, 0.06, '--black-pix-th');

  if (freezeDur <= 0 || freezeDur > 3600) {
    throw new VideoDoctorError('INVALID_OPTION', 'Invalid --freeze-dur: expected a finite number > 0 and <= 3600.');
  }
  if (blackDur <= 0 || blackDur > 3600) {
    throw new VideoDoctorError('INVALID_OPTION', 'Invalid --black-dur: expected a finite number > 0 and <= 3600.');
  }
  if (blackPixTh < 0 || blackPixTh > 1) {
    throw new VideoDoctorError('INVALID_OPTION', 'Invalid --black-pix-th: expected a finite number between 0 and 1.');
  }

  let tileDiff = DEFAULT_TILE_DIFF;
  let freezeNoise = '-50dB';

  if (engine === 'tile') {
    tileDiff = parseStrictFiniteNumber(opts.tileDiff, DEFAULT_TILE_DIFF, '--tile-diff');
    if (tileDiff <= 0 || tileDiff > 255) {
      throw new VideoDoctorError('INVALID_OPTION', 'Invalid --tile-diff: expected a finite number > 0 and <= 255.');
    }
  } else {
    const rawNoise = opts.freezeNoise === undefined ? '-50dB' : opts.freezeNoise;
    if (typeof rawNoise !== 'string') {
      throw new VideoDoctorError('INVALID_OPTION', 'Invalid --noise value: expected dB (e.g. -50dB, 0dB) or ratio (e.g. 0.003).');
    }
    const noiseTrim = rawNoise.trim();
    const dbMatch = noiseTrim.match(/^(-?\d+(?:\.\d+)?)dB$/);
    const ratioMatch = noiseTrim.match(/^(0(?:\.\d+)?|1(?:\.0+)?)$/);
    if (dbMatch) {
      const dbVal = Number(dbMatch[1]);
      if (!Number.isFinite(dbVal) || dbVal < -120 || dbVal > 0) {
        throw new VideoDoctorError('INVALID_OPTION', 'Invalid --noise dB range: expected between -120dB and 0dB.');
      }
    } else if (ratioMatch) {
      const rVal = Number(ratioMatch[1]);
      if (!Number.isFinite(rVal) || rVal <= 0 || rVal > 1) {
        throw new VideoDoctorError('INVALID_OPTION', 'Invalid --noise ratio: expected strictly > 0 and <= 1.');
      }
    } else {
      throw new VideoDoctorError('INVALID_OPTION', 'Invalid --noise format: expected e.g. -50dB, 0dB, or 0.003.');
    }
    freezeNoise = noiseTrim;
  }

  return {
    engine,
    deprecatedNoiseFallback,
    tileDiff,
    freezeNoise,
    freezeDur,
    blackDur,
    blackPixTh,
    label: opts.label !== undefined && opts.label !== null ? sanitizeDisplayLabel(opts.label) : '',
    keepFilename: Boolean(opts.keepFilename)
  };
}

// Strict allowlist relative-path validator for optional --video-src (also blocks embedded secrets/emails/phones)
export function sanitizeRelativeVideoSrc(videoSrc) {
  if (videoSrc === undefined || videoSrc === null || videoSrc === '') return '';
  const raw = String(videoSrc);
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc must not contain control characters.');
  }
  const s = raw.trim();
  if (!s) return '';

  const checkRawSafe = (str) => {
    if (/[\x00-\x1f\x7f\\:?#"<>']/.test(str)) {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc must be a clean relative path without schemes, drives, backslashes, or query/fragment.');
    }
    if (str.startsWith('/')) {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc must not start with a leading slash.');
    }
    if (hasSensitiveText(str)) {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc must not contain sensitive keys, secrets, emails, or phone numbers.');
    }
  };

  checkRawSafe(s);

  let dec = s;
  for (let pass = 0; pass < 3; pass++) {
    let next;
    try {
      next = decodeURIComponent(dec);
    } catch {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc contains malformed percent-encoding.');
    }
    if (next === dec) break;
    dec = next;
  }
  if (/%[0-9a-fA-F]{2}/.test(dec)) {
    throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc contains nested percent-encoding.');
  }

  checkRawSafe(dec);

  for (const candidate of [s, dec]) {
    const segs = candidate.split('/');
    for (const seg of segs) {
      if (seg === '' || seg === '.' || seg === '..') {
        throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc must not contain empty segments, dot segments, or parent traversal (..).');
      }
    }
  }

  if (!/^[A-Za-z0-9\u4e00-\u9fff._\- /()（）\[\]]+$/.test(dec)) {
    throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc contains disallowed characters.');
  }

  const normalized = path.posix.normalize(dec);
  if (normalized.startsWith('/') || normalized.startsWith('..') || normalized === '.' || normalized.split('/').includes('..')) {
    throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc escapes the report directory.');
  }

  for (const candidate of [s, dec, normalized]) {
    let u;
    try {
      u = new URL(candidate, 'https://local.invalid/report-root/');
    } catch {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc failed relative URL validation.');
    }
    if (
      u.origin !== 'https://local.invalid' ||
      !u.pathname.startsWith('/report-root/') ||
      u.pathname === '/report-root/' ||
      u.search !== '' ||
      u.hash !== ''
    ) {
      throw new VideoDoctorError('UNSAFE_VIDEO_SRC', 'videoSrc resolves outside the allowed relative report directory.');
    }
  }

  return normalized;
}

function normalizeWinCanonical(p) {
  if (process.platform !== 'win32') return p;
  const parsed = path.parse(p);
  const rest = p.slice(parsed.root.length);
  const segs = rest.split(/[\\/]+/).filter(Boolean).map((seg) => seg.replace(/[. ]+$/, ''));
  return (parsed.root + segs.join('\\')).toLowerCase();
}

function hasNtfsStreamSyntax(p) {
  const s = String(p || '');
  if (/::\$DATA/i.test(s)) return true;
  // On Windows, a colon anywhere after the optional drive prefix is an NTFS alternate data stream (ADS)
  const rest = /^[A-Za-z]:/.test(s) ? s.slice(2) : s;
  return rest.includes(':');
}

function resolveCanonicalPath(targetPath) {
  const abs = path.resolve(targetPath);
  try {
    const real = fs.realpathSync(abs);
    const stat = fs.statSync(real);
    return {
      canonical: normalizeWinCanonical(real),
      exists: true,
      stat
    };
  } catch {
    const parts = [];
    let cur = abs;
    while (true) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      parts.unshift(path.basename(cur));
      cur = parent;
      if (fs.existsSync(cur)) {
        try {
          const realAncestor = fs.realpathSync(cur);
          const joined = path.join(realAncestor, ...parts);
          return {
            canonical: normalizeWinCanonical(joined),
            exists: false,
            stat: null
          };
        } catch {
          break;
        }
      }
    }
    return {
      canonical: normalizeWinCanonical(abs),
      exists: false,
      stat: null
    };
  }
}

export function assertSafeOutputTargets(inputPath, outputEntries) {
  if (hasNtfsStreamSyntax(inputPath)) {
    throw new VideoDoctorError('INVALID_INPUT_TARGET', 'Input path must not use NTFS alternate data stream syntax.');
  }
  const inInfo = resolveCanonicalPath(inputPath);
  const seenOutputs = [];

  for (const entry of outputEntries) {
    if (!entry || !entry.path) continue;
    if (hasNtfsStreamSyntax(entry.path)) {
      throw new VideoDoctorError('INVALID_OUTPUT_TARGET', `Output flag ${entry.flag} must not use NTFS alternate data stream syntax.`);
    }
    const outInfo = resolveCanonicalPath(entry.path);
    if (outInfo.exists && outInfo.stat && outInfo.stat.isDirectory()) {
      throw new VideoDoctorError('INVALID_OUTPUT_TARGET', `Output flag ${entry.flag} points to a directory instead of a file.`);
    }
    const sameCanonical = outInfo.canonical === inInfo.canonical;
    const sameInode = Boolean(
      inInfo.exists && outInfo.exists &&
      inInfo.stat && outInfo.stat &&
      inInfo.stat.ino && outInfo.stat.ino &&
      inInfo.stat.dev === outInfo.stat.dev &&
      inInfo.stat.ino === outInfo.stat.ino
    );
    if (sameCanonical || sameInode) {
      throw new VideoDoctorError('OUTPUT_CONFLICTS_INPUT', `Refusing to overwrite input video file via ${entry.flag}.`);
    }
    for (const prev of seenOutputs) {
      const dupPath = outInfo.canonical === prev.info.canonical;
      const dupInode = Boolean(
        prev.info.exists && outInfo.exists &&
        prev.info.stat && outInfo.stat &&
        prev.info.stat.ino && outInfo.stat.ino &&
        prev.info.stat.dev === outInfo.stat.dev &&
        prev.info.stat.ino === outInfo.stat.ino
      );
      if (dupPath || dupInode) {
        throw new VideoDoctorError('OUTPUT_COLLISION', `Output flags ${prev.flag} and ${entry.flag} resolve to the same target file.`);
      }
    }
    seenOutputs.push({ flag: entry.flag, info: outInfo });
  }
}

export function safeWriteFile(filePath, content) {
  try {
    fs.writeFileSync(filePath, content, 'utf8');
  } catch (err) {
    throw new VideoDoctorError('WRITE_FAILED', `Failed to write output file (${err.code || 'IO_ERROR'}).`);
  }
}

export function checkMediaTools(runner = spawnSync) {
  for (const bin of ['ffmpeg', 'ffprobe']) {
    const res = runner(bin, ['-version'], { encoding: 'utf8' });
    if (res.error || res.status !== 0) {
      throw new VideoDoctorError(
        'DEPENDENCY_MISSING',
        `Required tool "${bin}" was not found in PATH. Please install FFmpeg (which includes ffprobe) and retry.`
      );
    }
  }
}

function parseRatio(r) {
  if (!r || r === '0/0' || r === 'N/A') return null;
  const parts = String(r).split('/').map(Number);
  if (parts.length === 2 && Number.isFinite(parts[0]) && Number.isFinite(parts[1]) && parts[1] > 0) {
    return parts[0] / parts[1];
  }
  return Number.isFinite(parts[0]) && parts[0] > 0 ? parts[0] : null;
}

function parsePositiveFinite(val) {
  if (val === undefined || val === null || val === '' || val === 'N/A') return null;
  const n = Number(val);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function extractRotationDeg(vStream) {
  if (Array.isArray(vStream.side_data_list)) {
    for (const sd of vStream.side_data_list) {
      if (sd && sd.rotation !== undefined && Number.isFinite(Number(sd.rotation))) {
        return Number(sd.rotation);
      }
    }
  }
  if (vStream.tags && vStream.tags.rotate !== undefined && Number.isFinite(Number(vStream.tags.rotate))) {
    return Number(vStream.tags.rotate);
  }
  return 0;
}

// Handles full-clip VFR detection AND non-zero/negative starting PTS duration span accurately
export function analyzeVideoPackets(ptsCsvText) {
  if (!ptsCsvText || !String(ptsCsvText).trim()) {
    return { vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 };
  }
  const packets = [];
  for (const rawLine of String(ptsCsvText).trim().split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const cols = line.split(',');
    const pts = Number(cols[0]);
    const dur = cols.length > 1 ? parsePositiveFinite(cols[1]) : null;
    if (Number.isFinite(pts)) packets.push({ pts, dur });
  }
  if (packets.length === 0) {
    return { vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 };
  }
  packets.sort((a, b) => a.pts - b.pts);

  const deltas = [];
  const step = packets.length > 20000 ? Math.floor(packets.length / 10000) : 1;
  for (let i = step; i < packets.length; i += step) {
    const d = (packets[i].pts - packets[i - step].pts) / step;
    if (d > 0.0005) deltas.push(d);
  }

  let vfrStatus = 'unknown';
  let medianDelta = null;
  if (deltas.length >= 5) {
    deltas.sort((a, b) => a - b);
    medianDelta = deltas[Math.floor(deltas.length * 0.5)];
    const lowIdx = deltas.length >= 20 ? Math.floor(deltas.length * 0.05) : Math.floor(deltas.length * 0.1);
    const highIdx = deltas.length >= 20 ? Math.min(deltas.length - 1, Math.floor(deltas.length * 0.95)) : Math.min(deltas.length - 1, Math.floor(deltas.length * 0.9));
    const pLow = deltas[lowIdx];
    const pHigh = deltas[highIdx];
    vfrStatus = pLow > 0 && pHigh / pLow > 1.25 ? 'vfr' : 'cfr';
  }

  const first = packets[0];
  const last = packets[packets.length - 1];
  const tailDur = last.dur ?? medianDelta ?? 0;
  const spanCandidate = (last.pts - first.pts) + tailDur;
  const packetDurationSec = Number.isFinite(spanCandidate) && spanCandidate > 0 ? spanCandidate : null;

  return { vfrStatus, packetDurationSec, firstPts: first.pts, packetCount: packets.length };
}

function selectPrimaryVideoStream(streams) {
  // Strictly exclude embedded cover-art streams (attached_pic === 1); never fall back to cover art
  return (streams || []).find((s) => s && s.codec_type === 'video' && Number(s.disposition?.attached_pic) !== 1) || null;
}

// Memory-bounded streaming packet PTS probe with AbortSignal and timeout support
async function probeVideoPacketsStreaming(videoPath, vStreamIndex, spawnFn = spawn, { signal = null, timeoutMs = 120_000 } = {}) {
  if (signal && signal.aborted) {
    throw new VideoDoctorError('DETECT_ABORTED', 'Media packet probe aborted by caller.');
  }
  return new Promise((resolve, reject) => {
    const mapSpec = Number.isInteger(vStreamIndex) ? `${vStreamIndex}` : 'v:0';
    const ff = spawnFn('ffprobe', [
      '-v', 'error',
      '-select_streams', mapSpec,
      '-show_entries', 'packet=pts_time,duration_time',
      '-of', 'csv=p=0',
      videoPath
    ], { shell: false, stdio: ['ignore', 'pipe', 'ignore'] });

    const REORDER_WINDOW = 32;
    const MAX_DELTAS = 4096;
    const windowPts = [];
    const deltas = [];
    let deltaSeen = 0;
    let firstPts = Infinity;
    let lastPts = -Infinity;
    let lastDur = null;
    let packetCount = 0;
    let prevEmittedPts = null;
    let leftover = '';
    let settled = false;
    let timer = null;

    const killChild = () => {
      try { ff.kill('SIGTERM'); } catch { /* ignore */ }
      const fk = setTimeout(() => {
        try { ff.kill('SIGKILL'); } catch { /* ignore */ }
      }, 1500);
      if (fk.unref) fk.unref();
    };

    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const failEarly = (code, msg) => {
      if (settled) return;
      settled = true;
      cleanup();
      killChild();
      if (ff.stdout && !ff.stdout.destroyed) ff.stdout.destroy();
      reject(new VideoDoctorError(code, msg));
    };

    const onAbort = () => failEarly('DETECT_ABORTED', 'Media packet probe aborted by caller.');
    if (signal) {
      if (signal.aborted) { onAbort(); return; }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => failEarly('PROBE_TIMEOUT', 'Media packet probe exceeded timeout budget.'), timeoutMs);
      if (timer.unref) timer.unref();
    }

    const emitOrdered = (pkt) => {
      if (pkt.pts < firstPts) firstPts = pkt.pts;
      if (pkt.pts >= lastPts) {
        lastPts = pkt.pts;
        if (pkt.dur !== null) lastDur = pkt.dur;
      }
      if (prevEmittedPts !== null) {
        const d = pkt.pts - prevEmittedPts;
        if (d > 0.0005) {
          deltaSeen++;
          if (deltas.length < MAX_DELTAS) {
            deltas.push(d);
          } else {
            // Deterministic stride replacement so late-clip VFR changes are always represented
            const slot = deltaSeen % MAX_DELTAS;
            deltas[slot] = d;
          }
        }
      }
      prevEmittedPts = pkt.pts;
    };

    const handleLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const cols = trimmed.split(',');
      const pts = Number(cols[0]);
      const dur = cols.length > 1 ? parsePositiveFinite(cols[1]) : null;
      if (!Number.isFinite(pts)) return;
      packetCount++;
      windowPts.push({ pts, dur });
      if (windowPts.length >= REORDER_WINDOW) {
        windowPts.sort((a, b) => a.pts - b.pts);
        emitOrdered(windowPts.shift());
      }
    };

    if (ff.stdout) {
      ff.stdout.on('data', (chunk) => {
        if (settled) return;
        const text = leftover + chunk.toString('utf8');
        const parts = text.split(/\r?\n/);
        leftover = parts.pop() || '';
        for (const l of parts) handleLine(l);
      });
    }

    ff.on('error', () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({ vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 });
    });
    ff.on('close', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (code !== 0) return resolve({ vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 });
      if (leftover) handleLine(leftover);
      windowPts.sort((a, b) => a.pts - b.pts);
      while (windowPts.length > 0) emitOrdered(windowPts.shift());

      if (packetCount === 0) return resolve({ vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 });

      let vfrStatus = 'unknown';
      let medianDelta = null;
      if (deltas.length >= 5) {
        deltas.sort((a, b) => a - b);
        medianDelta = deltas[Math.floor(deltas.length * 0.5)];
        const lowIdx = deltas.length >= 20 ? Math.floor(deltas.length * 0.05) : Math.floor(deltas.length * 0.1);
        const highIdx = deltas.length >= 20 ? Math.min(deltas.length - 1, Math.floor(deltas.length * 0.95)) : Math.min(deltas.length - 1, Math.floor(deltas.length * 0.9));
        vfrStatus = deltas[lowIdx] > 0 && deltas[highIdx] / deltas[lowIdx] > 1.25 ? 'vfr' : 'cfr';
      }
      const tailDur = lastDur ?? medianDelta ?? 0;
      const span = (lastPts - firstPts) + tailDur;
      const packetDurationSec = Number.isFinite(span) && span > 0 ? span : null;
      resolve({ vfrStatus, packetDurationSec, firstPts: Number.isFinite(firstPts) ? firstPts : null, packetCount });
    });
  });
}

function buildProbeMeta(videoPath, data, pktInfo, opts) {
  const streams = data.streams || [];
  const vStream = selectPrimaryVideoStream(streams);
  const aStream = streams.find((s) => s.codec_type === 'audio');
  if (!vStream) {
    throw new VideoDoctorError('NO_VIDEO_STREAM', 'Input file contains no video stream (embedded cover art is excluded).');
  }

  const containerDur = parsePositiveFinite(data.format?.duration);
  const rawVideoDur = parsePositiveFinite(vStream.duration);
  const rawAudioDur = aStream ? parsePositiveFinite(aStream.duration) : null;
  const rFps = parseRatio(vStream.r_frame_rate);
  const avgFps = parseRatio(vStream.avg_frame_rate);
  const headerSaysVfr = Boolean(rFps && avgFps && Math.abs(rFps - avgFps) / Math.max(rFps, avgFps) > 0.03);

  const vfrStatus = headerSaysVfr ? 'vfr' : pktInfo.vfrStatus;
  const isVfr = vfrStatus === 'vfr';

  let videoDur = rawVideoDur;
  let durationSource = 'video_stream';
  if (videoDur === null && pktInfo.packetDurationSec !== null) {
    videoDur = pktInfo.packetDurationSec;
    durationSource = 'video_packets';
  }
  if (videoDur === null && !aStream && containerDur !== null) {
    videoDur = containerDur;
    durationSource = 'container_no_audio';
  }
  if (videoDur === null) {
    throw new VideoDoctorError('INVALID_DURATION', 'Could not determine a valid positive video stream duration.');
  }

  const audioDur = aStream ? (rawAudioDur ?? containerDur) : null;
  const durationDiff = audioDur !== null ? +(audioDur - videoDur).toFixed(3) : 0;
  const rotationDeg = extractRotationDeg(vStream);
  const rawStart = Number(vStream.start_time);
  const videoStartTime = Number.isFinite(rawStart) ? rawStart : (pktInfo.firstPts ?? 0);

  let displayName;
  if (opts.label) {
    displayName = sanitizeDisplayLabel(opts.label);
  } else if (opts.keepFilename) {
    const base = path.basename(videoPath);
    displayName = hasSensitiveText(base) ? anonymizeClipLabel(videoPath) : base;
  } else {
    displayName = anonymizeClipLabel(videoPath);
  }

  return {
    file: displayName,
    sizeBytes: Number(data.format?.size || 0),
    videoStreamIndex: Number.isInteger(vStream.index) ? vStream.index : 0,
    videoStartTime: +videoStartTime.toFixed(3),
    rotationDeg,
    containerDuration: containerDur !== null ? +containerDur.toFixed(3) : +videoDur.toFixed(3),
    videoDuration: +videoDur.toFixed(3),
    durationSource,
    audioDuration: audioDur !== null ? +audioDur.toFixed(3) : null,
    hasAudio: Boolean(aStream),
    width: vStream.width,
    height: vStream.height,
    videoCodec: vStream.codec_name,
    audioCodec: aStream ? aStream.codec_name : null,
    rFps: rFps ? +rFps.toFixed(2) : null,
    avgFps: avgFps ? +avgFps.toFixed(2) : null,
    vfrStatus,
    isVfr,
    durationDiff,
    durationMismatchWarning: audioDur !== null && Math.abs(durationDiff) > 0.25
  };
}

const FFPROBE_JSON_ARGS = [
  '-v', 'error',
  '-show_entries', 'format=duration,size,format_name',
  '-show_entries', 'stream=index,codec_type,codec_name,width,height,r_frame_rate,avg_frame_rate,duration,start_time:stream_disposition=attached_pic:stream_tags=rotate:stream_side_data=rotation',
  '-of', 'json'
];

function runFfprobeJson(videoPath, runner = spawnSync) {
  const res = runner('ffprobe', [...FFPROBE_JSON_ARGS, videoPath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });

  if (res.error || res.status !== 0) {
    throw new VideoDoctorError('PROBE_FAILED', 'Could not read media metadata from input video.');
  }
  try {
    return JSON.parse(res.stdout || '{}');
  } catch {
    throw new VideoDoctorError('PROBE_PARSE_FAILED', 'Invalid media metadata output from ffprobe.');
  }
}

async function runFfprobeJsonAsync(videoPath, spawnFn = spawn, { signal = null, timeoutMs = 120_000 } = {}) {
  if (signal && signal.aborted) {
    throw new VideoDoctorError('DETECT_ABORTED', 'Media metadata probe aborted by caller.');
  }
  return new Promise((resolve, reject) => {
    const ff = spawnFn('ffprobe', [...FFPROBE_JSON_ARGS, videoPath], { shell: false, stdio: ['ignore', 'pipe', 'ignore'] });
    const MAX_JSON_BYTES = 16 * 1024 * 1024;
    const chunks = [];
    let totalBytes = 0;
    let settled = false;
    let timer = null;

    const killChild = () => {
      try { ff.kill('SIGTERM'); } catch { /* ignore */ }
      const fk = setTimeout(() => {
        try { ff.kill('SIGKILL'); } catch { /* ignore */ }
      }, 1500);
      if (fk.unref) fk.unref();
    };

    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const fail = (code, msg) => {
      if (settled) return;
      settled = true;
      cleanup();
      killChild();
      if (ff.stdout && !ff.stdout.destroyed) ff.stdout.destroy();
      reject(new VideoDoctorError(code, msg));
    };

    const onAbort = () => fail('DETECT_ABORTED', 'Media metadata probe aborted by caller.');
    if (signal) {
      if (signal.aborted) { onAbort(); return; }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => fail('PROBE_TIMEOUT', 'Media metadata probe exceeded timeout budget.'), timeoutMs);
      if (timer.unref) timer.unref();
    }

    if (ff.stdout) {
      ff.stdout.on('data', (chunk) => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > MAX_JSON_BYTES) {
          fail('PROBE_FAILED', 'Media metadata output exceeded size limit.');
          return;
        }
        chunks.push(buf);
      });
    }

    ff.on('error', () => fail('PROBE_FAILED', 'Could not read media metadata from input video.'));
    ff.on('close', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (code !== 0) {
        reject(new VideoDoctorError('PROBE_FAILED', 'Could not read media metadata from input video.'));
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(new VideoDoctorError('PROBE_PARSE_FAILED', 'Invalid media metadata output from ffprobe.'));
      }
    });
  });
}

export function probeMedia(videoPath, opts = {}, runner = spawnSync) {
  const data = runFfprobeJson(videoPath, runner);
  const vStream = selectPrimaryVideoStream(data.streams || []);
  if (!vStream) {
    throw new VideoDoctorError('NO_VIDEO_STREAM', 'Input file contains no video stream (embedded cover art is excluded).');
  }
  const rFps = parseRatio(vStream.r_frame_rate);
  const avgFps = parseRatio(vStream.avg_frame_rate);
  const headerSaysVfr = Boolean(rFps && avgFps && Math.abs(rFps - avgFps) / Math.max(rFps, avgFps) > 0.03);
  const rawVideoDur = parsePositiveFinite(vStream.duration);

  let pktInfo = { vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 };
  if (!headerSaysVfr || rawVideoDur === null) {
    const mapSpec = Number.isInteger(vStream.index) ? `${vStream.index}` : 'v:0';
    const ptsRes = runner('ffprobe', [
      '-v', 'error',
      '-select_streams', mapSpec,
      '-show_entries', 'packet=pts_time,duration_time',
      '-of', 'csv=p=0',
      videoPath
    ], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
    if (!ptsRes.error && ptsRes.status === 0 && ptsRes.stdout) {
      pktInfo = analyzeVideoPackets(ptsRes.stdout);
    }
  }
  return buildProbeMeta(videoPath, data, pktInfo, opts);
}

export async function probeMediaAsync(videoPath, opts = {}, { runner = spawnSync, spawnFn = spawn, signal = null, probeTimeoutMs = 120_000 } = {}) {
  if (signal && signal.aborted) {
    throw new VideoDoctorError('DETECT_ABORTED', 'Analysis aborted before media probe.');
  }
  const data = (runner !== spawnSync)
    ? runFfprobeJson(videoPath, runner)
    : await runFfprobeJsonAsync(videoPath, spawnFn, { signal, timeoutMs: probeTimeoutMs });
  if (signal && signal.aborted) {
    throw new VideoDoctorError('DETECT_ABORTED', 'Analysis aborted after media metadata probe.');
  }
  const vStream = selectPrimaryVideoStream(data.streams || []);
  if (!vStream) {
    throw new VideoDoctorError('NO_VIDEO_STREAM', 'Input file contains no video stream (embedded cover art is excluded).');
  }
  const rFps = parseRatio(vStream.r_frame_rate);
  const avgFps = parseRatio(vStream.avg_frame_rate);
  const headerSaysVfr = Boolean(rFps && avgFps && Math.abs(rFps - avgFps) / Math.max(rFps, avgFps) > 0.03);
  const rawVideoDur = parsePositiveFinite(vStream.duration);

  let pktInfo = { vfrStatus: 'unknown', packetDurationSec: null, firstPts: null, packetCount: 0 };
  if (!headerSaysVfr || rawVideoDur === null) {
    pktInfo = await probeVideoPacketsStreaming(videoPath, vStream.index, spawnFn, { signal, timeoutMs: probeTimeoutMs });
  }
  return buildProbeMeta(videoPath, data, pktInfo, opts);
}

export function parseDetectStderr(stderr, videoDuration, freezeDur = 0.5) {
  const text = String(stderr || '');
  const blacks = [];
  const freezes = [];

  const reBlack = /black_start:([\d.]+)\s+black_end:([\d.]+)\s+black_duration:([\d.]+)/g;
  let m;
  while ((m = reBlack.exec(text)) !== null) {
    const s = Number(m[1]);
    const e = Number(m[2]);
    if (Number.isFinite(s) && Number.isFinite(e) && e > s) {
      blacks.push({ type: 'black', start: +s.toFixed(3), end: +e.toFixed(3), startsAtClipStart: s <= 0.001, inferredEnd: false });
    }
  }

  let openFreezeStart = null;
  for (const line of text.split(/\r?\n/)) {
    const ms = line.match(/freeze_start:\s*([\d.]+)/);
    if (ms) {
      const val = Number(ms[1]);
      if (Number.isFinite(val)) openFreezeStart = val;
      continue;
    }
    const me = line.match(/freeze_end:\s*([\d.]+)/);
    if (me && openFreezeStart !== null) {
      const endVal = Number(me[1]);
      if (Number.isFinite(endVal) && endVal > openFreezeStart) {
        freezes.push({
          type: 'freeze',
          start: +openFreezeStart.toFixed(3),
          end: +endVal.toFixed(3),
          startsAtClipStart: openFreezeStart <= 0.001,
          inferredEnd: false
        });
      }
      openFreezeStart = null;
    }
  }
  if (openFreezeStart !== null && Number.isFinite(videoDuration) && videoDuration - openFreezeStart >= freezeDur * 0.8) {
    freezes.push({
      type: 'freeze',
      start: +openFreezeStart.toFixed(3),
      end: +videoDuration.toFixed(3),
      startsAtClipStart: openFreezeStart <= 0.001,
      inferredEnd: true
    });
  }

  return { blacks, freezes };
}

export function detectRawIntervals(videoPath, videoDuration, opts = {}, runner = spawnSync) {
  const { freezeNoise, freezeDur, blackDur, blackPixTh } = validateOptions({ ...opts, engine: 'legacy' });
  const res = runner('ffmpeg', [
    '-nostdin',
    '-hide_banner',
    '-i', videoPath,
    '-vf', `blackdetect=d=${blackDur}:pix_th=${blackPixTh},freezedetect=n=${freezeNoise}:d=${freezeDur}`,
    '-an',
    '-f', 'null', '-'
  ], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });

  if (res.error || res.status !== 0 || res.signal) {
    throw new VideoDoctorError(
      'DETECT_FAILED',
      `FFmpeg detection failed (status ${res.status ?? 'error'}); report generation aborted.`
    );
  }

  return parseDetectStderr(res.stderr || '', videoDuration, freezeDur);
}

function mergeSameType(intervals, gapTol = 0.05) {
  if (intervals.length <= 1) return intervals.map((x) => ({ ...x }));
  const sorted = [...intervals].sort((a, b) => a.start - b.start || a.end - b.end);
  const merged = [{ ...sorted[0] }];
  for (let i = 1; i < sorted.length; i++) {
    const prev = merged[merged.length - 1];
    const cur = sorted[i];
    if (cur.start <= prev.end + gapTol) {
      if (cur.end > prev.end) prev.end = cur.end;
      prev.inferredEnd = prev.inferredEnd || cur.inferredEnd;
      prev.startsAtClipStart = prev.startsAtClipStart || cur.startsAtClipStart;
    } else {
      merged.push({ ...cur });
    }
  }
  return merged;
}

// Sorted O(B + F) two-pointer integer-millisecond black-overlap deduplication.
// When preserveFreezeBoundaries=true (tile engine), NEVER merges adjacent distinct static segments across visual changes!
export function mergeEvents(blacks, freezes, videoDuration, opts = {}) {
  const preserveFreezeBoundaries = Boolean(opts.preserveFreezeBoundaries);
  const blackDur = opts.blackDur ?? 0.3;
  const freezeDur = opts.freezeDur ?? 0.5;
  const minBlackMs = preserveFreezeBoundaries ? 1 : Math.max(1, Math.round((opts.minBlack ?? blackDur * 0.8) * 1000));
  const minFreezeMs = preserveFreezeBoundaries ? 1 : Math.max(1, Math.round((opts.minFreeze ?? freezeDur * 0.8) * 1000));

  const clamp = (ev) => ({
    ...ev,
    type: ev.type,
    start: +Math.max(0, Math.min(videoDuration, ev.start)).toFixed(3),
    end: +Math.max(0, Math.min(videoDuration, ev.end)).toFixed(3),
    startsAtClipStart: Boolean(ev.startsAtClipStart ?? (ev.start <= 0.001)),
    inferredEnd: Boolean(ev.inferredEnd)
  });

  const durMs = (e) => Math.round(e.end * 1000) - Math.round(e.start * 1000);
  const clampedBlacks = blacks.map(clamp);
  const clampedFreezes = freezes.map(clamp);

  const cBlacks = (preserveFreezeBoundaries ? clampedBlacks.sort((a, b) => a.start - b.start) : mergeSameType(clampedBlacks))
    .filter((e) => durMs(e) >= minBlackMs);
  const cFreezes = (preserveFreezeBoundaries ? clampedFreezes.sort((a, b) => a.start - b.start) : mergeSameType(clampedFreezes))
    .filter((e) => durMs(e) >= minFreezeMs);

  // Two-pointer O(B + F) overlap accumulation in exact integer milliseconds
  const keptFreezes = [];
  let bPtr = 0;
  for (const f of cFreezes) {
    const fStartMs = Math.round(f.start * 1000);
    const fEndMs = Math.round(f.end * 1000);
    const fDurMs = Math.max(1, fEndMs - fStartMs);

    while (bPtr < cBlacks.length && Math.round(cBlacks[bPtr].end * 1000) <= fStartMs) {
      bPtr++;
    }
    let totalBlackOverlapMs = 0;
    for (let j = bPtr; j < cBlacks.length; j++) {
      const bStartMs = Math.round(cBlacks[j].start * 1000);
      if (bStartMs >= fEndMs) break;
      const bEndMs = Math.round(cBlacks[j].end * 1000);
      totalBlackOverlapMs += Math.max(0, Math.min(fEndMs, bEndMs) - Math.max(fStartMs, bStartMs));
    }
    // Exact integer comparison: keep freeze iff black coverage is strictly < 60%
    if (totalBlackOverlapMs * 100 < fDurMs * 60) {
      keptFreezes.push(f);
    }
  }

  // Strict EOF tail slack (0.15s = ~2 sampled frames at 15fps): NEVER grant whole_clip/EOF
  // from a loose 1.0s coverage tolerance when the clip's physical tail was not decoded!
  const eofTailSlack = 0.15;
  const allowEof = opts.reachedEof !== false;

  return [...cBlacks, ...keptFreezes]
    .sort((a, b) => a.start - b.start || (a.type === 'black' ? -1 : 1))
    .map((ev, idx) => {
      const startsAtClipStart = Boolean(ev.startsAtClipStart);
      const reachesClipTail = allowEof && Number.isFinite(videoDuration) && videoDuration > 0 && (videoDuration - ev.end) <= eofTailSlack;
      // Only honor EOF / whole_clip semantics when the event actually covers the real end of the video
      const inferredEnd = Boolean(ev.inferredEnd) && reachesClipTail;
      const stoppedAtDecodedEnd = Boolean(ev.stoppedAtDecodedEnd || (Boolean(ev.inferredEnd) && !inferredEnd));
      let position = 'middle';
      if (startsAtClipStart && inferredEnd) position = 'whole_clip';
      else if (startsAtClipStart || ev.start <= 0.15) position = 'opening';
      else if (inferredEnd || reachesClipTail) position = 'ending';

      const endReason = inferredEnd
        ? 'eof'
        : (stoppedAtDecodedEnd ? 'decoded_stream_end' : 'visual_change');

      return {
        id: `E${String(idx + 1).padStart(2, '0')}`,
        type: ev.type,
        start: ev.start,
        end: ev.end,
        duration: +(ev.end - ev.start).toFixed(3),
        position,
        startsAtClipStart,
        inferredEnd,
        endReason,
        ...(ev.peakTileDelta !== undefined ? { peakTileDelta: ev.peakTileDelta } : {}),
        ...(ev.peakTexDelta !== undefined ? { peakTexDelta: ev.peakTexDelta } : {})
      };
    });
}

export function parseAudioVolumeStderr(stderr) {
  const text = String(stderr || '');
  const meanM = text.match(/mean_volume:\s*([-\d.]+)\s*dB/);
  const maxM = text.match(/max_volume:\s*([-\d.]+)\s*dB/);
  const meanDb = meanM && Number.isFinite(Number(meanM[1])) ? Number(meanM[1]) : null;
  const maxDb = maxM && Number.isFinite(Number(maxM[1])) ? Number(maxM[1]) : null;
  if (meanDb === null && maxDb === null) {
    return { audioStatus: 'probe_error', audioActive: null, meanDb: null, maxDb: null };
  }
  const active = (meanDb !== null && meanDb > -45) || (maxDb !== null && maxDb > -35);
  return { audioStatus: active ? 'active' : 'silent', audioActive: active, meanDb, maxDb };
}

export function probeAudioSegment(videoPath, start, duration, runner = spawnSync) {
  const pad = duration > 0.4 ? 0.12 : 0;
  const s = Math.max(0, start + pad);
  const d = Math.max(0.15, duration - pad * 2);
  const res = runner('ffmpeg', [
    '-nostdin',
    '-hide_banner',
    '-ss', String(s.toFixed(3)),
    '-t', String(d.toFixed(3)),
    '-i', videoPath,
    '-vn',
    '-af', 'volumedetect',
    '-f', 'null', '-'
  ], { encoding: 'utf8' });
  if (res.error || res.status !== 0) {
    return { audioStatus: 'probe_error', audioActive: null, meanDb: null, maxDb: null };
  }
  return parseAudioVolumeStderr(res.stderr || '');
}

function extractFrameDataUri(videoPath, sec, vStreamIndex, runner = spawnSync) {
  const vMap = Number.isInteger(vStreamIndex) ? `0:${vStreamIndex}` : '0:v:0';
  const res = runner('ffmpeg', [
    '-nostdin',
    '-hide_banner', '-loglevel', 'error',
    '-ss', String(Math.max(0, sec).toFixed(3)),
    '-i', videoPath,
    '-map', vMap,
    '-frames:v', '1',
    '-vf', 'scale=320:-2',
    '-map_metadata', '-1',
    '-q:v', '4',
    '-f', 'image2pipe',
    '-vcodec', 'mjpeg',
    '-'
  ], { maxBuffer: 8 * 1024 * 1024 });
  if (res.error || res.status !== 0 || !res.stdout || res.stdout.length === 0) return null;
  return 'data:image/jpeg;base64,' + res.stdout.toString('base64');
}

function enrichEvents(videoPath, meta, events, runner = spawnSync, verifiedDuration = null) {
  const maxVerifiedDur = (Number.isFinite(verifiedDuration) && verifiedDuration > 0)
    ? Math.min(meta.videoDuration, verifiedDuration)
    : meta.videoDuration;
  const safeEnd = Math.max(0, maxVerifiedDur - 0.06);
  const lead = Math.min(0.4, Math.max(0.1, meta.videoDuration * 0.05));
  let thumbnailsTruncated = false;

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (meta.hasAudio) {
      Object.assign(ev, probeAudioSegment(videoPath, ev.start, ev.duration, runner));
    } else {
      ev.audioStatus = 'no_audio';
      ev.audioActive = null;
      ev.meanDb = null;
      ev.maxDb = null;
    }

    const tBefore = ev.startsAtClipStart ? 0 : +Math.max(0, ev.start - lead).toFixed(2);
    const tMid = +Math.min(safeEnd, (ev.start + ev.end) / 2).toFixed(2);
    const tAfter = (ev.inferredEnd || ev.endReason === 'decoded_stream_end')
      ? +safeEnd.toFixed(2)
      : +Math.min(safeEnd, ev.end + lead).toFixed(2);
    const beforeRole = ev.startsAtClipStart ? 'clip_start' : 'before';
    const afterRole = ev.inferredEnd
      ? 'eof_tail'
      : (ev.endReason === 'decoded_stream_end' ? 'decoded_end_unverified' : 'after');

    if (i < MAX_THUMBNAIL_EVENTS) {
      ev.frames = {
        before: { t: tBefore, role: beforeRole, uri: extractFrameDataUri(videoPath, tBefore, meta.videoStreamIndex, runner) },
        during: { t: tMid, role: 'during', uri: extractFrameDataUri(videoPath, tMid, meta.videoStreamIndex, runner) },
        after: { t: tAfter, role: afterRole, uri: extractFrameDataUri(videoPath, tAfter, meta.videoStreamIndex, runner) }
      };
    } else {
      thumbnailsTruncated = true;
      ev.frames = {
        before: { t: tBefore, role: beforeRole, uri: null, skippedLimit: true },
        during: { t: tMid, role: 'during', uri: null, skippedLimit: true },
        after: { t: tAfter, role: afterRole, uri: null, skippedLimit: true }
      };
    }
  }
  return { thumbnailsTruncated };
}

// Primary v0.3.0 async analysis entry (supports both default streaming 'tile' engine and 'legacy' engine)
export async function analyzeVideoAsync(videoPath, opts = {}, { runner = spawnSync, spawnFn = spawn, signal = null } = {}) {
  const validated = validateOptions(opts);
  checkMediaTools(runner);

  let st;
  try {
    st = fs.statSync(videoPath);
  } catch {
    throw new VideoDoctorError('FILE_NOT_FOUND', 'Input video file not found or unreadable.');
  }
  if (!st.isFile()) {
    throw new VideoDoctorError('FILE_NOT_FOUND', 'Input path is not a regular file.');
  }

  const t0 = Date.now();
  const meta = await probeMediaAsync(videoPath, validated, {
    runner,
    spawnFn,
    signal,
    probeTimeoutMs: opts.probeTimeoutMs
  });

  let blacks = [];
  let freezes = [];
  let paramsOut;
  let reachedEof = true;
  let verifiedDuration = meta.videoDuration;

  if (validated.engine === 'tile') {
    let tileRes;
    try {
      tileRes = await detectTileIntervals(videoPath, meta, {
        tileDiff: validated.tileDiff,
        sampleFps: DEFAULT_SAMPLE_FPS,
        freezeDur: validated.freezeDur,
        blackDur: validated.blackDur,
        blackPixTh: validated.blackPixTh
      }, { spawnFn, signal });
    } catch (err) {
      if (err instanceof TileDetectError) {
        throw new VideoDoctorError(err.code, err.message);
      }
      throw new VideoDoctorError('DETECT_FAILED', 'Tile detection failed; report generation aborted.');
    }
    blacks = tileRes.blacks;
    freezes = tileRes.freezes;
    reachedEof = tileRes.reachedEof !== false;
    verifiedDuration = tileRes.sampledDuration;
    paramsOut = {
      engine: 'tile',
      tileDiff: validated.tileDiff,
      sampleFps: DEFAULT_SAMPLE_FPS,
      sampleSize: tileRes.sampleSize,
      grid: tileRes.grid,
      freezeDur: validated.freezeDur,
      blackDur: validated.blackDur,
      blackPixTh: validated.blackPixTh,
      constants: TILE_ALGO_CONSTANTS
    };
  } else {
    if (signal && signal.aborted) {
      throw new VideoDoctorError('DETECT_ABORTED', 'Analysis aborted before legacy detection.');
    }
    const legacyOpts = {
      engine: 'legacy',
      freezeNoise: validated.freezeNoise,
      freezeDur: validated.freezeDur,
      blackDur: validated.blackDur,
      blackPixTh: validated.blackPixTh
    };
    const raw = detectRawIntervals(videoPath, meta.videoDuration, legacyOpts, runner);
    blacks = raw.blacks;
    freezes = raw.freezes;
    paramsOut = legacyOpts;
  }

  if (signal && signal.aborted) {
    throw new VideoDoctorError('DETECT_ABORTED', 'Analysis aborted before event enrichment.');
  }

  const events = mergeEvents(blacks, freezes, meta.videoDuration, {
    blackDur: validated.blackDur,
    freezeDur: validated.freezeDur,
    preserveFreezeBoundaries: validated.engine === 'tile',
    reachedEof
  });

  const { thumbnailsTruncated } = enrichEvents(videoPath, meta, events, runner, verifiedDuration);
  const elapsedMs = Date.now() - t0;
  const baselineText = renderBaselineText(meta, events);

  return {
    schema: ANALYSIS_SCHEMA,
    version: VERSION,
    params: paramsOut,
    meta,
    rawCounts: { blacks: blacks.length, freezes: freezes.length },
    thumbnailsTruncated,
    events,
    baselineText,
    elapsedMs
  };
}

// Legacy synchronous entry preserved for backward compatibility (uses legacy engine explicitly)
export function analyzeVideo(videoPath, opts = {}, runner = spawnSync) {
  const validated = validateOptions({ ...opts, engine: 'legacy' });
  checkMediaTools(runner);

  let st;
  try {
    st = fs.statSync(videoPath);
  } catch {
    throw new VideoDoctorError('FILE_NOT_FOUND', 'Input video file not found or unreadable.');
  }
  if (!st.isFile()) {
    throw new VideoDoctorError('FILE_NOT_FOUND', 'Input path is not a regular file.');
  }

  const t0 = Date.now();
  const meta = probeMedia(videoPath, validated, runner);
  const detectOpts = {
    engine: 'legacy',
    freezeNoise: validated.freezeNoise,
    freezeDur: validated.freezeDur,
    blackDur: validated.blackDur,
    blackPixTh: validated.blackPixTh
  };
  const { blacks, freezes } = detectRawIntervals(videoPath, meta.videoDuration, detectOpts, runner);
  const events = mergeEvents(blacks, freezes, meta.videoDuration, detectOpts);
  const { thumbnailsTruncated } = enrichEvents(videoPath, meta, events, runner);
  const elapsedMs = Date.now() - t0;
  const baselineText = renderBaselineText(meta, events);

  return {
    schema: ANALYSIS_SCHEMA,
    version: VERSION,
    params: detectOpts,
    meta,
    rawCounts: { blacks: blacks.length, freezes: freezes.length },
    thumbnailsTruncated,
    events,
    baselineText,
    elapsedMs
  };
}

export function renderBaselineText(meta, events) {
  const lines = [`[对照 A · 纯时间戳列表] 素材: ${meta.file} (视频流 ${meta.videoDuration}s / 容器 ${meta.containerDuration}s)`];
  if (!events || events.length === 0) {
    lines.push('未检测到静止候选或黑场。');
  } else {
    for (const ev of events) {
      const kind = ev.type === 'black' ? 'black ' : 'freeze';
      const tags = [];
      if (ev.startsAtClipStart) tags.push('片头起始');
      if (ev.inferredEnd) tags.push('延至片尾');
      const note = tags.length ? `, ${tags.join('/')}` : '';
      lines.push(`${ev.id}  ${kind}: ${ev.start.toFixed(2)}s -> ${ev.end.toFixed(2)}s  (dur ${ev.duration.toFixed(2)}s${note})`);
    }
  }
  return lines.join('\n');
}

function renderFrameFigure(frameObj, caption, altText, midClass = false) {
  const cls = midClass ? ' class="mid"' : '';
  if (frameObj && frameObj.uri) {
    return `<figure${cls}><img src="${frameObj.uri}" alt="${esc(altText)}"><figcaption>${esc(caption)}</figcaption></figure>`;
  }
  const missingNote = frameObj?.skippedLimit ? '超出单页缩略图上限，未内嵌图片' : '截图获取失败';
  return `<figure${cls}><div class="frame-missing">${esc(missingNote)}</div><figcaption>${esc(caption)}</figcaption></figure>`;
}

export function renderSingleHtml(result, { videoSrc = '', blindMode = false, modeDefault = 'b', trialLabel = '', trialId = '' } = {}) {
  const safeSrc = sanitizeRelativeVideoSrc(videoSrc);
  const { meta, events, baselineText, elapsedMs, params } = result;
  const titleLabel = trialLabel || meta.file;
  const effectiveMode = modeDefault === 'a' ? 'a' : 'b';
  const includeB = !blindMode || effectiveMode === 'b';
  const includeA = !blindMode || effectiveMode === 'a';
  const showModeTabs = !blindMode;
  const safeTrialId = (trialId || meta.file).replace(/[^A-Za-z0-9_\-]/g, '_');

  const engineDesc = params?.engine === 'tile'
    ? `分块检测 ${params.grid?.[0] ?? 32}×${params.grid?.[1] ?? 18} · 阈值 ${params.tileDiff} / ${params.freezeDur}s · ${params.sampleFps ?? DEFAULT_SAMPLE_FPS}fps`
    : `旧版全局帧差 · 阈值 ${params?.freezeNoise ?? '-50dB'} / ${params?.freezeDur ?? 0.5}s`;

  const markers = includeB
    ? events.map((ev) => {
      const left = (ev.start / Math.max(0.1, meta.videoDuration)) * 100;
      const width = Math.max(1.2, (ev.duration / Math.max(0.1, meta.videoDuration)) * 100);
      return `<button class="tl-marker ${ev.type}" style="left:${left.toFixed(2)}%;width:${width.toFixed(2)}%;" title="${ev.id} ${ev.type} ${ev.start}s-${ev.end}s" onclick="jumpTo(${Math.max(0, ev.start - 0.8).toFixed(2)}, '${ev.id}')"></button>`;
    }).join('')
    : '';

  const POS_LABEL = {
    middle: { cls: 'pos-mid', text: '片中优先复核' },
    opening: { cls: 'pos-edge', text: '片头段' },
    ending: { cls: 'pos-edge', text: '片尾段' },
    whole_clip: { cls: 'pos-mid', text: '全片静止候选' }
  };

  const cards = !includeB
    ? ''
    : (events.length === 0
      ? `<div class="ok-box">未检测到画面静止候选或黑场区间。</div>`
      : events.map((ev) => {
        const typeLabel = ev.type === 'black' ? '黑场区间' : '静止候选';
        const posInfo = POS_LABEL[ev.position || 'middle'] || POS_LABEL.middle;
        const endNote = ev.inferredEnd ? '（持续至片尾）' : '';

        let audioPill = '<span class="pill calm">无音轨</span>';
        if (ev.audioStatus === 'active') {
          audioPill = `<span class="pill cue-sound">音频线索：声音持续（均值 ${ev.meanDb} dB）</span>`;
        } else if (ev.audioStatus === 'silent') {
          audioPill = `<span class="pill calm">音频线索：区间静音（均值 ${ev.meanDb ?? '-∞'} dB）</span>`;
        } else if (ev.audioStatus === 'probe_error') {
          audioPill = `<span class="pill calm">音频线索：检测失败/无法判断</span>`;
        }

        const beforeCaption = ev.frames.before.role === 'clip_start'
          ? `片头起始 · ${ev.frames.before.t.toFixed(2)}s（无前置帧）`
          : `发生前 · ${ev.frames.before.t.toFixed(2)}s`;
        const duringCaption = `${ev.type === 'black' ? '黑场中' : '静止中'} · ${ev.frames.during.t.toFixed(2)}s`;
        const afterCaption = ev.frames.after.role === 'eof_tail'
          ? `片尾末端 · ${ev.frames.after.t.toFixed(2)}s（持续至片尾，无恢复帧）`
          : (ev.frames.after.role === 'decoded_end_unverified'
            ? `已解码末端 · ${ev.frames.after.t.toFixed(2)}s（未覆盖完整片尾，恢复情况未知）`
            : `画面变化后 · ${ev.frames.after.t.toFixed(2)}s`);

        return `
      <div class="ev-card" id="card-${ev.id}" data-ev-id="${ev.id}" data-range="${ev.start.toFixed(2)}s–${ev.end.toFixed(2)}s" data-type="${typeLabel}">
        <div class="ev-top">
          <div class="ev-left">
            <span class="ev-id">${ev.id}</span>
            <span class="pill ${ev.type}">${typeLabel}</span>
            <span class="pill ${posInfo.cls}">${posInfo.text}</span>
            <span class="ev-time">${ev.start.toFixed(2)}s – ${ev.end.toFixed(2)}s（${ev.duration.toFixed(2)}s${endNote}）</span>
            ${audioPill}
          </div>
          <button class="btn-play" onclick="jumpTo(${Math.max(0, ev.start - 0.8).toFixed(2)}, '${ev.id}')">跳到此处回看</button>
        </div>
        <div class="frames-grid">
          ${renderFrameFigure(ev.frames.before, beforeCaption, '前置帧')}
          ${renderFrameFigure(ev.frames.during, duringCaption, '中段帧', true)}
          ${renderFrameFigure(ev.frames.after, afterCaption, '后置帧')}
        </div>
        <div class="verdict-row">
          <span class="verdict-label">人工结论（静止/声音仅作线索，由你定）：</span>
          <button class="v-btn" data-v="rework" onclick="setVerdict('${ev.id}','rework',this)">异常 · 需重做</button>
          <button class="v-btn" data-v="intentional" onclick="setVerdict('${ev.id}','intentional',this)">有意定格 · 保留</button>
          <button class="v-btn" data-v="unsure" onclick="setVerdict('${ev.id}','unsure',this)">无法判断</button>
        </div>
      </div>`;
      }).join(''));

  const aVerdictRows = !includeA
    ? ''
    : events.map((ev) => `
    <div class="a-row" data-ev-id="${ev.id}" data-range="${ev.start.toFixed(2)}s–${ev.end.toFixed(2)}s" data-type="${ev.type === 'black' ? '黑场' : '冻结'}">
      <span class="ev-id">${ev.id}</span>
      <span class="ev-time">${ev.type} ${ev.start.toFixed(2)}s – ${ev.end.toFixed(2)}s (${ev.duration.toFixed(2)}s${ev.inferredEnd ? '，持续至片尾' : ''})</span>
      <button class="v-btn" data-v="rework" onclick="setVerdict('${ev.id}','rework',this)">异常·需重做</button>
      <button class="v-btn" data-v="intentional" onclick="setVerdict('${ev.id}','intentional',this)">有意定格·保留</button>
      <button class="v-btn" data-v="unsure" onclick="setVerdict('${ev.id}','unsure',this)">无法判断</button>
    </div>`).join('');

  const fpsNote = meta.vfrStatus === 'vfr'
    ? '（检测到变帧率 VFR）'
    : (meta.vfrStatus === 'unknown' ? '（帧率稳定性未知）' : '');

  const paneBHtml = includeB
    ? `<div id="pane-b" class="${effectiveMode !== 'b' ? 'hidden' : ''}">${cards}</div>`
    : '';
  const paneAHtml = includeA
    ? `<div id="pane-a" class="${effectiveMode !== 'a' ? 'hidden' : ''}">
    <div class="baseline-pre">${esc(baselineText)}</div>
    <div class="ev-card">
      <strong>对照 A 人工标记（按上方时间戳手动拖动播放器回看原片后判定）</strong>
      ${aVerdictRows || '<p style="font-size:13px;color:#9ea3ae">无异常区间。</p>'}
    </div>
  </div>`
    : '';

  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Video Doctor · ${esc(titleLabel)}</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;background:#141518;color:#f3f0e8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif;line-height:1.5}
  .wrap{max-width:1120px;margin:0 auto;padding:22px 20px 48px}
  header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;border-bottom:1px solid #2b2d34;padding-bottom:14px;margin-bottom:16px}
  h1{margin:0;font-size:20px;font-weight:600}
  .sub{font-size:12px;color:#9ea3ae;margin-top:4px}
  .mode-tabs,.timer-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
  .tab-btn,.act-btn{background:#22242a;color:#d6d8df;border:1px solid #343741;padding:6px 12px;border-radius:6px;font-size:12px;cursor:pointer}
  .tab-btn.active,.act-btn.primary{background:#f3f0e8;color:#141518;border-color:#f3f0e8;font-weight:600}
  .timer-readout{font-family:Consolas,monospace;font-size:14px;font-weight:700;color:#41e2f9;min-width:68px}
  .timer-note{font-size:11px;color:#9ea3ae}
  .meta-bar{display:flex;flex-wrap:wrap;gap:10px 18px;font-size:13px;color:#c7cad1;background:#1c1e24;border:1px solid #2b2d34;border-radius:8px;padding:12px 16px;margin-bottom:14px}
  .alert{background:#3a2216;border:1px solid #d06a45;color:#ffd8c7;padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:14px}
  .warn-inline{margin-top:8px;padding:8px 12px;border-radius:6px;font-size:12px;display:none}
  .warn-inline.err{display:block;background:#3b1a1c;border:1px solid #ef4444;color:#fecaca}
  .warn-inline.ok{display:block;background:#122920;border:1px solid #10b981;color:#a7f3d0}
  .player-box{background:#0e0f12;border:1px solid #2b2d34;border-radius:10px;padding:14px;margin-bottom:18px}
  .vid-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;font-size:12px;color:#9ea3ae}
  .file-label{background:#22242a;color:#f3f0e8;border:1px solid #3a3e4c;padding:5px 10px;border-radius:6px;cursor:pointer;font-size:12px}
  .file-label input{display:none}
  video{width:100%;max-height:360px;background:#000;border-radius:6px;display:block}
  .tl-wrap{margin-top:12px}
  .tl-label{display:flex;justify-content:space-between;font-size:12px;color:#9ea3ae;margin-bottom:6px}
  .tl-bar{position:relative;height:18px;background:#262932;border-radius:999px;overflow:hidden}
  .tl-marker{position:absolute;top:0;bottom:0;border:none;cursor:pointer;padding:0}
  .tl-marker.freeze{background:#f2549e}
  .tl-marker.black{background:#f59e0b}
  .ev-card{background:#1c1e24;border:1px solid #2b2d34;border-radius:10px;padding:16px;margin-bottom:14px}
  .ev-card.hl{border-color:#41e2f9}
  .ev-top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
  .ev-left{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .ev-id{font-family:Consolas,monospace;font-weight:700;font-size:13px;color:#41e2f9}
  .ev-time{font-family:Consolas,monospace;font-size:13px;font-weight:600}
  .pill{font-size:12px;padding:2px 8px;border-radius:999px;font-weight:500}
  .pill.freeze{background:rgba(242,84,158,0.18);color:#ff94c6;border:1px solid rgba(242,84,158,0.4)}
  .pill.black{background:rgba(245,158,11,0.18);color:#fcd34d;border:1px solid rgba(245,158,11,0.4)}
  .pill.pos-mid{background:rgba(65,226,249,0.14);color:#67e8f9;border:1px solid rgba(65,226,249,0.35)}
  .pill.pos-edge{background:rgba(148,163,184,0.12);color:#cbd5e1;border:1px solid rgba(148,163,184,0.28)}
  .pill.cue-sound{background:rgba(251,146,60,0.16);color:#fdba74;border:1px solid rgba(251,146,60,0.35)}
  .pill.calm{background:rgba(148,163,184,0.15);color:#cbd5e1}
  .btn-play{background:#2a2d36;color:#f3f0e8;border:1px solid #404452;padding:6px 12px;border-radius:6px;cursor:pointer;font-size:12px}
  .btn-play:hover{background:#363a47}
  .frames-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:12px}
  figure{margin:0;background:#111318;border:1px solid #2a2d35;border-radius:6px;overflow:hidden}
  figure.mid{border-color:#f2549e}
  figure img{width:100%;display:block}
  .frame-missing{min-height:110px;display:flex;align-items:center;justify-content:center;font-size:12px;color:#fca5a5;background:#1f1619;padding:12px;text-align:center}
  figcaption{font-size:11px;color:#a5aab5;text-align:center;padding:5px;font-family:Consolas,monospace}
  .verdict-row,.a-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .a-row{padding:8px 0;border-top:1px solid #262830}
  .verdict-label{font-size:12px;color:#9ea3ae}
  .v-btn{background:#22242a;color:#d6d8df;border:1px solid #353844;padding:5px 10px;border-radius:6px;cursor:pointer;font-size:12px}
  .v-btn.sel-rework{background:#b91c1c;color:#fff;border-color:#ef4444}
  .v-btn.sel-intentional{background:#065f46;color:#fff;border-color:#10b981}
  .v-btn.sel-unsure{background:#854d0e;color:#fff;border-color:#eab308}
  .ok-box{background:#122920;border:1px solid #10b981;color:#a7f3d0;padding:16px;border-radius:8px;font-size:14px}
  .baseline-pre{background:#0e0f12;border:1px solid #2b2d34;border-radius:8px;padding:16px;font-family:Consolas,monospace;font-size:13px;white-space:pre-wrap;color:#d1d5db;margin-bottom:14px}
  .export-box{background:#1c1e24;border:1px solid #2b2d34;border-radius:10px;padding:14px;margin-top:18px}
  .export-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
  .export-actions{display:flex;gap:8px;flex-wrap:wrap}
  .export-box pre{margin:8px 0 0;font-family:Consolas,monospace;font-size:12px;color:#cbd5e1;white-space:pre-wrap}
  .hidden{display:none}
</style></head><body><div class="wrap">
  <header>
    <div>
      <h1>Video Doctor · ${esc(titleLabel)}</h1>
      <div class="sub">本地离线报告 v${VERSION}（分析耗时 ${elapsedMs} ms · ${esc(engineDesc)} · 默认匿名编号，不含本机路径 · 原片只读）</div>
    </div>
    <div class="timer-bar">
      <span class="timer-readout" id="timerOut">00.0s</span>
      ${blindMode
        ? `<span class="timer-note" id="timerNote">盲测口径：打开即起表，改判续计全程</span>`
        : `<button class="act-btn" id="timerBtn" onclick="toggleTimer()">开始复核计时</button>`}
      ${showModeTabs ? `
      <button class="tab-btn ${effectiveMode === 'b' ? 'active' : ''}" onclick="showPane('b',this)">报告 B · 三帧证据</button>
      <button class="tab-btn ${effectiveMode === 'a' ? 'active' : ''}" onclick="showPane('a',this)">对照 A · 纯时间表</button>` : ''}
    </div>
  </header>

  <div class="meta-bar">
    <span>画面：${meta.width}×${meta.height} (${esc(meta.videoCodec)})</span>
    <span>视频流时长：<strong>${meta.videoDuration}s</strong></span>
    <span>音轨时长：<strong>${meta.audioDuration !== null ? meta.audioDuration + 's' : '无音轨'}</strong></span>
    <span>帧率：${meta.avgFps ?? '未知'} fps${fpsNote}</span>
    <span>待复核区间：<strong>${events.length}</strong> 处</span>
  </div>

  ${meta.durationMismatchWarning ? `<div class="alert">音画时长不一致提醒：音频流（${meta.audioDuration}s）与视频流（${meta.videoDuration}s）相差 ${meta.durationDiff > 0 ? '+' : ''}${meta.durationDiff}s。本报告按视频流时长定位，已避免将音轨尾部误判为画面冻结。</div>` : ''}
  ${result.thumbnailsTruncated ? `<div class="alert">事件较多提醒：仅前 ${MAX_THUMBNAIL_EVENTS} 处区间嵌入了三帧缩略图，其余区间保留时间与音频线索以控制单页体积。</div>` : ''}

  <div class="player-box">
    <div class="vid-head">
      <span id="vidStatus">${safeSrc ? '已通过相对路径加载本地测试片（不含本机盘符）' : '未内嵌本机路径（保护隐私）；点右侧按钮可临时载入本地原片回看'}</span>
      <label class="file-label">选择本地原片关联回看<input type="file" accept="video/*" onchange="attachLocalVideo(this)"></label>
    </div>
    <video id="vid" controls preload="metadata"${safeSrc ? ` src="${esc(safeSrc)}"` : ''}></video>
    <div id="vidErr" class="warn-inline"></div>
    ${includeB ? `<div class="tl-wrap" id="tlWrap" ${effectiveMode === 'a' ? 'style="display:none"' : ''}>
      <div class="tl-label"><span>0.00s</span><span>点击红/黄区间直接跳播复核</span><span>${meta.videoDuration.toFixed(2)}s</span></div>
      <div class="tl-bar">${markers}</div>
    </div>` : ''}
  </div>

  ${paneBHtml}
  ${paneAHtml}

  <div class="export-box">
    <div class="export-head">
      <strong>复核与返工记录（须完成全部区间判定后方可导出正式盲测记录）</strong>
      <div class="export-actions">
        <button class="act-btn primary" onclick="finalizeReview()">完成复核并提交停表</button>
        <button class="act-btn" onclick="downloadReviewJson()">下载复核 JSON</button>
        <button class="act-btn" onclick="copyReport()">复制复核 JSON</button>
      </div>
    </div>
    <div id="exportStatus" class="warn-inline"></div>
    <pre id="reworkOut">尚未标记任何区间。</pre>
  </div>
</div>
<script>
const REVIEW_CONFIG = ${JSON.stringify({
  schema: 'video-doctor-review-v2',
  trialId: safeTrialId,
  mode: effectiveMode,
  blindMode: Boolean(blindMode),
  totalEvents: events.length
})};
const verdicts = {};
const eventMeta = ${JSON.stringify(events.map((e) => ({ id: e.id, type: e.type, start: e.start, end: e.end, range: `${e.start.toFixed(2)}s–${e.end.toFixed(2)}s` })))};
const openedAtMs = Date.now();
const openedAtIso = new Date(openedAtMs).toISOString();
const sessionId = (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function')
  ? crypto.randomUUID()
  : ('sess-' + openedAtMs.toString(36) + '-' + Math.random().toString(36).slice(2, 10));
let timerStart = REVIEW_CONFIG.blindMode ? openedAtMs : null;
let timerHandle = null;
let elapsedSec = 0;
let finalized = false;
let submittedAtIso = null;
let revisionCount = 0;

function showMsg(elId, cls, text){
  const el = document.getElementById(elId);
  if(!el) return;
  el.className = 'warn-inline ' + cls;
  el.textContent = text;
}
function clearMsg(elId){
  const el = document.getElementById(elId);
  if(!el) return;
  el.className = 'warn-inline';
  el.textContent = '';
}
function refreshElapsed(){
  if(REVIEW_CONFIG.blindMode){
    if(!finalized) elapsedSec = Math.max(0.01, (Date.now() - openedAtMs) / 1000);
  } else if(timerHandle && timerStart !== null){
    elapsedSec = Math.max(0.01, (Date.now() - timerStart) / 1000);
  }
  const out = document.getElementById('timerOut');
  if(out) out.textContent = elapsedSec.toFixed(1) + 's';
}
function startClockTick(){
  if(timerHandle) return;
  if(!REVIEW_CONFIG.blindMode){
    timerStart = Date.now() - elapsedSec * 1000;
    const btn = document.getElementById('timerBtn');
    if(btn){ btn.textContent = '暂停计时'; btn.classList.add('primary'); }
  }
  timerHandle = setInterval(refreshElapsed, 100);
}
function stopClockTick(){
  refreshElapsed();
  if(timerHandle){
    clearInterval(timerHandle);
    timerHandle = null;
  }
  if(!REVIEW_CONFIG.blindMode){
    const btn = document.getElementById('timerBtn');
    if(btn){ btn.textContent = '继续计时'; btn.classList.remove('primary'); }
  }
}
function ensureTimerStarted(){
  if(REVIEW_CONFIG.blindMode){
    if(!finalized) startClockTick();
    return;
  }
  if(finalized || timerHandle) return;
  startClockTick();
}
function toggleTimer(){
  if(REVIEW_CONFIG.blindMode) return;
  if(timerHandle){
    stopClockTick();
    updateSummary();
  } else {
    finalized = false;
    startClockTick();
  }
}
(function initSession(){
  if(REVIEW_CONFIG.blindMode){
    startClockTick();
  }
  const v = document.getElementById('vid');
  if(!v) return;
  v.addEventListener('play', ()=>{ ensureTimerStarted(); clearMsg('vidErr'); });
  v.addEventListener('error', ()=>{
    showMsg('vidErr', 'err', '视频无法加载或解码，请确认原片相对路径有效，或点击右上角“选择本地原片关联回看”重新载入。');
  });
})();
function attachLocalVideo(input){
  const f = input.files && input.files[0];
  if(!f) return;
  clearMsg('vidErr');
  const v = document.getElementById('vid');
  v.src = URL.createObjectURL(f);
  document.getElementById('vidStatus').textContent = '已本地关联播放：' + f.name + '（仅浏览器内存读取，零上传）';
}
function showPane(p, btn){
  const pb = document.getElementById('pane-b');
  const pa = document.getElementById('pane-a');
  if(pb) pb.classList.toggle('hidden', p !== 'b');
  if(pa) pa.classList.toggle('hidden', p !== 'a');
  const tl = document.getElementById('tlWrap');
  if(tl) tl.style.display = p === 'b' ? '' : 'none';
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  if(btn) btn.classList.add('active');
}
function jumpTo(sec, id){
  ensureTimerStarted();
  const v = document.getElementById('vid');
  if(!v || !v.src){
    showMsg('vidErr', 'err', '尚未关联原片，无法跳播。请点击右上角“选择本地原片关联回看”载入本地视频。');
  } else {
    clearMsg('vidErr');
    try {
      v.currentTime = sec;
      const p = v.play();
      if(p && typeof p.catch === 'function'){
        p.catch(()=>{ showMsg('vidErr', 'err', '浏览器阻止了自动播放，请手动点击视频播放键从 ' + sec.toFixed(2) + 's 继续查看。'); });
      }
    } catch {
      showMsg('vidErr', 'err', '跳转到 ' + sec.toFixed(2) + 's 失败，请等待视频元数据加载完成后重试。');
    }
  }
  document.querySelectorAll('.ev-card').forEach(c => c.classList.remove('hl'));
  const card = document.getElementById('card-' + id);
  if(card) card.classList.add('hl');
}
function setVerdict(id, val, btn){
  if(finalized){
    finalized = false;
    submittedAtIso = null;
    revisionCount++;
    refreshElapsed();
    startClockTick();
  } else {
    ensureTimerStarted();
  }
  verdicts[id] = val;
  document.querySelectorAll('[data-ev-id="' + id + '"] .v-btn').forEach(b => {
    b.className = 'v-btn';
    if(b.dataset.v === val) b.classList.add('sel-' + val);
  });
  clearMsg('exportStatus');
  updateSummary();
}
function getMissingIds(){
  return eventMeta.filter(m => !verdicts[m.id]).map(m => m.id);
}
function buildRecord(){
  refreshElapsed();
  const missing = getMissingIds();
  return {
    schema: REVIEW_CONFIG.schema,
    sessionId,
    trialId: REVIEW_CONFIG.trialId,
    mode: REVIEW_CONFIG.mode,
    blindMode: REVIEW_CONFIG.blindMode,
    openedAt: openedAtIso,
    submittedAt: submittedAtIso,
    revisionCount,
    elapsedSec: +elapsedSec.toFixed(2),
    completedAll: missing.length === 0,
    totalEvents: eventMeta.length,
    missingIds: missing,
    verdicts: eventMeta.map(m => ({ id: m.id, type: m.type, start: m.start, end: m.end, verdict: verdicts[m.id] || null }))
  };
}
function updateSummary(){
  const rec = buildRecord();
  document.getElementById('reworkOut').textContent = JSON.stringify(rec, null, 2);
}
function validateCompleteForExport(){
  refreshElapsed();
  const missing = getMissingIds();
  if(missing.length > 0){
    showMsg('exportStatus', 'err', '尚有未判定的区间（' + missing.join(', ') + '），请全部完成判定后再提交/导出。');
    return false;
  }
  if(elapsedSec <= 0){
    showMsg('exportStatus', 'err', '计时器尚未记录有效耗时（必须 > 0s）。');
    return false;
  }
  return true;
}
function markFinalizedNow(){
  const finalMs = Date.now();
  if(REVIEW_CONFIG.blindMode){
    elapsedSec = Math.max(0.01, (finalMs - openedAtMs) / 1000);
  } else {
    refreshElapsed();
  }
  finalized = true;
  submittedAtIso = new Date(finalMs).toISOString();
  stopClockTick();
}
function finalizeReview(){
  if(!validateCompleteForExport()) return;
  if(!finalized){
    markFinalizedNow();
  }
  updateSummary();
  showMsg('exportStatus', 'ok', '已完成全部 ' + eventMeta.length + ' 处区间判定（总耗时 ' + elapsedSec.toFixed(1) + 's，改判 ' + revisionCount + ' 次），现可下载或复制复核 JSON。');
}
function downloadReviewJson(){
  if(REVIEW_CONFIG.blindMode && !validateCompleteForExport()) return;
  if(!finalized){
    markFinalizedNow();
  }
  updateSummary();
  const payload = JSON.stringify(buildRecord(), null, 2);
  try {
    const blob = new Blob([payload], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = REVIEW_CONFIG.trialId + '_review.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(()=>URL.revokeObjectURL(url), 1000);
    showMsg('exportStatus', 'ok', '已下载复核记录文件：' + REVIEW_CONFIG.trialId + '_review.json');
  } catch {
    showMsg('exportStatus', 'err', '自动下载失败，请手动复制下方 JSON 内容保存。');
  }
}
function copyReport(){
  if(REVIEW_CONFIG.blindMode && !validateCompleteForExport()) return;
  if(!finalized){
    markFinalizedNow();
  }
  updateSummary();
  const txt = document.getElementById('reworkOut').textContent;
  if(!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function'){
    showMsg('exportStatus', 'err', '当前浏览器环境不支持一键复制，请点击“下载复核 JSON”或手动选中下方文本复制。');
    return;
  }
  navigator.clipboard.writeText(txt).then(()=>{
    showMsg('exportStatus', 'ok', '复核 JSON 已复制到剪贴板。');
  }).catch(()=>{
    showMsg('exportStatus', 'err', '剪贴板写入被拒绝，请点击“下载复核 JSON”或手动选中下方文本复制。');
  });
}
</script></body></html>`;
}

export function parseCliArgs(argv) {
  const VALUE_FLAGS = new Set([
    '--out', '--baseline', '--json', '--video-src',
    '--engine', '--tile-diff', '--noise',
    '--freeze-dur', '--black-dur', '--black-pix-th', '--label'
  ]);
  const BOOL_FLAGS = new Set(['--keep-filename', '--help', '-h']);
  const seenFlags = new Set();

  // Keep engine/tileDiff/freezeNoise undefined unless explicitly supplied by caller!
  const parsed = {
    help: false,
    video: null,
    out: null,
    baseline: null,
    json: null,
    videoSrc: '',
    engine: undefined,
    tileDiff: undefined,
    freezeNoise: undefined,
    freezeDur: undefined,
    blackDur: undefined,
    blackPixTh: undefined,
    label: undefined,
    keepFilename: false
  };

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (BOOL_FLAGS.has(tok)) {
      if (tok === '--keep-filename') {
        if (seenFlags.has(tok)) throw new VideoDoctorError('DUPLICATE_OPTION', `Duplicate option: ${tok}`);
        seenFlags.add(tok);
        parsed.keepFilename = true;
      } else {
        parsed.help = true;
      }
      continue;
    }
    if (VALUE_FLAGS.has(tok)) {
      if (seenFlags.has(tok)) {
        throw new VideoDoctorError('DUPLICATE_OPTION', `Duplicate option: ${tok}`);
      }
      seenFlags.add(tok);
      if (i + 1 >= argv.length) {
        throw new VideoDoctorError('MISSING_OPTION_VALUE', `Option ${tok} requires a value.`);
      }
      const next = argv[++i];
      if (next.startsWith('--')) {
        throw new VideoDoctorError('MISSING_OPTION_VALUE', `Option ${tok} requires a value.`);
      }
      switch (tok) {
        case '--out': parsed.out = next; break;
        case '--baseline': parsed.baseline = next; break;
        case '--json': parsed.json = next; break;
        case '--video-src': parsed.videoSrc = next; break;
        case '--engine': parsed.engine = next; break;
        case '--tile-diff': parsed.tileDiff = next; break;
        case '--noise': parsed.freezeNoise = next; break;
        case '--freeze-dur': parsed.freezeDur = next; break;
        case '--black-dur': parsed.blackDur = next; break;
        case '--black-pix-th': parsed.blackPixTh = next; break;
        case '--label': parsed.label = next; break;
      }
      continue;
    }
    if (tok.startsWith('-')) {
      throw new VideoDoctorError('UNKNOWN_OPTION', 'Unknown CLI option provided (details suppressed for privacy).');
    }
    if (parsed.video !== null) {
      throw new VideoDoctorError('EXTRA_ARGUMENT', 'Only one input video argument is allowed.');
    }
    parsed.video = tok;
  }

  return parsed;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log('Usage: node video-doctor.mjs <video.mp4> [--out report.html] [--baseline base.txt] [--json out.json] [--video-src rel/path.mp4] [--label clip-01] [--keep-filename] [--engine tile|legacy] [--tile-diff 2.5] [--freeze-dur 0.5] [--black-dur 0.3] [--black-pix-th 0.06] [--noise -50dB (legacy)]');
    process.exit(args.length === 0 ? 2 : 0);
  }
  (async () => {
    try {
      const cli = parseCliArgs(args);
      if (!cli.video) {
        throw new VideoDoctorError('MISSING_INPUT', 'Missing input video file argument.');
      }
      const validated = validateOptions(cli);
      if (validated.deprecatedNoiseFallback) {
        console.error('[VideoDoctor DEPRECATION] --noise selected legacy FFmpeg freezedetect engine; use default tile engine (--tile-diff) instead.');
      }
      const safeVideoSrc = sanitizeRelativeVideoSrc(cli.videoSrc);
      assertSafeOutputTargets(cli.video, [
        { flag: '--out', path: cli.out },
        { flag: '--baseline', path: cli.baseline },
        { flag: '--json', path: cli.json }
      ]);

      const res = await analyzeVideoAsync(cli.video, cli);

      if (cli.out) safeWriteFile(cli.out, renderSingleHtml(res, { videoSrc: safeVideoSrc }));
      if (cli.baseline) safeWriteFile(cli.baseline, res.baselineText);
      if (cli.json) {
        const slim = {
          ...res,
          events: res.events.map((e) => ({
            ...e,
            frames: {
              before: e.frames.before.t,
              beforeRole: e.frames.before.role,
              during: e.frames.during.t,
              after: e.frames.after.t,
              afterRole: e.frames.after.role,
              allExtracted: Boolean(e.frames.before.uri && e.frames.during.uri && e.frames.after.uri)
            }
          }))
        };
        safeWriteFile(cli.json, JSON.stringify(slim, null, 2));
      }
      console.log(`Analyzed ${res.meta.file} [${res.params.engine}]: ${res.events.length} event(s) in ${res.elapsedMs}ms`);
    } catch (err) {
      const code = err instanceof VideoDoctorError ? err.code : 'INTERNAL_ERROR';
      const msg = err instanceof VideoDoctorError ? err.message : 'Unexpected runtime error (details suppressed to avoid leaking local paths).';
      console.error(`[VideoDoctor ${code}] ${msg}`);
      process.exit(2);
    }
  })();
}
