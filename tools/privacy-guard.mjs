#!/usr/bin/env node
// OpenSourceLab Permanent Privacy, Secret & Local-Path Sanitization Guard (v2.5)
// Scans files/directories before any commit, report export, or public release.
// Capabilities:
//   - Catches hyphen & underscore API keys (sk-proj-, sk_live_, sk_test_, pk_test_, rk_test_, whsec_, etc.),
//     special-char assignment secrets (api_secret=...), multiline JSON/object secrets,
//     JSON \uXXXX Unicode-escaped secrets/UNC paths, strict UTF-8 & UTF-16 LE/BE (with/without BOM),
//     Windows/Unix/network file:// URIs, Unicode UNC paths, single-char emails, China mobile phones,
//     sensitive filenames, and .env/key files.
//   - Zero silent skips: known binary media is counted explicitly (and filenames scanned);
//     invalid BOM/UTF-8/UTF-16 encodings, unknown binaries, symlinks, oversized files, read errors,
//     and 0-file scans return INCOMPLETE (exit 2).
//   - Whole-segment filename/path anonymization prevents ANY secret tail from leaking in audit output.
// Exit code: 0 = PASS, 1 = FAIL (violations found), 2 = INCOMPLETE / USAGE ERROR

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const SKIP_DIRS = new Set(['.git', 'node_modules', '.obsidian', '.stfolder']);
export const TEXT_EXTS = new Set([
  '.md', '.txt', '.html', '.htm', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.json', '.svg', '.css', '.yml', '.yaml', '.sh', '.ps1', '.py', '.csv',
  '.env', '.ini', '.cfg', '.conf', '.toml', '.xml', '.properties', '.sql', '.log'
]);
export const BINARY_MEDIA_EXTS = new Set([
  '.mp4', '.mov', '.mkv', '.webm', '.avi', '.m4v',
  '.mp3', '.wav', '.aac', '.flac', '.ogg',
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.bmp',
  '.woff', '.woff2', '.ttf', '.otf'
]);
export const SENSITIVE_EXTS = new Set(['.env', '.pem', '.key', '.p12', '.pfx', '.jks', '.keystore', '.crt']);
export const BINARY_KEY_EXTS = new Set(['.p12', '.pfx', '.jks', '.keystore']);
export const SENSITIVE_BASENAME_RE = /^(?:\.env(?:\..+)?|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|\.npmrc|\.netrc|credentials\.json|secrets?\.(?:json|ya?ml|env|txt))$/i;

export const DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024;

const BENIGN_SECRET_PLACEHOLDER_RE = /^(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])$/i;
const SENSITIVE_JSON_KEY_NAME_RE = /^(?:[A-Za-z0-9_]*?(?:api_?key|api_?secret|secret_?key|client_?secret|access_?token|refresh_?token|auth_?token|private_?key|password|passwd|apiKey|apiSecret|accessToken|refreshToken|authToken|clientSecret|privateKey|secretKey)|token|secret)$/i;

// Single-line rules (catches seamless, hyphen, and underscore key prefixes!)
export const LINE_RULES = [
  { id: 'API_KEY_OPENAI_ANTHROPIC', re: /(?:sk[-_](?:proj|ant|live|test)[-_][A-Za-z0-9_\-]{12,}|(?<![A-Za-z0-9])sk[-_][A-Za-z0-9_\-]{12,})/g, desc: 'OpenAI/Anthropic/Stripe-style sk- or sk_ key' },
  { id: 'API_KEY_GITHUB', re: /(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{12,}/g, desc: 'GitHub token' },
  { id: 'API_KEY_CLOUD_OTHER', re: /(?:(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{20,}|shpat_[A-Za-z0-9]{16,}|shpss_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{12,}|glpat-[A-Za-z0-9_\-]{12,}|(?:pk|rk)[-_](?:live|test)[-_][A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{16,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|sq0[a-z]{3}-[A-Za-z0-9_\-]{16,}|Bearer\s+[A-Za-z0-9_\-\.]{20,})|(?<![A-Za-z0-9])(?:xai-[A-Za-z0-9_\-]{12,}|hf_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_\-]{16,}|gsk_[A-Za-z0-9]{16,}|pplx-[A-Za-z0-9]{16,}))/g, desc: 'Cloud/platform API key or Bearer token' },
  { id: 'PRIVATE_KEY_BLOCK', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, desc: 'Private key block' },
  { id: 'JWT_TOKEN', re: /(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g, desc: 'JWT token' },
  { id: 'LOCAL_USER_PATH', re: /(?:[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s"'<>`]+|\/Users\/[^/\s"'<>`]+|\/home\/[^/\s"'<>`]+)/gi, desc: 'OS user home path' },
  { id: 'LOCAL_DRIVE_PATH', re: /(?<![A-Za-z0-9\-.])[A-Za-z]:(?:\\[^\s"'<>`()\[\]]*|\/(?![/\s"'<>`])[^\s"'<>`()\[\]]+)/g, desc: 'Local Windows drive absolute path' },
  { id: 'FILE_URI', re: /\bfile:\/\/[^\s"'<>`()\[\],，。、；：（）]+/gi, desc: 'Local or network file:// URI' },
  { id: 'UNC_PATH', re: /(?:^|[\s"'=(`：，。（【「])(?:\\\\[^\s\\/"'<>`|:*?^$()\[\]{}+]{2,}\\[^\s\\/"'<>`|:*?^$()\[\]{}+]{1,}|\\\\\\\\[^\s\\/"'<>`|:*?^$()\[\]{}+]{2,}\\\\[^\s\\/"'<>`|:*?^$()\[\]{}+]{1,})/g, desc: 'Windows UNC network path (raw or JSON-escaped, ASCII or Unicode)' },
  { id: 'BRAIN_INTERNAL_PATH', re: /\.gemini[\\/]+antigravity[\\/]+brain/gi, desc: 'Antigravity brain internal path' },
  { id: 'PERSONAL_EMAIL', re: /(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@(?!users\.noreply\.github\.com\b|example\.com\b|example\.org\b|local\.invalid\b|\d+x\.(?:png|jpe?g|webp|svg)\b)[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/gi, desc: 'Non-noreply email address' },
  { id: 'CN_MOBILE_PHONE', re: /(?<!\d)1[3-9]\d(?:\d{8}|-\d{4}-\d{4}| \d{4} \d{4}|-\d{8})(?!\d)/g, desc: 'China mobile phone pattern' }
];

// Multiline rules (covers quoted/unquoted comma, special-char & slash assignment values and multiline JSON/object secrets)
export const MULTILINE_RULES = [
  { id: 'SENSITIVE_ENV_ASSIGN', re: /(?<![A-Za-z0-9])(?:[A-Za-z0-9_]*?(?:API_?KEY|API_?SECRET|SECRET_?KEY|CLIENT_?SECRET|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD)|SECRET|TOKEN)\s*=\s*(?:["'](?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])["'])[^"'\r\n]{6,}["']|(?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])(?:$|[\s"'`;}\])]))[^\s"'`;}\])\\]{6,})/gi, desc: 'Hardcoded secret env/assignment value' },
  { id: 'SENSITIVE_JSON_KV', re: /["'](?:[A-Za-z0-9_]*?(?:api_?key|api_?secret|secret_?key|client_?secret|access_?token|refresh_?token|auth_?token|private_?key|password|passwd|apiKey|apiSecret|accessToken|refreshToken|authToken|clientSecret|privateKey|secretKey)|token|secret)["']\s*:\s*["'](?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])["'])[^\s"'\\]{6,}["']/gi, desc: 'Hardcoded JSON secret key-value (single or multiline)' },
  { id: 'SENSITIVE_OBJ_KV', re: /(?<![A-Za-z0-9])(?:api_?key|api_?secret|secret_?key|client_?secret|access_?token|refresh_?token|auth_?token|private_?key|password|passwd|apiKey|apiSecret|accessToken|refreshToken|authToken|clientSecret|privateKey|secretKey)\s*:\s*["'](?!(?:true|false|null|undefined|none|empty|redacted|masked|placeholder|example|changeme|\*{3,}|\[REDACTED[^\]]*\])["'])[^\s"'\\]{6,}["']/gi, desc: 'Hardcoded object literal secret value (single or multiline)' }
];

// Whole-value segment assignment check: ONLY exempts when the ENTIRE remaining value equals a benign placeholder
// (eliminates prefix, dot, and space delimiter loopholes).
const SENSITIVE_SEGMENT_ASSIGN_PREFIX_RE = /(?<![A-Za-z0-9])(?:[A-Za-z0-9_]*?(?:API_?KEY|API_?SECRET|SECRET_?KEY|CLIENT_?SECRET|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|PASSWORD|PASSWD)|SECRET|TOKEN)\s*=\s*(.+)$/i;

export function hasSensitiveAssignmentInSegment(seg) {
  const m = SENSITIVE_SEGMENT_ASSIGN_PREFIX_RE.exec(String(seg ?? ''));
  if (!m) return false;
  let val = m[1].trim();
  if (!val) return false;
  if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
    val = val.slice(1, -1).trim();
  }
  if (!val) return false;
  return !BENIGN_SECRET_PLACEHOLDER_RE.test(val);
}

export const RULES = [...LINE_RULES, ...MULTILINE_RULES];

function hashShort(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 6);
}

function maskValue(raw) {
  const s = String(raw).replace(/\s+/g, ' ').trim();
  if (s.length <= 8) return '***';
  // Never echo secret tail characters into audit output
  return `${s.slice(0, 3)}***[len:${s.length}]`;
}

function isSensitiveFile(baseName, ext) {
  return SENSITIVE_BASENAME_RE.test(baseName) || SENSITIVE_EXTS.has(ext);
}

function textMatchesAnyRule(str) {
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    if (rule.re.test(str)) return true;
  }
  return false;
}

function segmentMatchesAnyRule(seg) {
  if (hasSensitiveAssignmentInSegment(seg)) return true;
  return textMatchesAnyRule(seg);
}

// Whole-segment anonymization: if ANY filename or directory segment contains a sensitive pattern,
// replace the ENTIRE segment with [REDACTED_NAME#<hash>] and NEVER re-attach any unverified suffix/tail.
export function sanitizeAuditLabel(relLabel) {
  const raw = String(relLabel || '');
  if (!raw) return '';
  const segs = raw.split(/[\\/]+/);
  const cleanSegs = segs.map((seg) => {
    if (!seg) return seg;
    const ext = path.extname(seg).toLowerCase();
    const sensitive = isSensitiveFile(seg, ext) || segmentMatchesAnyRule(seg);
    if (!sensitive) return seg;
    return `[REDACTED_NAME#${hashShort(seg)}]`;
  });
  const joined = cleanSegs.join('/');
  if (segmentMatchesAnyRule(joined)) {
    return `[REDACTED_PATH#${hashShort(raw)}]`;
  }
  return joined;
}

// Strict decoding for UTF-8 and UTF-16 LE/BE (with or without BOM).
// Any invalid UTF-8/UTF-16 sequence, odd-length UTF-16 payload, unpaired surrogate, or NUL byte fails closed!
export function decodeBufferAsText(buf) {
  if (!buf || buf.length === 0) return { isText: true, encoding: 'utf8', text: '' };

  // 1. UTF-8 BOM (strict fatal decode + reject NUL)
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(3));
      if (text.includes('\u0000')) return { isText: false, encoding: 'invalid-utf8-bom', text: '' };
      return { isText: true, encoding: 'utf8-bom', text };
    } catch {
      return { isText: false, encoding: 'invalid-utf8-bom', text: '' };
    }
  }

  // 2. UTF-16 LE BOM (must have even payload length, fatal decode, reject NUL / UTF-32)
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) {
      return { isText: false, encoding: 'invalid-utf16le-bom', text: '' };
    }
    try {
      const text = new TextDecoder('utf-16le', { fatal: true }).decode(body);
      if (text.includes('\u0000')) return { isText: false, encoding: 'invalid-utf16le-bom', text: '' };
      return { isText: true, encoding: 'utf16le-bom', text };
    } catch {
      return { isText: false, encoding: 'invalid-utf16le-bom', text: '' };
    }
  }

  // 3. UTF-16 BE BOM (must have even payload length, fatal decode, reject NUL)
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const body = buf.subarray(2);
    if (body.length % 2 !== 0) {
      return { isText: false, encoding: 'invalid-utf16be-bom', text: '' };
    }
    try {
      const text = new TextDecoder('utf-16be', { fatal: true }).decode(body);
      if (text.includes('\u0000')) return { isText: false, encoding: 'invalid-utf16be-bom', text: '' };
      return { isText: true, encoding: 'utf16be-bom', text };
    } catch {
      return { isText: false, encoding: 'invalid-utf16be-bom', text: '' };
    }
  }

  // 4. Prefer strict UTF-8 FIRST when there are no NUL bytes (avoids misrouting valid pure-Unicode UTF-8)
  const checkLen = Math.min(buf.length, 8192);
  let hasZeroByte = false;
  let badCtrl = 0;
  for (let i = 0; i < checkLen; i++) {
    const b = buf[i];
    if (b === 0) { hasZeroByte = true; break; }
    if (b < 0x09 || (b > 0x0d && b < 0x20)) badCtrl++;
  }
  if (!hasZeroByte && badCtrl / checkLen <= 0.05) {
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
      if (!text.includes('\u0000')) {
        return { isText: true, encoding: 'utf8', text };
      }
    } catch { /* fall through to binary rejection */ }
    return { isText: false, encoding: 'binary', text: '' };
  }

  // 5. Heuristic BOM-less UTF-16 LE / BE detection when NUL bytes follow alternating ASCII cadence (strict fatal decode)
  const sampleLen = Math.min(buf.length, 512);
  if (hasZeroByte && sampleLen >= 4 && buf.length % 2 === 0) {
    let evenZeros = 0;
    let oddZeros = 0;
    const pairs = Math.floor(sampleLen / 2);
    for (let i = 0; i < pairs * 2; i += 2) {
      if (buf[i] === 0) evenZeros++;
      if (buf[i + 1] === 0) oddZeros++;
    }
    const hasExcessiveCtrl = (str) => {
      const n = Math.min(str.length, 4096);
      if (n === 0) return false;
      let bad = 0;
      for (let i = 0; i < n; i++) {
        const c = str.charCodeAt(i);
        if (c === 0 || c < 0x09 || (c > 0x0d && c < 0x20)) bad++;
      }
      return bad / n > 0.05;
    };
    if (oddZeros / pairs > 0.35 && evenZeros / pairs < 0.1) {
      try {
        const text = new TextDecoder('utf-16le', { fatal: true }).decode(buf);
        if (!text.includes('\u0000') && !hasExcessiveCtrl(text)) return { isText: true, encoding: 'utf16le', text };
      } catch { /* fall through */ }
      return { isText: false, encoding: 'invalid-utf16le', text: '' };
    }
    if (evenZeros / pairs > 0.35 && oddZeros / pairs < 0.1) {
      try {
        const text = new TextDecoder('utf-16be', { fatal: true }).decode(buf);
        if (!text.includes('\u0000') && !hasExcessiveCtrl(text)) return { isText: true, encoding: 'utf16be', text };
      } catch { /* fall through */ }
      return { isText: false, encoding: 'invalid-utf16be', text: '' };
    }
  }

  return { isText: false, encoding: 'binary', text: '' };
}

function lineNumberAtOffset(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function scanTextCore(text, safeLabel, findings, seen, lineOverride = null) {
  const pushUnique = (line, rule, raw) => {
    const masked = maskValue(raw);
    const key = `${rule.id}|${line}|${masked}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      file: safeLabel,
      line,
      rule: rule.id,
      desc: rule.desc,
      masked
    });
  };

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of LINE_RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(line)) !== null) {
        pushUnique(lineOverride !== null ? lineOverride : i + 1, rule, m[0]);
      }
    }
  }

  for (const rule of MULTILINE_RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text)) !== null) {
      const ln = lineOverride !== null ? lineOverride : lineNumberAtOffset(text, m.index);
      pushUnique(ln, rule, m[0]);
    }
  }
}

// Iterative JSON traversal (handles arbitrary nesting depth without stack overflow or depth-cap bypass)
function walkParsedJsonValues(root, safeLabel, findings, seen) {
  const stack = [root];
  while (stack.length > 0) {
    const node = stack.pop();
    if (node === null || node === undefined) continue;
    if (typeof node === 'string') {
      scanTextCore(node, safeLabel, findings, seen, 0);
      continue;
    }
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        stack.push(node[i]);
      }
      continue;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        scanTextCore(k, safeLabel, findings, seen, 0);
        if (typeof v === 'string') {
          scanTextCore(v, safeLabel, findings, seen, 0);
          const trimmed = v.trim();
          if (
            SENSITIVE_JSON_KEY_NAME_RE.test(k) &&
            trimmed.length >= 6 &&
            !BENIGN_SECRET_PLACEHOLDER_RE.test(trimmed)
          ) {
            const masked = maskValue(`${k}:${trimmed}`);
            const dedupKey = `SENSITIVE_JSON_KV|0|${masked}`;
            if (!seen.has(dedupKey)) {
              seen.add(dedupKey);
              findings.push({
                file: safeLabel,
                line: 0,
                rule: 'SENSITIVE_JSON_KV',
                desc: 'Hardcoded JSON secret key-value (decoded JSON)',
                masked
              });
            }
          }
        } else if (typeof v === 'number' && Number.isFinite(v)) {
          const numStr = String(v);
          if (SENSITIVE_JSON_KEY_NAME_RE.test(k) && numStr.length >= 8) {
            const masked = maskValue(`${k}:${numStr}`);
            const dedupKey = `SENSITIVE_JSON_KV|0|${masked}`;
            if (!seen.has(dedupKey)) {
              seen.add(dedupKey);
              findings.push({
                file: safeLabel,
                line: 0,
                rule: 'SENSITIVE_JSON_KV',
                desc: 'Hardcoded numeric JSON secret key-value (decoded JSON)',
                masked
              });
            }
          }
        } else {
          stack.push(v);
        }
      }
    }
  }
}

export function scanContent(content, relLabel, { isJsonHint = false } = {}) {
  const safeLabel = sanitizeAuditLabel(relLabel);
  const text = String(content || '');
  const findings = [];
  const seen = new Set();

  // 1. Raw text scan (single-line + multiline rules)
  scanTextCore(text, safeLabel, findings, seen);

  // 2. Decoded JSON tree scan (automatically resolves \uXXXX, surrogate pairs, \\, \/)
  const trimmed = text.trim();
  const maybeJson = isJsonHint || (trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'));
  if (maybeJson && trimmed.length > 0) {
    try {
      const parsed = JSON.parse(trimmed);
      walkParsedJsonValues(parsed, safeLabel, findings, seen);
    } catch {
      // Invalid JSON syntax: handled by fallback \uXXXX unescape pass below
    }
  }

  // 3. Fallback \uXXXX Unicode-escape scan (catches escaped secrets/UNC even in non-JSON or malformed JSON)
  if (text.includes('\\u')) {
    const unescaped = text.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (unescaped !== text) {
      scanTextCore(unescaped, safeLabel, findings, seen);
    }
  }

  return findings;
}

function isKnownTextExt(baseName, ext) {
  return TEXT_EXTS.has(ext) || /^\.env(?:\..+)?$/i.test(baseName);
}

function scanFilenameForSecrets(relLabel, findings) {
  const safeLabel = sanitizeAuditLabel(relLabel);
  const hits = scanContent(relLabel, relLabel);
  const seenRule = new Set();
  for (const h of hits) {
    const ruleId = `SENSITIVE_FILENAME:${h.rule}`;
    if (seenRule.has(ruleId)) continue;
    seenRule.add(ruleId);
    findings.push({
      file: safeLabel,
      line: 0,
      rule: ruleId,
      desc: `Sensitive pattern found in filename/path (${h.desc})`,
      masked: '[REDACTED_FILENAME]'
    });
  }
  // Also catch whole-value assignment secrets in filename/dir segments (eliminates prefix/dot/space loopholes)
  for (const seg of String(relLabel || '').split(/[\\/]+/)) {
    if (!seg) continue;
    if (hasSensitiveAssignmentInSegment(seg) && !seenRule.has('SENSITIVE_FILENAME:SENSITIVE_ENV_ASSIGN')) {
      seenRule.add('SENSITIVE_FILENAME:SENSITIVE_ENV_ASSIGN');
      findings.push({
        file: safeLabel,
        line: 0,
        rule: 'SENSITIVE_FILENAME:SENSITIVE_ENV_ASSIGN',
        desc: 'Sensitive pattern found in filename/path (Hardcoded secret assignment in filename/path)',
        masked: '[REDACTED_FILENAME]'
      });
    }
  }
}

function scanFile(absPath, relLabel, findings, incompleteReasons, stats, maxFileBytes) {
  const safeLabel = sanitizeAuditLabel(relLabel);
  const baseName = path.basename(absPath);
  const ext = path.extname(baseName).toLowerCase();
  const sensitive = isSensitiveFile(baseName, ext);
  const knownText = isKnownTextExt(baseName, ext);
  const knownMedia = BINARY_MEDIA_EXTS.has(ext);

  // Always check filename/relative path itself for embedded secrets/emails/phones/paths
  scanFilenameForSecrets(relLabel, findings);

  if (sensitive) {
    findings.push({
      file: safeLabel,
      line: 0,
      rule: 'SENSITIVE_FILE_PRESENT',
      desc: 'Sensitive credential/env/key file present in scan scope',
      masked: sanitizeAuditLabel(baseName)
    });
  }

  if (knownMedia && !sensitive) {
    stats.mediaFilesSkipped++;
    return 0;
  }

  let st;
  try {
    st = fs.statSync(absPath);
  } catch (err) {
    incompleteReasons.push({ file: safeLabel, reason: 'STAT_ERROR', code: err.code || 'IO_ERROR' });
    return 0;
  }

  if (st.size > maxFileBytes) {
    incompleteReasons.push({ file: safeLabel, reason: 'OVERSIZED_FILE', sizeBytes: st.size, limitBytes: maxFileBytes });
    return 0;
  }

  let buf;
  try {
    buf = fs.readFileSync(absPath);
  } catch (err) {
    incompleteReasons.push({ file: safeLabel, reason: 'READ_ERROR', code: err.code || 'IO_ERROR' });
    return 0;
  }

  const decoded = decodeBufferAsText(buf);
  if (!decoded.isText) {
    if (sensitive && BINARY_KEY_EXTS.has(ext)) {
      // Binary credential store (e.g. .p12/.pfx/.jks): already flagged above
      return 1;
    }
    if (knownText || sensitive) {
      // Always record decode failure even for sensitive text files like secrets.json / .env / .pem!
      incompleteReasons.push({ file: safeLabel, reason: 'UNDECODABLE_TEXT_FILE' });
      return 0;
    }
    // Unknown non-media binary file: NEVER silently skip!
    incompleteReasons.push({ file: safeLabel, reason: 'UNKNOWN_BINARY_UNSCANNED' });
    return 0;
  }

  const hits = scanContent(decoded.text, relLabel, { isJsonHint: ext === '.json' });
  for (const h of hits) findings.push(h);
  return 1;
}

function walk(absPath, relLabel, findings, incompleteReasons, stats, maxFileBytes) {
  const safeLabel = sanitizeAuditLabel(relLabel);
  let st;
  try {
    st = fs.lstatSync(absPath);
  } catch (err) {
    incompleteReasons.push({ file: safeLabel, reason: 'STAT_ERROR', code: err.code || 'IO_ERROR' });
    return;
  }

  if (st.isSymbolicLink()) {
    incompleteReasons.push({ file: safeLabel, reason: 'SYMLINK_UNSCANNED' });
    return;
  }

  if (st.isFile()) {
    stats.filesScanned += scanFile(absPath, relLabel, findings, incompleteReasons, stats, maxFileBytes);
    return;
  }

  if (st.isDirectory()) {
    // Also check directory name for embedded secrets
    scanFilenameForSecrets(relLabel, findings);
    let entries;
    try {
      entries = fs.readdirSync(absPath, { withFileTypes: true });
    } catch (err) {
      incompleteReasons.push({ file: safeLabel, reason: 'READ_DIR_ERROR', code: err.code || 'IO_ERROR' });
      return;
    }
    for (const ent of entries) {
      if (ent.isDirectory() && SKIP_DIRS.has(ent.name)) continue;
      const childAbs = path.join(absPath, ent.name);
      const childRel = relLabel ? `${relLabel}/${ent.name}` : ent.name;
      walk(childAbs, childRel, findings, incompleteReasons, stats, maxFileBytes);
    }
    return;
  }

  incompleteReasons.push({ file: safeLabel, reason: 'UNSUPPORTED_FILE_TYPE' });
}

function makeRootLabel(target, idx, usedLabels) {
  const base = path.basename(path.resolve(target)) || `target-${idx + 1}`;
  const clean = base.replace(/[\\/:*?"<>|]/g, '_');
  if (!usedLabels.has(clean)) {
    usedLabels.add(clean);
    return clean;
  }
  const unique = `${clean}#${idx + 1}`;
  usedLabels.add(unique);
  return unique;
}

export function runPrivacyGuard(targets, { maxFileBytes = DEFAULT_MAX_FILE_BYTES } = {}) {
  const findings = [];
  const incompleteReasons = [];
  const stats = { filesScanned: 0, mediaFilesSkipped: 0 };
  const usedLabels = new Set();

  if (!Array.isArray(targets) || targets.length === 0) {
    return {
      status: 'INCOMPLETE',
      exitCode: 2,
      filesScanned: 0,
      mediaFilesSkipped: 0,
      violationCount: 0,
      incompleteCount: 1,
      findings: [],
      incompleteReasons: [{ file: '(args)', reason: 'NO_TARGETS_PROVIDED' }]
    };
  }

  for (let i = 0; i < targets.length; i++) {
    const rawTarget = targets[i];
    const absTarget = path.resolve(rawTarget);
    const rootLabel = makeRootLabel(rawTarget, i, usedLabels);
    if (!fs.existsSync(absTarget)) {
      incompleteReasons.push({ file: sanitizeAuditLabel(rootLabel), reason: 'TARGET_NOT_FOUND' });
      continue;
    }
    walk(absTarget, rootLabel, findings, incompleteReasons, stats, maxFileBytes);
  }

  if (stats.filesScanned === 0 && findings.length === 0) {
    incompleteReasons.push({ file: '(scan-root)', reason: 'ZERO_FILES_SCANNED' });
  }

  // Unified status precedence: any incomplete/undecodable file ALWAYS returns INCOMPLETE (exit 2)
  // while preserving all discovered findings & violationCount in the audit JSON!
  let status = 'PASS';
  let exitCode = 0;
  if (incompleteReasons.length > 0) {
    status = 'INCOMPLETE';
    exitCode = 2;
  } else if (findings.length > 0) {
    status = 'FAIL';
    exitCode = 1;
  }

  return {
    status,
    exitCode,
    filesScanned: stats.filesScanned,
    mediaFilesSkipped: stats.mediaFilesSkipped,
    violationCount: findings.length,
    incompleteCount: incompleteReasons.length,
    findings,
    incompleteReasons
  };
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.error('Usage: node privacy-guard.mjs <file-or-dir> [file-or-dir ...]');
    process.exit(2);
  }
  const result = runPrivacyGuard(args);
  const { exitCode, ...printable } = result;
  console.log(JSON.stringify(printable, null, 2));
  process.exit(exitCode);
}
