#!/usr/bin/env node
// Video Doctor v0.3.3 Adversarial Security, Privacy & Algorithm Regression Test Suite
// Covers ALL 7 blockers (甲-01..甲-07), ALL 8 reminders (乙-01..乙-08), AND every Codex v0.3 r1 + r2
// counterexample (comma/delimiter assignment secrets, no suffix recovery on redacted segments,
// SENSITIVE_OBJ_KV sync, INCOMPLETE status precedence on mixed/corrupt sensitive files, exact
// integer-ms 500ms & 20% A/B boundaries, strict tile engine & canonical manifest validation).
// Zero third-party dependencies. Exit 0 = ALL PASS, Exit 1 = FAIL.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  VideoDoctorError,
  esc,
  sanitizeRelativeVideoSrc,
  sanitizeDisplayLabel,
  validateOptions,
  assertSafeOutputTargets,
  analyzeVideoPackets,
  probeMedia,
  detectRawIntervals,
  mergeEvents,
  parseAudioVolumeStderr,
  renderBaselineText,
  renderSingleHtml,
  parseCliArgs
} from './video-doctor.mjs';
import { scoreCase, evaluateBoundaryProbeResults, evaluateAbBatch, runFullBenchmark, validateReleaseManifest } from './run-benchmark.mjs';
import { generateAllSamples } from './generate-samples.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LAB_ROOT = path.resolve(__dirname, '..', '..');
const CLI_PATH = path.join(__dirname, 'video-doctor.mjs');

function resolveDefaultGuardPath() {
  const candidates = [
    path.resolve(__dirname, 'tools', 'privacy-guard.mjs'),
    path.resolve(__dirname, '..', 'tools', 'privacy-guard.mjs'),
    path.resolve(__dirname, '..', '..', 'tools', 'privacy-guard.mjs')
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0];
}

function parseArgs(argv) {
  let samplesDir = fs.existsSync(path.resolve(__dirname, '..', 'samples', 'manifest.json'))
    ? path.resolve(__dirname, '..', 'samples')
    : path.join(LAB_ROOT, 'scratch', 'video-doctor-samples');
  let reportsDir = fs.existsSync(path.resolve(__dirname, '..', 'reports', 'ab-blind-kit', 'index.html'))
    ? path.resolve(__dirname, '..', 'reports')
    : path.join(LAB_ROOT, 'reports');
  let guardPath = resolveDefaultGuardPath();
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--samples-dir' && argv[i + 1]) samplesDir = path.resolve(argv[++i]);
    else if (argv[i] === '--reports-dir' && argv[i + 1]) reportsDir = path.resolve(argv[++i]);
    else if (argv[i] === '--guard-path' && argv[i + 1]) guardPath = path.resolve(argv[++i]);
  }
  return { samplesDir, reportsDir, guardPath };
}

const { samplesDir, reportsDir, guardPath } = parseArgs(process.argv.slice(2));
const tests = [];

function test(id, desc, fn) {
  tests.push({ id, desc, fn });
}

function hasFfmpegInPath() {
  const r = spawnSync('ffmpeg', ['-version'], { encoding: 'utf8' });
  return !r.error && r.status === 0;
}

// =========================================================================
// 甲-01: sanitizeRelativeVideoSrc() strict allowlist + embedded secret block
// =========================================================================
test('A01_VIDEO_SRC', '甲-01: 阻断父目录穿越/编码变体/反斜杠/混合斜杠/协议/控制字符及内嵌密钥，放行合法相对路径', () => {
  assert.equal(sanitizeRelativeVideoSrc(''), '');
  assert.equal(sanitizeRelativeVideoSrc('media/clip_x.mp4'), 'media/clip_x.mp4');
  assert.equal(sanitizeRelativeVideoSrc('sub/中文 样片.mp4'), 'sub/中文 样片.mp4');

  const fakeSk = ['sk', 'proj', '1234567890abcdef'].join('-');
  const fakeSkLive = ['sk', 'live', '1234567890abcdef'].join('_');
  const fakeEqSecret = ['api', 'secret'].join('_') + '=abc$!def999';
  const attacks = [
    '../secret.mp4',
    'media/../../secret.mp4',
    '%2e%2e/secret.mp4',
    '%252e%252e/secret.mp4',
    '..\\secret.mp4',
    '\\root.mp4',
    '\\/evil.invalid/a.mp4',
    '//evil.invalid/a.mp4',
    '/etc/passwd',
    ['file:', '//', '/', 'C:', '/secret.mp4'].join(''),
    ['file:', '//', '/etc/passwd'].join(''),
    ['C:', '\\secret.mp4'].join(''),
    ['C:', '/secret.mp4'].join(''),
    'https://evil.invalid/a.mp4',
    'http://evil.invalid/a.mp4',
    'javascript:alert(1)',
    'data:text/html,abc',
    'ht\ttp://evil.invalid/a.mp4',
    'fi\nle:///etc/passwd',
    'media/a.mp4?x=1',
    'media/a.mp4#frag',
    'media/a"b.mp4',
    `media/take_${fakeSk}.mp4`,
    `media/take_${fakeSkLive}.mp4`,
    `media/take_${fakeEqSecret}.mp4`
  ];
  for (const bad of attacks) {
    assert.throws(
      () => sanitizeRelativeVideoSrc(bad),
      (err) => err instanceof VideoDoctorError && err.code === 'UNSAFE_VIDEO_SRC',
      `Should have blocked unsafe videoSrc: ${JSON.stringify(bad)}`
    );
  }
});

// =========================================================================
// 甲-02: Underscore-prefixed key in --keep-filename / --label / unknown opt / FS errors / module import
// =========================================================================
test('A02_PRIVACY_FILENAME_AND_ERRORS', '甲-02/P0-01: 拦截下划线密钥(sk-proj/sk_live)与赋值秘密(api_secret=...)穿透 --keep-filename/--label/未知参数回显，异常零路径，无 argv[1] 导入', () => {
  const fakeSk = ['sk', 'proj', '9876543210abcdef'].join('-');
  const fakeSkLive = ['sk', 'live', '9876543210abcdef'].join('_');
  const fakeEqSecret = ['api', 'secret'].join('_') + '=abc$!def999';
  const fakeCommaSecret = ['api', 'secret'].join('_') + '=xy,ExampleTail';
  const fakeNullDotSecret = ['api', 'secret'].join('_') + '=null.a1,ExampleTail';
  const fakeSpaceSecret = ['api', 'secret'].join('_') + '=x ,ExampleTail';
  const fakeObjKv = ['api', 'secret'].join('_') + ': "objsecret9988"';
  const underscoreSecret = `take_${fakeSk}`;
  const underscoreLive = `take_${fakeSkLive}`;
  const underscoreEq = `take_${fakeEqSecret}`;
  const underscoreComma = `take_${fakeCommaSecret}`;
  const underscoreNullDot = `take_${fakeNullDotSecret}`;
  const underscoreSpace = `take_${fakeSpaceSecret}`;
  const fakeEmail = ['alice', 'private-corp.io'].join('@');

  // 1. --label must reject hyphen/underscore keys, ALL whole-value assignment secrets (including null.a1 / space+comma), AND object KV secrets
  for (const badLabel of [underscoreSecret, underscoreLive, underscoreEq, underscoreComma, underscoreNullDot, underscoreSpace, fakeObjKv]) {
    assert.throws(
      () => sanitizeDisplayLabel(badLabel),
      (err) => err instanceof VideoDoctorError && err.code === 'UNSAFE_LABEL',
      `sanitizeDisplayLabel should have rejected ${badLabel}`
    );
  }

  // 2. --keep-filename on mock probeMedia must anonymize ALL sensitive filenames (including r3 null.a1 & space+comma variants!)
  const mockProbeRunner = (bin, args) => {
    if (args.includes('json')) {
      return {
        status: 0,
        stdout: JSON.stringify({
          format: { duration: '5.0', size: '100' },
          streams: [{ codec_type: 'video', codec_name: 'h264', width: 640, height: 360, r_frame_rate: '30/1', avg_frame_rate: '30/1', duration: '5.0' }]
        })
      };
    }
    return { status: 0, stdout: '0,0.033\n0.033,0.033\n0.066,0.033\n0.1,0.033\n0.133,0.033\n0.166,0.033\n' };
  };
  for (const [labelName, token] of [
    [`${underscoreSecret}.mp4`, fakeSk],
    [`${underscoreLive}.mp4`, fakeSkLive],
    [`${underscoreEq}.mp4`, 'def999'],
    [`${underscoreComma}.mp4`, 'ExampleTail'],
    [`${underscoreNullDot}.mp4`, 'ExampleTail'],
    [`${underscoreSpace}.mp4`, 'ExampleTail']
  ]) {
    const mKeep = probeMedia(labelName, { keepFilename: true }, mockProbeRunner);
    assert.ok(!mKeep.file.includes(token), `keepFilename leaked sensitive token (${token}): ${mKeep.file}`);
    assert.ok(/^clip-[0-9a-f]{8}$/.test(mKeep.file), `Expected anonymized clip id, got ${mKeep.file}`);
  }

  // 3. Unknown CLI option carrying sensitive secret must NOT echo secret to stderr
  const unk = spawnSync(process.execPath, [CLI_PATH, 'x.mp4', `--${underscoreSecret}`], { encoding: 'utf8' });
  assert.equal(unk.status, 2);
  assert.ok(unk.stderr.includes('UNKNOWN_OPTION'));
  assert.ok(!unk.stderr.includes(fakeSk), `Unknown option leaked secret to stderr: ${unk.stderr}`);

  // 4. Dynamic import with undefined process.argv[1]
  const imp = spawnSync(process.execPath, [
    '--input-type=module',
    '-e',
    `import(${JSON.stringify(pathToFileURL(CLI_PATH).href)}).then(m => { if (!m.analyzeVideo) process.exit(9); console.log('IMPORT_OK'); })`
  ], { encoding: 'utf8' });
  assert.equal(imp.status, 0, `Module import failed: ${imp.stderr}`);
  assert.ok(imp.stdout.includes('IMPORT_OK'));

  // 5. Full CLI end-to-end check when FFmpeg & sample exist
  const srcSample = path.join(samplesDir, 'V01a_single_freeze.mp4');
  if (hasFfmpegInPath() && fs.existsSync(srcSample)) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-a02-'));
    try {
      const sensitiveVideo = path.join(tmpDir, `${fakeEmail}_${underscoreSecret}.mp4`);
      fs.copyFileSync(srcSample, sensitiveVideo);
      const outHtml = path.join(tmpDir, 'out.html');
      const outJson = path.join(tmpDir, 'out.json');
      const outTxt = path.join(tmpDir, 'out.txt');
      const run = spawnSync(process.execPath, [
        CLI_PATH, sensitiveVideo, '--keep-filename',
        '--out', outHtml, '--json', outJson, '--baseline', outTxt
      ], { encoding: 'utf8' });
      assert.equal(run.status, 0, `CLI failed: ${run.stderr}`);
      for (const [name, txt] of [
        ['stdout', run.stdout],
        ['html', fs.readFileSync(outHtml, 'utf8')],
        ['json', fs.readFileSync(outJson, 'utf8')],
        ['txt', fs.readFileSync(outTxt, 'utf8')]
      ]) {
        assert.ok(!txt.includes(fakeEmail), `${name} leaked email`);
        assert.ok(!txt.includes(fakeSk), `${name} leaked underscore key`);
        assert.ok(!txt.includes(tmpDir), `${name} leaked local temp dir`);
      }

      const badOut = path.join(tmpDir, 'no_such_dir', 'nested', 'r.html');
      const fsErr = spawnSync(process.execPath, [CLI_PATH, srcSample, '--out', badOut], { encoding: 'utf8' });
      assert.equal(fsErr.status, 2);
      assert.ok(fsErr.stderr.includes('WRITE_FAILED'));
      assert.ok(!fsErr.stderr.includes(tmpDir));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

// =========================================================================
// 甲-03: privacy-guard.mjs v2.1 (underscore key, multiline JSON, UTF-16, Chinese UNC, filename scan/redact, unknown binary)
// =========================================================================
test('A03_PRIVACY_GUARD', '甲-03/P0-01/P0-02: 守卫拦截下划线密钥(sk_live)/特殊字符赋值秘密/JSON Unicode转义/严格BOM编码并整段脱敏敏感文件名', () => {
  assert.ok(fs.existsSync(guardPath), `privacy-guard.mjs not found at resolved path`);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-guard-'));
  try {
    // 1. Empty dir -> INCOMPLETE exit 2
    const emptyDir = path.join(tmpDir, 'empty');
    fs.mkdirSync(emptyDir);
    const rEmpty = spawnSync(process.execPath, [guardPath, emptyDir], { encoding: 'utf8' });
    assert.equal(rEmpty.status, 2);
    assert.equal(JSON.parse(rEmpty.stdout).status, 'INCOMPLETE');

    // 2. Dirty payload including ALL Codex r2 & v0.3 r1 counterexamples
    const dirtyDir = path.join(tmpDir, 'dirty');
    fs.mkdirSync(dirtyDir);
    const fakeSk = ['sk', 'proj', '1122334455667788'].join('-');
    const fakeSkLive = ['sk', 'live', '1122334455667788'].join('_');
    const lines = [
      'underscore key: take_' + fakeSk,
      'stripe live key: take_' + fakeSkLive,
      'custom drive: ' + 'E:' + '\\custom_folder\\demo.txt',
      'unix file uri: ' + 'file:' + '//' + '/etc/passwd',
      'net file uri: ' + 'file:' + '//' + 'fileserver/share/a.mp4',
      'chinese unc: ' + ['\\', '\\', '文件服务器', '\\', '共享目录'].join(''),
      'single char mail: ' + 'a' + '@b.com',
      'dash phone: ' + '138' + '-1234-' + '5678',
      'space phone: ' + '139' + ' 8765 ' + '4321'
    ];
    fs.writeFileSync(path.join(dirtyDir, 'sample.txt'), lines.join('\n'), 'utf8');

    // Multiline JSON with apiKey & api_secret
    const multiJson = '{\n  "' + 'apiKey' + '":\n    "' + 'abcd1234efgh5678' + '",\n  "' + 'api_secret' + '":\n    "' + 'sec_998877665544' + '"\n}\n';
    fs.writeFileSync(path.join(dirtyDir, 'multi.json'), multiJson, 'utf8');

    // P0-02: JSON with \uXXXX-escaped Chinese UNC path (4-backslash host + 2-backslash share) AND \uXXXX-escaped API key prefix!
    const escUnc = ['\\', '\\', '\\', '\\'].join('') + '\\u6587\\u4ef6\\u670d\\u52a1\\u5668' + ['\\', '\\'].join('') + '\\u5171\\u4eab\\u76ee\\u5f55';
    const escKey = '\\u0073' + ['k', 'proj', '5566778899aabbcc'].join('-');
    fs.writeFileSync(path.join(dirtyDir, 'escaped_unc.json'), `{"p":"${escUnc}"}\n`, 'utf8');
    fs.writeFileSync(path.join(dirtyDir, 'escaped_key.json'), `{"k":"${escKey}"}\n`, 'utf8');

    // UTF-16 LE BOM text with secret
    const utf16Secret = 'utf16_' + ['ghp', '1234567890abcdef'].join('_');
    const utf16Buf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(utf16Secret, 'utf16le')]);
    fs.writeFileSync(path.join(dirtyDir, 'utf16_note.txt'), utf16Buf);

    // Sensitive filenames: sk-proj, sk_live_, AND assignment secret with special chars (abc$!def999)!
    const secretFileName = `note_${fakeSk}.txt`;
    fs.writeFileSync(path.join(dirtyDir, secretFileName), 'clean body\n', 'utf8');
    fs.writeFileSync(path.join(dirtyDir, `take_${fakeSkLive}.txt`), 'clean body\n', 'utf8');
    const seamlessKey = 'take' + fakeSk;
    fs.writeFileSync(path.join(dirtyDir, 'seamless.txt'), `val=${seamlessKey}\n`, 'utf8');
    const eqSecretTail = 'def999special';
    const eqSecretVal = `abc$!${eqSecretTail}`;
    fs.writeFileSync(path.join(dirtyDir, `take_${['api', 'secret'].join('_')}=${eqSecretVal}.txt`), 'clean body\n', 'utf8');
    // P0-01 (r2 + r3): comma, null.a1, and space+comma assignment filenames + sensitive dir with .tail42 suffix MUST NOT leak!
    fs.writeFileSync(path.join(dirtyDir, `take_${['api', 'secret'].join('_')}=xy,ExampleTail.mp4`), 'fake-media', 'utf8');
    const r3MixedDir = path.join(tmpDir, 'r3_space_secret');
    fs.mkdirSync(r3MixedDir);
    fs.writeFileSync(path.join(r3MixedDir, 'clean.txt'), 'clean body\n', 'utf8');
    fs.writeFileSync(path.join(r3MixedDir, `take_${['api', 'secret'].join('_')}=x ,ExampleTail.mp4`), 'fake-media', 'utf8');
    fs.writeFileSync(path.join(r3MixedDir, `take_${['api', 'secret'].join('_')}=null.a1,ExampleTail.mp4`), 'fake-media', 'utf8');
    const r3Space = spawnSync(process.execPath, [guardPath, r3MixedDir], { encoding: 'utf8' });
    assert.equal(r3Space.status, 1, `r3 space/null.a1 secret filenames must return FAIL(1), got ${r3Space.status}: ${r3Space.stdout}`);
    assert.ok(!r3Space.stdout.includes('ExampleTail'), 'r3 secret filename tail leaked in guard audit output');
    const sensDir = path.join(dirtyDir, `take_${['api', 'secret'].join('_')}=sampleXYZ.tail42`);
    fs.mkdirSync(sensDir);
    fs.writeFileSync(path.join(sensDir, 'note.txt'), 'clean body\n', 'utf8');

    // .env file
    fs.writeFileSync(path.join(dirtyDir, '.env'), 'SECRET' + '_KEY=my_super_secret_val_99\n', 'utf8');

    const rDirty = spawnSync(process.execPath, [guardPath, dirtyDir], { encoding: 'utf8' });
    assert.equal(rDirty.status, 1, `Expected FAIL(1), got ${rDirty.status}: ${rDirty.stdout}`);
    const jDirty = JSON.parse(rDirty.stdout);
    const rules = new Set(jDirty.findings.map((f) => f.rule));
    for (const reqRule of [
      'API_KEY_OPENAI_ANTHROPIC', 'API_KEY_GITHUB', 'LOCAL_DRIVE_PATH', 'FILE_URI',
      'UNC_PATH', 'PERSONAL_EMAIL', 'CN_MOBILE_PHONE', 'SENSITIVE_JSON_KV',
      'SENSITIVE_FILE_PRESENT', 'SENSITIVE_ENV_ASSIGN', 'SENSITIVE_FILENAME:API_KEY_OPENAI_ANTHROPIC',
      'SENSITIVE_FILENAME:SENSITIVE_ENV_ASSIGN'
    ]) {
      assert.ok(rules.has(reqRule), `Missing expected rule hit: ${reqRule} (got ${[...rules]})`);
    }
    // Verify escaped_unc.json and escaped_key.json were BOTH caught!
    assert.ok(jDirty.findings.some((f) => f.file.endsWith('escaped_unc.json') && f.rule === 'UNC_PATH'), 'JSON \\uXXXX UNC was missed!');
    assert.ok(jDirty.findings.some((f) => f.file.endsWith('escaped_key.json') && f.rule === 'API_KEY_OPENAI_ANTHROPIC'), 'JSON \\uXXXX key was missed!');

    // Verify audit JSON NEVER echoes absolute tmpDir OR raw keys/secrets/special-char/comma/dir tails!
    assert.ok(!rDirty.stdout.includes(tmpDir), 'Guard output leaked absolute path');
    assert.ok(!rDirty.stdout.includes(fakeSk), `Guard output leaked raw secret inside findings.file: ${rDirty.stdout}`);
    assert.ok(!rDirty.stdout.includes(fakeSkLive), `Guard output leaked sk_live_ secret inside findings.file: ${rDirty.stdout}`);
    assert.ok(!rDirty.stdout.includes(eqSecretVal), `Guard output leaked api_secret= value inside findings.file: ${rDirty.stdout}`);
    assert.ok(!rDirty.stdout.includes(eqSecretTail), `Guard output leaked special-char secret tail (${eqSecretTail}) inside findings.file: ${rDirty.stdout}`);
    assert.ok(!rDirty.stdout.includes('ExampleTail'), `Guard output leaked comma secret tail: ${rDirty.stdout}`);
    assert.ok(!rDirty.stdout.includes('tail42'), `Guard output leaked sensitive directory suffix (.tail42): ${rDirty.stdout}`);

    // 2b. P0-02: UTF-8 BOM + invalid UTF-8 bytes -> INCOMPLETE (exit 2), NEVER PASS!
    const badUtf8BomDir = path.join(tmpDir, 'bad_utf8_bom');
    fs.mkdirSync(badUtf8BomDir);
    fs.writeFileSync(path.join(badUtf8BomDir, 'corrupt.txt'), Buffer.from([0xef, 0xbb, 0xbf, 0xff, 0xfe, 0x80]));
    const rBadU8 = spawnSync(process.execPath, [guardPath, badUtf8BomDir], { encoding: 'utf8' });
    assert.equal(rBadU8.status, 2, `Invalid UTF-8 BOM must return INCOMPLETE(2), got ${rBadU8.status}`);
    assert.equal(JSON.parse(rBadU8.stdout).status, 'INCOMPLETE');

    // 2c. P0-02: Odd-byte-length UTF-16 LE BOM -> INCOMPLETE (exit 2), NEVER PASS!
    const badUtf16BomDir = path.join(tmpDir, 'bad_utf16_bom');
    fs.mkdirSync(badUtf16BomDir);
    fs.writeFileSync(path.join(badUtf16BomDir, 'odd_utf16.txt'), Buffer.from([0xff, 0xfe, 0x41, 0x00, 0x42]));
    const rBadU16 = spawnSync(process.execPath, [guardPath, badUtf16BomDir], { encoding: 'utf8' });
    assert.equal(rBadU16.status, 2, `Odd-length UTF-16 LE BOM must return INCOMPLETE(2), got ${rBadU16.status}`);
    assert.equal(JSON.parse(rBadU16.stdout).status, 'INCOMPLETE');

    // 2d. P0-02 (r2): Mixed violation + invalid-encoding batch AND invalid-encoded secrets.json MUST return INCOMPLETE/2 while preserving ALL findings!
    const mixedDir = path.join(tmpDir, 'mixed_incomplete_and_fail');
    fs.mkdirSync(mixedDir);
    fs.writeFileSync(path.join(mixedDir, 'dirty.txt'), `key=${fakeSk}\n`, 'utf8');
    fs.writeFileSync(path.join(mixedDir, 'corrupt.txt'), Buffer.from([0xef, 0xbb, 0xbf, 0xff, 0xfe, 0x80]));
    const rMixed = spawnSync(process.execPath, [guardPath, mixedDir], { encoding: 'utf8' });
    assert.equal(rMixed.status, 2, `Mixed violation + corrupt encoding must return INCOMPLETE(2), got ${rMixed.status}`);
    const jMixed = JSON.parse(rMixed.stdout);
    assert.equal(jMixed.status, 'INCOMPLETE');
    assert.ok(jMixed.violationCount >= 1 && jMixed.incompleteCount >= 1, 'Must preserve BOTH findings and incompleteReasons');

    const badSensDir = path.join(tmpDir, 'bad_secrets_json');
    fs.mkdirSync(badSensDir);
    fs.writeFileSync(path.join(badSensDir, 'secrets.json'), Buffer.from([0xef, 0xbb, 0xbf, 0xff, 0xfe, 0x80]));
    const rBadSens = spawnSync(process.execPath, [guardPath, badSensDir], { encoding: 'utf8' });
    assert.equal(rBadSens.status, 2, `Invalid-encoded secrets.json must return INCOMPLETE(2), got ${rBadSens.status}`);
    const jBadSens = JSON.parse(rBadSens.stdout);
    assert.equal(jBadSens.status, 'INCOMPLETE');
    assert.ok(jBadSens.findings.some((f) => f.rule === 'SENSITIVE_FILE_PRESENT'));
    assert.ok(jBadSens.incompleteReasons.some((r) => r.reason === 'UNDECODABLE_TEXT_FILE'));

    // 3. Unknown binary file (both NUL-containing AND NUL-free invalid UTF-8) -> INCOMPLETE exit 2
    const binDir = path.join(tmpDir, 'unkbin');
    fs.mkdirSync(binDir);
    fs.writeFileSync(path.join(binDir, 'ok.txt'), 'clean\n', 'utf8');
    fs.writeFileSync(path.join(binDir, 'opaque.dat'), Buffer.from([0x80, 0xff, 0xfe, 0xc3, 0x28, 0xa0]));
    const rBin = spawnSync(process.execPath, [guardPath, binDir], { encoding: 'utf8' });
    assert.equal(rBin.status, 2);
    assert.ok(JSON.parse(rBin.stdout).incompleteReasons.some((r) => r.reason === 'UNKNOWN_BINARY_UNSCANNED'));

    // 4. Oversized file (>10 MiB) -> INCOMPLETE exit 2
    const bigDir = path.join(tmpDir, 'big');
    fs.mkdirSync(bigDir);
    fs.writeFileSync(path.join(bigDir, 'huge.html'), 'a'.repeat(10 * 1024 * 1024 + 128), 'utf8');
    const rBig = spawnSync(process.execPath, [guardPath, bigDir], { encoding: 'utf8' });
    assert.equal(rBig.status, 2);
    assert.ok(JSON.parse(rBig.stdout).incompleteReasons.some((r) => r.reason === 'OVERSIZED_FILE'));

    // 5. Symlink/junction -> INCOMPLETE exit 2
    const symDir = path.join(tmpDir, 'symcheck');
    const symTarget = path.join(tmpDir, 'symtarget');
    fs.mkdirSync(symDir);
    fs.mkdirSync(symTarget);
    fs.writeFileSync(path.join(symDir, 'ok.txt'), 'clean\n', 'utf8');
    fs.symlinkSync(symTarget, path.join(symDir, 'linked_dir'), process.platform === 'win32' ? 'junction' : 'dir');
    const rSym = spawnSync(process.execPath, [guardPath, symDir], { encoding: 'utf8' });
    assert.equal(rSym.status, 2);
    assert.ok(JSON.parse(rSym.stdout).incompleteReasons.some((r) => r.reason === 'SYMLINK_UNSCANNED'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 甲-04: Input overwrite, output collision & Windows NTFS ::$DATA stream protection
// =========================================================================
test('A04_NO_OVERWRITE_INPUT', '甲-04: 阻止原片覆写、输出互撞及 Windows ::$DATA 备用数据流别名', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-a04-'));
  try {
    const vid = path.join(tmpDir, 'source.mp4');
    fs.writeFileSync(vid, Buffer.from('original-video-bytes'));
    const origBytes = fs.readFileSync(vid);

    for (const flag of ['--out', '--baseline', '--json']) {
      const target = process.platform === 'win32' ? path.join(tmpDir, 'SOURCE.MP4') : vid;
      assert.throws(
        () => assertSafeOutputTargets(vid, [{ flag, path: target }]),
        (err) => err instanceof VideoDoctorError && err.code === 'OUTPUT_CONFLICTS_INPUT'
      );
    }

    // NTFS ::$DATA stream syntax blocked for both existing and non-existing files!
    const freshOut = path.join(tmpDir, 'new_report.html');
    assert.throws(
      () => assertSafeOutputTargets(vid, [{ flag: '--out', path: freshOut }, { flag: '--json', path: `${freshOut}::$DATA` }]),
      (err) => err instanceof VideoDoctorError && err.code === 'INVALID_OUTPUT_TARGET'
    );
    assert.throws(
      () => assertSafeOutputTargets(vid, [{ flag: '--out', path: `${vid}::$DATA` }]),
      (err) => err instanceof VideoDoctorError && err.code === 'INVALID_OUTPUT_TARGET'
    );

    // Two distinct existing output files MUST be allowed cleanly (regression fix for r3 outInfo.stat)
    const existHtml = path.join(tmpDir, 'prev_report.html');
    const existJson = path.join(tmpDir, 'prev_result.json');
    fs.writeFileSync(existHtml, 'old html');
    fs.writeFileSync(existJson, 'old json');
    assert.doesNotThrow(() => assertSafeOutputTargets(vid, [
      { flag: '--out', path: existHtml },
      { flag: '--json', path: existJson }
    ]));

    // Pairwise output collision blocked
    assert.throws(
      () => assertSafeOutputTargets(vid, [{ flag: '--out', path: freshOut }, { flag: '--json', path: freshOut }]),
      (err) => err instanceof VideoDoctorError && err.code === 'OUTPUT_COLLISION'
    );
    assert.ok(fs.readFileSync(vid).equals(origBytes));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 甲-05: Strict CLI params (blank numeric, duplicate flags, 0dB allowed) & FFmpeg failure
// =========================================================================
test('A05_STRICT_PARAMS_AND_FFMPEG_FAIL', '甲-05: 拦截空白数值/重复参数掩盖非法值/非数字/负值/未知参数，接受 0dB，FFmpeg 失败绝不出正常报告', () => {
  // 0dB must be accepted (consistent with README -120dB..0dB)
  const ok0 = validateOptions({ freezeNoise: '0dB' });
  assert.equal(ok0.freezeNoise, '0dB');

  for (const badArgs of [
    ['a.mp4', '--freeze-dur', 'abc'],
    ['a.mp4', '--freeze-dur', '-1'],
    ['a.mp4', '--black-dur', 'Infinity'],
    ['a.mp4', '--black-pix-th', ''],
    ['a.mp4', '--black-pix-th', '   '],
    ['a.mp4', '--black-pix-th', '1.5'],
    ['a.mp4', '--noise', '50dB'],
    ['a.mp4', '--noise', '1dB'],
    ['a.mp4', '--freeze-dur', '-1', '--freeze-dur', '0.5'],
    ['a.mp4', '--out', 'a.html', '--out', 'b.html'],
    ['a.mp4', '--unknown-flag', '1'],
    ['a.mp4', '--out'],
    ['a.mp4', '--out', '--json', 'x.json']
  ]) {
    assert.throws(() => {
      const parsed = parseCliArgs(badArgs);
      validateOptions(parsed);
    }, VideoDoctorError, `Expected validation failure for ${JSON.stringify(badArgs)}`);
  }

  const fakeFailRunner = () => ({
    status: 1, signal: null, error: null,
    stderr: '[freezedetect @ 0x1] lavfi.freezedetect.freeze_start: 2.0\nError decoding frame\n'
  });
  assert.throws(
    () => detectRawIntervals('dummy.mp4', 10, {}, fakeFailRunner),
    (err) => err instanceof VideoDoctorError && err.code === 'DETECT_FAILED'
  );
});

// =========================================================================
// 甲-06: Benchmark integrity — partial write/frame failures set overallPassed=false & sanitize paths
// =========================================================================
test('A06_BENCHMARK_FAILURE_INTEGRITY', '甲-06: 盲测卷/入口写失败、抽帧失败、B01 非片尾闭合均置 overallPassed=false，B02 抛错不跳过 B03/B04，异常零路径', async () => {
  // 1. B01 with inferredEnd:false must FAIL and NOT claim "无恢复帧"
  const fakeFrames = { before: { uri: 'data:image/jpeg;base64,AA==' }, during: { uri: 'data:image/jpeg;base64,AA==' }, after: { uri: 'data:image/jpeg;base64,AA==' } };
  const pNonEof = evaluateBoundaryProbeResults({
    b01: { params: { engine: 'tile' }, events: [{ type: 'freeze', start: 7.0, end: 9.8, audioStatus: 'active', meanDb: -20, inferredEnd: false, frames: fakeFrames }] },
    b02Tile: { params: { engine: 'tile' }, meta: { videoDuration: 10 }, events: [] },
    b02Legacy: { meta: { videoDuration: 10 }, events: [] },
    b03: { params: { engine: 'tile' }, events: [] },
    b04: { params: { engine: 'tile' }, events: [] }
  });
  assert.equal(pNonEof.find((p) => p.id === 'B01').passed, false);
  assert.ok(!pNonEof.find((p) => p.id === 'B01').finding.includes('片尾第三帧标明无恢复帧'));
  // B02 empty on tile engine must ALSO FAIL (now a mandatory pass gate!)
  assert.equal(pNonEof.find((p) => p.id === 'B02').passed, false);

  // 2. B01 with missing frames must FAIL
  const pNoFrame = evaluateBoundaryProbeResults({
    b01: { params: { engine: 'tile' }, events: [{ type: 'freeze', start: 7.023, end: 10, audioStatus: 'active', meanDb: -20, inferredEnd: true, frames: { before: { uri: null }, during: { uri: null }, after: { uri: null } } }] },
    b02Tile: { params: { engine: 'tile' }, meta: { videoDuration: 10 }, events: [] },
    b02Legacy: { meta: { videoDuration: 10 }, events: [] },
    b03: { params: { engine: 'tile' }, events: [] },
    b04: { params: { engine: 'tile' }, events: [] }
  });
  assert.equal(pNoFrame.find((p) => p.id === 'B01').passed, false);

  // 2a. P1-04 (r2): Missing params on B01, B03, B04 MUST fail (strict tile engine check on ALL probes!)
  const pMissingParams = evaluateBoundaryProbeResults({
    b01: { events: [{ type: 'freeze', start: 7.0, end: 10.0, audioStatus: 'active', meanDb: -20, inferredEnd: true, frames: fakeFrames }] },
    b02Tile: { events: [{ type: 'freeze', start: 3.0, end: 5.5, audioStatus: 'active', audioActive: true, frames: fakeFrames }] },
    b02Legacy: { events: [] },
    b03: { events: [] },
    b04: { events: [] }
  });
  for (const pid of ['B01', 'B02', 'B03', 'B04']) {
    assert.equal(pMissingParams.find((p) => p.id === pid).passed, false, `Missing params must fail probe ${pid}`);
  }

  // 2a-2. P1-04 (r2 + r3): Manifest gutting, prepended duplicate ID, AND array time field [3] MUST all fail validateReleaseManifest!
  const realManifestPath = path.join(samplesDir, 'manifest.json');
  if (fs.existsSync(realManifestPath)) {
    const validM = JSON.parse(fs.readFileSync(realManifestPath, 'utf8'));
    assert.equal(validateReleaseManifest(validM), true);
    const guttedM = structuredClone(validM);
    guttedM.dualBenchmark.find((c) => c.id === 'V01a').expected = [];
    assert.equal(validateReleaseManifest(guttedM), false, 'Gutting V01a expected events must fail manifest validation');

    const dupPrependM = structuredClone(validM);
    dupPrependM.dualBenchmark.unshift({ id: 'V01a', file: 'V06a_smooth_pan.mp4', expectVfr: false, expectMismatch: false, expected: [] });
    assert.equal(validateReleaseManifest(dupPrependM), false, 'Prepended duplicate V01a must fail manifest validation');

    const arrayTimeM = structuredClone(validM);
    arrayTimeM.dualBenchmark.find((c) => c.id === 'V01a').expected[0].start = [3];
    assert.equal(validateReleaseManifest(arrayTimeM), false, 'Non-numeric array start=[3] must fail manifest validation');
  }

  // 2b. B02 with wrong engine ('legacy') MUST fail even if timestamps match!
  const pWrongEng = evaluateBoundaryProbeResults({
    b01: { params: { engine: 'tile' }, events: [{ type: 'freeze', start: 7.0, end: 10.0, audioStatus: 'active', meanDb: -20, inferredEnd: true, frames: fakeFrames }] },
    b02Tile: { params: { engine: 'legacy' }, events: [{ type: 'freeze', start: 3.0, end: 5.5, audioStatus: 'active', audioActive: true, frames: fakeFrames }] },
    b02Legacy: { events: [] },
    b03: { params: { engine: 'tile' }, events: [] },
    b04: { params: { engine: 'tile' }, events: [] }
  });
  assert.equal(pWrongEng.find((p) => p.id === 'B02').passed, false);

  // 3. In-memory runFullBenchmark fault injections (write fail on trial_AX, missing A/B frames, B02 crash, E04 UNC/tmp/key leak block, tolerance cap)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-a06-'));
  try {
    const sDir = path.join(tmpDir, 'samples');
    const rDir = path.join(tmpDir, 'reports');
    fs.mkdirSync(sDir, { recursive: true });
    const miniManifest = {
      toleranceSec: 5.0, // Attempt to loosen tolerance above 0.3s -> MUST be hard-capped to 0.3s!
      dualBenchmark: [{ id: 'V01a', file: 'V01a_single_freeze.mp4', desc: 'd', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 3, end: 5, audioActive: true }] }],
      edgeCases: [],
      abBlindTrial: {
        clipX: { file: 'media/clip_x.mp4', answers: [{ type: 'freeze', start: 9, end: 11.2, verdict: 'rework' }] },
        clipY: { file: 'media/clip_y.mp4', answers: [{ type: 'freeze', start: 12.5, end: 14.7, verdict: 'rework' }] }
      }
    };
    fs.writeFileSync(path.join(sDir, 'manifest.json'), JSON.stringify(miniManifest), 'utf8');

    const makeStubRes = (id, evs) => ({
      schema: 'video-doctor-analysis-v3',
      version: '0.3.1',
      params: { engine: 'tile', tileDiff: 2.5, sampleFps: 15, grid: [32, 18], freezeDur: 0.5, blackDur: 0.3, blackPixTh: 0.06 },
      meta: { file: id, videoDuration: 60, containerDuration: 60, audioDuration: 60, hasAudio: true, width: 640, height: 360, videoCodec: 'h264', avgFps: 30, vfrStatus: 'cfr', isVfr: false, durationDiff: 0, durationMismatchWarning: false },
      events: evs,
      baselineText: 'base',
      elapsedMs: 1
    });

    const stubAnalyze = async (p, o) => {
      if (o.label === 'B02-tile') {
        const e = new Error(`EACCES: permission denied, open '${tmpDir}\\secret.mp4'`);
        e.code = 'EACCES';
        throw e;
      }
      if (o.label === 'V01a') return makeStubRes('V01a', [{ id: 'E01', type: 'freeze', start: 3, end: 5, duration: 2, inferredEnd: false, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 2.6, role: 'before', uri: 'data:image/jpeg;base64,AA==' }, during: { t: 4, role: 'during', uri: 'data:image/jpeg;base64,AA==' }, after: { t: 5.4, role: 'after', uri: 'data:image/jpeg;base64,AA==' } } }]);
      if (o.label === 'B01') return makeStubRes('B01', [{ id: 'E01', type: 'freeze', start: 7.02, end: 10, duration: 2.98, inferredEnd: true, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 6.6, role: 'before', uri: 'data:image/jpeg;base64,AA==' }, during: { t: 8.5, role: 'during', uri: 'data:image/jpeg;base64,AA==' }, after: { t: 9.9, role: 'eof_tail', uri: 'data:image/jpeg;base64,AA==' } } }]);
      if (o.label === 'clip-X') return makeStubRes('clip-X', [{ id: 'E01', type: 'freeze', start: 9, end: 11.2, duration: 2.2, inferredEnd: false, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 8.6, role: 'before', uri: 'data:image/jpeg;base64,AA==' }, during: { t: 10, role: 'during', uri: 'data:image/jpeg;base64,AA==' }, after: { t: 11.6, role: 'after', uri: 'data:image/jpeg;base64,AA==' } } }]);
      if (o.label === 'clip-Y') return makeStubRes('clip-Y', [{ id: 'E01', type: 'freeze', start: 12.5, end: 14.7, duration: 2.2, inferredEnd: false, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 12, role: 'before', uri: 'data:image/jpeg;base64,AA==' }, during: { t: 13.5, role: 'during', uri: 'data:image/jpeg;base64,AA==' }, after: { t: 15, role: 'after', uri: 'data:image/jpeg;base64,AA==' } } }]);
      return makeStubRes(o.label, []);
    };
    const stubSpawnClean = (bin, args) => {
      if (args.includes('--video-src')) return { status: 2, stderr: '[VideoDoctor UNSAFE_VIDEO_SRC] blocked' };
      return { status: 2, stderr: '[VideoDoctor DEPENDENCY_MISSING] Required tool "ffmpeg" was not found in PATH. Please install FFmpeg (which includes ffprobe) and retry.' };
    };

    const repA = await runFullBenchmark({
      samplesDir: sDir,
      reportsDir: rDir,
      analyzeFn: stubAnalyze,
      spawnFn: stubSpawnClean,
      writeFileFn: (fp, content) => {
        if (fp.endsWith('trial_AX.html')) {
          const e = new Error(`EACCES: open '${fp}'`);
          e.code = 'EACCES';
          throw e;
        }
        fs.writeFileSync(fp, content, 'utf8');
      }
    });
    assert.equal(repA.toleranceSec, 0.3, 'Tolerance above 0.3s must be hard-capped');
    assert.equal(repA.requiredCasesPresent, false, 'Trimmed manifest must set requiredCasesPresent=false');
    assert.equal(repA.overallPassed, false);
    assert.equal(repA.abBlindKit.allReportsWritten, false);
    assert.equal(repA.boundaryProbes.length, 4, 'B02 crash must not skip B03/B04');
    assert.equal(repA.boundaryProbes.find((p) => p.id === 'B03').passed, true);
    assert.equal(repA.boundaryProbes.find((p) => p.id === 'B04').passed, true);
    assert.ok(!JSON.stringify(repA).includes(tmpDir), 'Benchmark JSON leaked local path from FS error');

    // P0-03: Inject Chinese UNC, /tmp/ path, and simulated API key into E04 stderr -> MUST fail E04 AND NEVER write them into JSON!
    const injectedKey = ['sk', 'proj', '9988776655443322'].join('-');
    for (const dirtyStderr of [
      '[VideoDoctor DEPENDENCY_MISSING] ' + ['\\', '\\', '文件服务器', '\\', '共享目录'].join(''),
      '[VideoDoctor DEPENDENCY_MISSING] /tmp/secret_probe_path',
      `[VideoDoctor DEPENDENCY_MISSING] ${injectedKey}`
    ]) {
      const repDirtyE04 = await runFullBenchmark({
        samplesDir: sDir,
        reportsDir: rDir,
        analyzeFn: stubAnalyze,
        spawnFn: (bin, args) => args.includes('--video-src')
          ? { status: 2, stderr: '[VideoDoctor UNSAFE_VIDEO_SRC] blocked' }
          : { status: 2, stderr: dirtyStderr }
      });
      const e04 = repDirtyE04.edgeCases.cases.find((c) => c.id === 'E04');
      assert.equal(e04.passed, false, `E04 should reject dirty stderr: ${dirtyStderr}`);
      assert.equal(repDirtyE04.overallPassed, false);
      const serialized = JSON.stringify(repDirtyE04);
      assert.ok(!serialized.includes('文件服务器') && !serialized.includes('/tmp/secret_probe_path') && !serialized.includes(injectedKey), 'E04 leaked raw stderr into benchmark JSON!');
    }

    // P0-03: generate-samples.mjs CLI init failure (e.g. target path is an existing file, not dir) must sanitize error & suppress paths/stack
    const blockerFile = path.join(tmpDir, 'not_a_dir');
    fs.writeFileSync(blockerFile, 'x', 'utf8');
    const genCli = spawnSync(process.execPath, [
      path.join(__dirname, 'generate-samples.mjs'),
      '--samples-dir', path.join(blockerFile, 'sub'),
      '--ab-dir', path.join(tmpDir, 'ab_out')
    ], { encoding: 'utf8' });
    assert.equal(genCli.status, 2);
    assert.ok(genCli.stderr.includes('[GenerateSamples'));
    assert.ok(!genCli.stderr.includes(tmpDir), `generate-samples.mjs leaked local path: ${genCli.stderr}`);
    assert.ok(!genCli.stderr.includes('at '), `generate-samples.mjs leaked stack trace: ${genCli.stderr}`);

    const repB = await runFullBenchmark({
      samplesDir: sDir,
      reportsDir: rDir,
      spawnFn: stubSpawnClean,
      analyzeFn: async (p, o) => {
        if (o.label === 'B02-tile') return makeStubRes('B02-tile', [{ id: 'E01', type: 'freeze', start: 3, end: 5.53, duration: 2.53, inferredEnd: false, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 2.6, role: 'before', uri: 'data:image/jpeg;base64,AA==' }, during: { t: 4.2, role: 'during', uri: 'data:image/jpeg;base64,AA==' }, after: { t: 5.9, role: 'after', uri: 'data:image/jpeg;base64,AA==' } } }]);
        const r = await stubAnalyze(p, o);
        if (o.label === 'clip-X') r.events[0].frames.after.uri = null;
        return r;
      }
    });
    assert.equal(repB.overallPassed, false);
    assert.equal(repB.abBlindKit.clipXFramesOk, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 甲-07: Blind A/B isolation + strict 1-to-1 batch evaluator rejecting all Codex r2 bypasses
// =========================================================================
test('A07_AB_BLIND_INTEGRITY', '甲-07: 盲测入口无检出数，A 卷零缩略图/音频/时间轴，汇总器拒收非盲测/删改/重复/空答案记录', () => {
  const abDir = path.join(reportsDir, 'ab-blind-kit');
  const indexHtml = fs.readFileSync(path.join(abDir, 'index.html'), 'utf8');
  assert.ok(!/检出\s*\d+\s*处/.test(indexHtml), 'index.html must not disclose event counts');

  for (const name of ['trial_AX.html', 'trial_AY.html']) {
    const html = fs.readFileSync(path.join(abDir, name), 'utf8');
    assert.ok(!html.includes('id="pane-b"'), `${name} must not contain #pane-b`);
    assert.ok(!html.includes('data:image/jpeg'), `${name} must not embed thumbnails`);
    assert.ok(!html.includes('音频线索'), `${name} must not embed audio cues`);
    assert.ok(!html.includes('id="tlWrap"'), `${name} must not embed B timeline`);
    const baselineMatch = html.match(/<div class="baseline-pre">([\s\S]*?)<\/div>/);
    assert.ok(baselineMatch);
    assert.equal((baselineMatch[1].match(/^E\d{2}\s+/gm) || []).length, 4);
  }

  const answerKey = JSON.parse(fs.readFileSync(path.join(abDir, 'answer-key.json'), 'utf8'));
  const verdictsX = [
    { id: 'E01', type: 'freeze', start: 9.02, end: 11.25, verdict: 'rework' },
    { id: 'E02', type: 'black', start: 21.02, end: 21.65, verdict: 'rework' },
    { id: 'E03', type: 'freeze', start: 31.52, end: 33.85, verdict: 'rework' },
    { id: 'E04', type: 'freeze', start: 44.02, end: 47.02, verdict: 'intentional' }
  ];
  const verdictsY = [
    { id: 'E01', type: 'freeze', start: 12.49, end: 14.75, verdict: 'rework' },
    { id: 'E02', type: 'black', start: 26.42, end: 27.05, verdict: 'rework' },
    { id: 'E03', type: 'freeze', start: 37.99, end: 40.35, verdict: 'rework' },
    { id: 'E04', type: 'freeze', start: 48.02, end: 51.02, verdict: 'intentional' }
  ];
  const validAX = {
    schema: 'video-doctor-review-v2', sessionId: 'sess-ax-0001', trialId: 'AX', mode: 'a', blindMode: true,
    openedAt: '2026-12-15T06:00:00.000Z', submittedAt: '2026-12-15T06:01:00.000Z',
    elapsedSec: 60, completedAll: true, totalEvents: 4, verdicts: verdictsX
  };
  const validAY = {
    schema: 'video-doctor-review-v2', sessionId: 'sess-ay-0002', trialId: 'AY', mode: 'a', blindMode: true,
    openedAt: '2026-12-15T06:05:00.000Z', submittedAt: '2026-12-15T06:05:56.000Z',
    elapsedSec: 56, completedAll: true, totalEvents: 4, verdicts: verdictsY
  };
  const validBX = {
    schema: 'video-doctor-review-v2', sessionId: 'sess-bx-0003', trialId: 'BX', mode: 'b', blindMode: true,
    openedAt: '2026-12-15T06:10:00.000Z', submittedAt: '2026-12-15T06:10:32.000Z',
    elapsedSec: 32, completedAll: true, totalEvents: 4, verdicts: verdictsX
  };
  const validBY = {
    schema: 'video-doctor-review-v2', sessionId: 'sess-by-0004', trialId: 'BY', mode: 'b', blindMode: true,
    openedAt: '2026-12-15T06:15:00.000Z', submittedAt: '2026-12-15T06:15:30.000Z',
    elapsedSec: 30, completedAll: true, totalEvents: 4, verdicts: verdictsY
  };

  // Full 4-cell crossover (AX, AY, BX, BY) -> PASS
  const fullPass = evaluateAbBatch([validAX, validAY, validBX, validBY], answerKey);
  assert.equal(fullPass.gatePass, true);
  assert.equal(fullPass.crossoverComplete, true);

  // P1-03: Single pair (AX+BX or AX+BY only, missing cells) -> REJECTED for formal pass!
  const pairOnly = evaluateAbBatch([validAX, validBX], answerKey);
  assert.equal(pairOnly.gatePass, false);
  assert.equal(pairOnly.crossoverComplete, false);
  assert.equal(evaluateAbBatch([validAX, validBY], answerKey).gatePass, false);

  // Bypass 1: Mixing non-blind 0-event V06a record (10s) -> REJECTED
  const fakeV06a = { schema: 'video-doctor-review-v2', sessionId: 'sess-fake-v06', trialId: 'V06a', mode: 'b', blindMode: false, openedAt: '2026-12-15T06:03:00.000Z', submittedAt: '2026-12-15T06:03:10.000Z', elapsedSec: 10, completedAll: true, totalEvents: 0, verdicts: [] };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY, fakeV06a], answerKey).gatePass, false);

  // Bypass 2: Deleting title card & reducing totalEvents to 3 -> REJECTED
  const trimmedBY = { ...validBY, totalEvents: 3, verdicts: validBY.verdicts.slice(0, 3) };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, trimmedBY], answerKey).gatePass, false);

  // Bypass 3: Replacing title card with duplicate E01 -> REJECTED
  const dupBY = { ...validBY, verdicts: [validBY.verdicts[0], validBY.verdicts[1], validBY.verdicts[2], { ...validBY.verdicts[0], id: 'E04' }] };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, dupBY], answerKey).gatePass, false);

  // Bypass 4: Empty answer key -> REJECTED
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY], { clipX: { answers: [] }, clipY: { answers: [] } }).gatePass, false);

  // Bypass 5 (r3): Re-importing the exact same BY file twice -> REJECTED
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY, validBY], answerKey).gatePass, false);

  // Bypass 6 (P1-03): Reordering JSON keys in duplicate BY record (even with different sessionId) -> REJECTED
  const reorderedVerdictsY = verdictsY.map((v) => ({ verdict: v.verdict, end: v.end, start: v.start, type: v.type, id: v.id })).reverse();
  const reorderedBY = { ...validBY, sessionId: 'sess-by-reordered', verdicts: reorderedVerdictsY };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY, reorderedBY], answerKey).gatePass, false);

  // Bypass 7 (P1-03): Importing pre-revision & post-revision exports from SAME blind session (same sessionId OR same trialId+openedAt) -> REJECTED
  const revisedBY = {
    ...validBY,
    submittedAt: '2026-12-15T06:15:42.000Z',
    elapsedSec: 42,
    revisionCount: 1
  };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY, revisedBY], answerKey).gatePass, false);
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, validBY, { ...revisedBY, sessionId: 'sess-by-forged-new' }], answerKey).gatePass, false);

  // Bypass 8 (P1-03): Actual 42s wall-clock span forged as elapsedSec = 38s (4s diff > 0.5s tolerance) -> REJECTED
  const forged42as38 = {
    ...validBY,
    openedAt: '2026-12-15T06:20:00.000Z',
    submittedAt: '2026-12-15T06:20:42.000Z',
    elapsedSec: 38
  };
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, forged42as38], answerKey).gatePass, false);

  // Bypass 9 (r3): Unsubmitted draft (submittedAt: null) or missing sessionId -> REJECTED
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, { ...validBY, submittedAt: null }], answerKey).gatePass, false);
  const noSidBY = { ...validBY };
  delete noSidBY.sessionId;
  assert.equal(evaluateAbBatch([validAX, validAY, validBX, noSidBY], answerKey).gatePass, false);

  // P1-03 (r2): Exact floating-point equality boundaries using integer-ms arithmetic!
  // 1) Wall clock 32.02s, reported 31.52s (exact 500ms diff, float gave 0.5000000000000071) -> ACCEPTED!
  const exact500msBX = {
    ...validBX,
    sessionId: 'sess-bx-exact500',
    openedAt: '2026-12-15T07:00:00.000Z',
    submittedAt: '2026-12-15T07:00:32.020Z',
    elapsedSec: 31.52
  };
  assert.equal(evaluateAbBatch([validAX, validAY, exact500msBX, validBY], answerKey).gatePass, true, 'Exact 500ms wall-clock delta must be accepted');
  // 510ms diff -> REJECTED!
  assert.equal(evaluateAbBatch([validAX, validAY, { ...exact500msBX, elapsedSec: 31.51 }, validBY], answerKey).gatePass, false);

  // 2) Exact 20.0% savings: A median 50.25s, B median 40.20s (float gave 19.999999999999996%) -> ACCEPTED!
  const exact20Batch = [
    { ...validAX, sessionId: 'sess-e20-ax', openedAt: '2026-12-15T08:00:00.000Z', submittedAt: '2026-12-15T08:00:50.250Z', elapsedSec: 50.25 },
    { ...validAY, sessionId: 'sess-e20-ay', openedAt: '2026-12-15T08:02:00.000Z', submittedAt: '2026-12-15T08:02:50.250Z', elapsedSec: 50.25 },
    { ...validBX, sessionId: 'sess-e20-bx', openedAt: '2026-12-15T08:04:00.000Z', submittedAt: '2026-12-15T08:04:40.200Z', elapsedSec: 40.20 },
    { ...validBY, sessionId: 'sess-e20-by', openedAt: '2026-12-15T08:06:00.000Z', submittedAt: '2026-12-15T08:06:40.200Z', elapsedSec: 40.20 }
  ];
  assert.equal(evaluateAbBatch(exact20Batch, answerKey).gatePass, true, 'Exact 20.0% savings (50.25s -> 40.20s) must pass!');
  // 40.21s (<20%) -> REJECTED!
  const under20Batch = [
    exact20Batch[0], exact20Batch[1],
    { ...exact20Batch[2], submittedAt: '2026-12-15T08:04:40.210Z', elapsedSec: 40.21 },
    { ...exact20Batch[3], submittedAt: '2026-12-15T08:06:40.210Z', elapsedSec: 40.21 }
  ];
  assert.equal(evaluateAbBatch(under20Batch, answerKey).gatePass, false);
});

// =========================================================================
// 乙-01: Full-clip VFR (>400 packets), unknown status, non-zero start PTS duration
// =========================================================================
test('B01_VFR_AND_DURATION', '乙-01: 第 420 帧后变速检出 VFR，PTS 失败报 unknown，非零起始 PTS 不高估视频时长', () => {
  const lines = [];
  let t = 0;
  for (let i = 0; i < 420; i++) { lines.push(`${t.toFixed(6)},0.033333`); t += 1 / 30; }
  for (let i = 0; i < 60; i++) { lines.push(`${t.toFixed(6)},0.066667`); t += 1 / 15; }
  assert.equal(analyzeVideoPackets(lines.join('\n')).vfrStatus, 'vfr');

  // Non-zero starting PTS (10.0s .. 18.0s) -> duration MUST be ~8.0s, NOT 18.0s!
  const offsetLines = [];
  for (let i = 0; i < 240; i++) offsetLines.push(`${(10 + i / 30).toFixed(6)},0.033333`);
  const offRes = analyzeVideoPackets(offsetLines.join('\n'));
  assert.ok(Math.abs(offRes.packetDurationSec - 8.0) < 0.05, `Expected ~8.0s span for non-zero start PTS, got ${offRes.packetDurationSec}`);

  const mockRunner = (bin, args) => {
    if (args.includes('json')) {
      return {
        status: 0,
        stdout: JSON.stringify({
          format: { duration: '12.0', size: '1000' },
          streams: [
            { codec_type: 'video', codec_name: 'h264', width: 640, height: 360, r_frame_rate: '30/1', avg_frame_rate: '30/1', duration: 'N/A' },
            { codec_type: 'audio', codec_name: 'aac', duration: '12.0' }
          ]
        })
      };
    }
    return { status: 0, stdout: offsetLines.join('\n') };
  };
  const meta = probeMedia('mock.mp4', { label: 'mock' }, mockRunner);
  assert.ok(Math.abs(meta.videoDuration - 8.0) < 0.05);
  assert.equal(meta.durationSource, 'video_packets');

  const mockFailPts = (bin, args) => args.includes('json')
    ? { status: 0, stdout: JSON.stringify({ format: { duration: '8.0', size: '1000' }, streams: [{ codec_type: 'video', codec_name: 'h264', width: 640, height: 360, r_frame_rate: '30/1', avg_frame_rate: '30/1', duration: '8.0' }] }) }
    : { status: 1, stdout: '', stderr: 'err' };
  assert.equal(probeMedia('mock2.mp4', { label: 'mock2' }, mockFailPts).vfrStatus, 'unknown');
});

// =========================================================================
// 乙-02: Merge events — long freeze + short black, 0.04s custom short threshold, exact 60% int-ms boundary
// =========================================================================
test('B02_MERGE_EVENTS', '乙-02: 长冻结夹短黑场保留长冻结，0.04s 自定义短阈值不被 0.05s 吞掉，60% 重叠按整数毫秒精确判定', () => {
  const merged = mergeEvents(
    [{ type: 'black', start: 4.0, end: 4.5, inferredEnd: false }],
    [{ type: 'freeze', start: 1.0, end: 9.0, inferredEnd: false }],
    10
  );
  assert.equal(merged.length, 2);

  // Custom 0.04s blackDur must NOT be swallowed by any hardcoded 0.05s floor!
  const tinyBlack = mergeEvents(
    [{ type: 'black', start: 2.0, end: 2.04, inferredEnd: false }],
    [],
    10,
    { blackDur: 0.04, freezeDur: 0.5 }
  );
  assert.equal(tinyBlack.length, 1);

  // Exact 60% overlap boundary: 0.600s black inside 1.000s freeze -> 60% -> deduplicated (only black remains)
  const exact60 = mergeEvents(
    [{ type: 'black', start: 2.0, end: 2.6, inferredEnd: false }],
    [{ type: 'freeze', start: 2.0, end: 3.0, inferredEnd: false }],
    10
  );
  assert.equal(exact60.length, 1);
  assert.equal(exact60[0].type, 'black');

  // 59.9% overlap: 0.599s black inside 1.000s freeze -> strictly < 60% -> freeze kept
  const under60 = mergeEvents(
    [{ type: 'black', start: 2.0, end: 2.599, inferredEnd: false }],
    [{ type: 'freeze', start: 2.0, end: 3.0, inferredEnd: false }],
    10
  );
  assert.equal(under60.length, 2);
});

// =========================================================================
// 乙-03..乙-06: EOF caption, audio probe_error, esc() single quote, integer ms scoring
// =========================================================================
test('B03_EOF_FRAME_LABEL', '乙-03: 片尾持续冻结第三帧标为“片尾末端（持续至片尾，无恢复帧）”', () => {
  const dummyRes = {
    version: '0.2.2',
    params: { freezeNoise: '-50dB', freezeDur: 0.5, blackDur: 0.3, blackPixTh: 0.06 },
    meta: { file: 'eof-test', videoDuration: 10, containerDuration: 10, audioDuration: 10, hasAudio: true, width: 640, height: 360, videoCodec: 'h264', avgFps: 30, vfrStatus: 'cfr', isVfr: false, durationDiff: 0, durationMismatchWarning: false },
    events: [{
      id: 'E01', type: 'freeze', start: 7.023, end: 10, duration: 2.977, inferredEnd: true,
      audioStatus: 'active', audioActive: true, meanDb: -20.1, maxDb: -12,
      frames: { before: { t: 6.62, role: 'before', uri: '' }, during: { t: 8.51, role: 'during', uri: '' }, after: { t: 9.94, role: 'eof_tail', uri: '' } }
    }],
    baselineText: renderBaselineText({ file: 'eof-test', videoDuration: 10, containerDuration: 10 }, [{ id: 'E01', type: 'freeze', start: 7.023, end: 10, duration: 2.977, inferredEnd: true }]),
    elapsedMs: 10
  };
  const html = renderSingleHtml(dummyRes);
  assert.ok(html.includes('片尾末端 · 9.94s（持续至片尾，无恢复帧）'));
  assert.ok(!html.includes('恢复后 · 9.94s'));
});

test('B04_AUDIO_MISSING_METRICS', '乙-04: 音频检测无有效音量字段时返回 probe_error', () => {
  const res = parseAudioVolumeStderr('Press [q] to stop\nvideo:0kB audio:0kB');
  assert.equal(res.audioStatus, 'probe_error');
  assert.equal(res.audioActive, null);
});

test('B05_ESC_SINGLE_QUOTE', '乙-05: esc() 转义单引号及全部 HTML 特殊字符', () => {
  assert.equal(esc(`<a href="x" title='y'>&`), '&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;');
});

test('B06_INT_MS_SCORING', '乙-06: 整数毫秒容差 300ms 通过、301ms 拒绝', () => {
  const ok = scoreCase(
    { events: [{ type: 'freeze', start: 1.7, end: 3.3, audioActive: true, frames: { before: { uri: 'x' }, during: { uri: 'x' }, after: { uri: 'x' } } }] },
    [{ type: 'freeze', start: 2.0, end: 3.0, audioActive: true }],
    0.3
  );
  assert.equal(ok.missed, 0);
  assert.equal(ok.falsePositives, 0);
  const miss = scoreCase(
    { events: [{ type: 'freeze', start: 1.699, end: 3.3, audioActive: true, frames: { before: { uri: 'x' }, during: { uri: 'x' }, after: { uri: 'x' } } }] },
    [{ type: 'freeze', start: 2.0, end: 3.0, audioActive: true }],
    0.3
  );
  assert.equal(miss.missed, 1);
});

// =========================================================================
// 乙-07: Mid-build segment failure cleans up intermediate temp files cleanly
// =========================================================================
test('B07_MID_BUILD_TEMP_CLEANUP', '乙-07: 分段合成中途失败自动清理已生成的临时分段文件与拼接清单', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-b07-'));
  try {
    const sDir = path.join(tmpDir, 'samples');
    const aDir = path.join(tmpDir, 'ab');
    let callCount = 0;
    assert.throws(() => {
      generateAllSamples({
        samplesDir: sDir,
        abDir: aDir,
        quiet: true,
        runFF: (args) => {
          callCount++;
          const outArg = args[args.length - 1];
          // Fail on V03a second segment (call #6: V01a, V01b, V02a, V02b, V03a.p1, V03a.p2!)
          if (callCount === 6) throw new Error('INJECTED_FFMPEG_FAIL');
          fs.writeFileSync(outArg, 'stub-mp4');
        }
      });
    }, /INJECTED_FFMPEG_FAIL/);
    const leftovers = fs.readdirSync(sDir).filter((f) => f.includes('.p1.') || f.includes('.p2.') || f.includes('.concat.txt'));
    assert.equal(leftovers.length, 0, `Leftover temp files after mid-build failure: ${leftovers}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =========================================================================
// 乙-08 + 甲-07 Timer: Simulated DOM verifies open-to-submit timer & post-submit re-edit continuity
// =========================================================================
test('B08_BLIND_TIMER_AND_POST_SUBMIT_EDIT', '乙-08/甲-07: 盲测卷打开即起表（含观察耗时），停表后等待再改判续计全程，支持离线导出与错误提示', () => {
  const dummyRes = {
    version: '0.2.2',
    params: { freezeNoise: '-50dB', freezeDur: 0.5, blackDur: 0.3, blackPixTh: 0.06 },
    meta: { file: 'clip-X', videoDuration: 60, containerDuration: 60, audioDuration: 60, hasAudio: true, width: 640, height: 360, videoCodec: 'h264', avgFps: 30, vfrStatus: 'cfr', isVfr: false, durationDiff: 0, durationMismatchWarning: false },
    events: [{ id: 'E01', type: 'freeze', start: 9, end: 11.2, duration: 2.2, inferredEnd: false, audioStatus: 'active', audioActive: true, meanDb: -20, frames: { before: { t: 8.6, uri: '' }, during: { t: 10.1, uri: '' }, after: { t: 11.6, uri: '' } } }],
    baselineText: 'E01 freeze: 9.00s -> 11.20s',
    elapsedMs: 5
  };
  const html = renderSingleHtml(dummyRes, { blindMode: true, modeDefault: 'a', trialId: 'AX' });
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);

  // Run actual inline script in vm sandbox with controllable clock!
  let nowMs = 1_000_000;
  const elements = {};
  const makeEl = () => ({ textContent: '', className: '', style: {}, src: '', addEventListener() {}, dataset: {} });
  for (const id of ['timerOut', 'vid', 'vidErr', 'vidStatus', 'exportStatus', 'reworkOut']) elements[id] = makeEl();

  const ctx = vm.createContext({
    Date: class FakeDate extends Date {
      constructor(...a) { super(...(a.length ? a : [nowMs])); }
      static now() { return nowMs; }
    },
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => {},
    document: {
      getElementById: (id) => elements[id] || null,
      querySelectorAll: () => [],
      createElement: () => ({ click() {}, remove() {} }),
      body: { appendChild() {} }
    },
    navigator: {},
    URL: { createObjectURL: () => 'blob:fake', revokeObjectURL: () => {} },
    Blob: class FakeBlob { constructor(parts) { this.parts = parts; } }
  });

  vm.runInContext(scriptMatch[1], ctx);

  // 1. User observes for 30s BEFORE clicking first verdict -> must count those 30s!
  nowMs += 30_000;
  vm.runInContext(`setVerdict('E01', 'rework'); finalizeReview();`, ctx);
  const rec1 = JSON.parse(elements.reworkOut.textContent);
  assert.equal(rec1.elapsedSec, 30, `Expected 30s including observation time, got ${rec1.elapsedSec}`);
  assert.equal(rec1.revisionCount, 0);
  assert.ok(typeof rec1.sessionId === 'string' && rec1.sessionId.length >= 8, `Expected stable sessionId, got ${rec1.sessionId}`);

  // 2. User waits 65s AFTER finalizing, then changes verdict -> elapsed MUST include full 95s, same sessionId, revisionCount === 1!
  nowMs += 65_000;
  vm.runInContext(`setVerdict('E01', 'intentional'); finalizeReview();`, ctx);
  const rec2 = JSON.parse(elements.reworkOut.textContent);
  assert.equal(rec2.elapsedSec, 95, `Expected 95s after post-submit edit wait, got ${rec2.elapsedSec}`);
  assert.equal(rec2.revisionCount, 1);
  assert.equal(rec2.sessionId, rec1.sessionId, 'Post-submit revision must keep exact same sessionId');
  const wall2 = (Date.parse(rec2.submittedAt) - Date.parse(rec2.openedAt)) / 1000;
  assert.ok(Math.abs(wall2 - rec2.elapsedSec) <= 0.05, `Expected exact wall-clock alignment, got wall=${wall2}, elapsed=${rec2.elapsedSec}`);

  // 3. Clipboard unavailable shows explicit visible fallback message
  vm.runInContext(`copyReport();`, ctx);
  assert.ok(elements.exportStatus.className.includes('err'));
  assert.ok(elements.exportStatus.textContent.includes('下载复核 JSON'));
});

const results = [];
for (const t of tests) {
  try {
    await t.fn();
    results.push({ id: t.id, desc: t.desc, passed: true });
  } catch (err) {
    results.push({ id: t.id, desc: t.desc, passed: false, error: err.message });
  }
}

const passedCount = results.filter((r) => r.passed).length;
const summary = {
  total: results.length,
  passed: passedCount,
  failed: results.length - passedCount,
  allPassed: passedCount === results.length,
  results
};
console.log(JSON.stringify(summary, null, 2));
if (!summary.allPassed) process.exit(1);
