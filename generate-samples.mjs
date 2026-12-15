#!/usr/bin/env node
// Synthesizes the full Video Doctor local validation dataset (zero hardcoded drive letters):
//   1. V01-V06 dual variants (Set A & Set B = 12 clips) with ground truth
//   2. 3 media edge cases (Chinese+space directory/filename, no-audio, 1.5s short clip)
//   3. 4 real-world boundary probes (BGM title card, noisy freeze, dark non-black scene, 5fps animation)
//   4. 2 equal-difficulty 60s A/B blind trial videos (clip_x.mp4 & clip_y.mp4)
// Supports --samples-dir <dir> and --ab-dir <dir> for clean-directory reproduction.
// All multi-segment temp files & concat lists are cleaned in try/finally even on mid-build failure.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_LAB_ROOT = path.resolve(__dirname, '..', '..');

function parseArgs(argv) {
  let samplesDir = path.join(DEFAULT_LAB_ROOT, 'scratch', 'video-doctor-samples');
  let abDir = path.join(DEFAULT_LAB_ROOT, 'reports', 'ab-blind-kit');
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--samples-dir' && argv[i + 1]) {
      samplesDir = path.resolve(argv[++i]);
    } else if (a === '--ab-dir' && argv[i + 1]) {
      abDir = path.resolve(argv[++i]);
    } else if (a === '--help' || a === '-h') {
      console.log('Usage: node generate-samples.mjs [--samples-dir <dir>] [--ab-dir <dir>]');
      process.exit(0);
    } else {
      console.error('Unknown or incomplete CLI option.');
      process.exit(2);
    }
  }
  return { samplesDir, abDir };
}

function safeUnlinkAll(paths) {
  for (const p of paths) {
    if (p && fs.existsSync(p)) {
      try { fs.unlinkSync(p); } catch { /* ignore cleanup error */ }
    }
  }
}

function defaultRunFF(args, cwd) {
  try {
    execFileSync('ffmpeg', ['-y', '-hide_banner', '-loglevel', 'error', ...args], {
      stdio: ['ignore', 'ignore', 'pipe'],
      ...(cwd ? { cwd } : {})
    });
  } catch (err) {
    const wrapped = new Error('FFmpeg synthesis command failed.');
    wrapped.code = (err && err.code) ? err.code : 'FFMPEG_FAILED';
    throw wrapped;
  }
}

function makeAudio(dur, freq = 440) {
  return ['-f', 'lavfi', '-i', `aevalsrc='0.22*sin(2*PI*${freq}*t)*(0.55+0.45*sin(2*PI*2*t))':d=${dur}:s=44100`];
}

// Writes ONLY relative basenames to the concat list and always cleans temp files in finally
export function concatMp4(parts, outFile, runFF = defaultRunFF) {
  const dir = path.dirname(outFile);
  const listName = path.basename(outFile) + '.concat.txt';
  const listFile = path.join(dir, listName);
  try {
    const lines = parts.map((p) => {
      const rel = path.relative(dir, p).replace(/\\/g, '/');
      return `file '${rel}'`;
    });
    fs.writeFileSync(listFile, lines.join('\n') + '\n', 'utf8');
    runFF(['-f', 'concat', '-safe', '1', '-i', listName, '-c', 'copy', '-movflags', '+faststart', path.basename(outFile)], dir);
  } finally {
    safeUnlinkAll([...parts, listFile]);
  }
}

export function generateAllSamples({ samplesDir, abDir, runFF = defaultRunFF, quiet = false }) {
  const log = (...a) => { if (!quiet) console.log(...a); };
  const abMediaDir = path.join(abDir, 'media');
  fs.mkdirSync(samplesDir, { recursive: true });
  fs.mkdirSync(abMediaDir, { recursive: true });

  function makeTitleCardClip(outFile, dur, { silent = true, audioFreq = 440, accent = '#F3F0E8' } = {}) {
    const audioIn = silent
      ? ['-f', 'lavfi', '-i', `anullsrc=r=44100:cl=mono:d=${dur}`]
      : makeAudio(dur, audioFreq);
    runFF([
      '-f', 'lavfi', '-i', `color=c=#1F1E1C:s=640x360:d=${dur}:r=30`,
      ...audioIn,
      '-vf',
      `drawbox=x=48:y=48:w=544:h=264:color=${accent}:t=4,` +
      `drawbox=x=160:y=130:w=320:h=30:color=${accent}:t=fill,` +
      `drawbox=x=210:y=180:w=220:h=12:color=#9E9A90:t=fill,` +
      `drawbox=x=250:y=206:w=140:h=10:color=#6E6B64:t=fill`,
      '-shortest',
      '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-crf', '18',
      '-video_track_timescale', '90000',
      '-c:a', 'aac', '-b:a', '128k',
      outFile
    ]);
  }

  function buildAnimatedClip({ outFile, dur, fps = 30, blockColor, xExpr, audioFreq = 440, extraPostVf = '', noAudio = false, bgHex = '#181A20' }) {
    const inputs = [
      '-f', 'lavfi', '-i', `color=c=${bgHex}:s=640x360:d=${dur}:r=${fps}`,
      '-f', 'lavfi', '-i', `color=c=${blockColor}:s=96x96:d=${dur}:r=${fps}`
    ];
    if (!noAudio) inputs.push(...makeAudio(dur, audioFreq));

    const post = extraPostVf ? `,${extraPostVf}` : '';
    const fc = `[0:v]drawgrid=w=40:h=40:t=1:c=white@0.09,drawbox=x=40:y=292:w=560:h=8:color=#2B303A:t=fill[bg];` +
               `[1:v]drawbox=x=0:y=0:w=96:h=96:color=white@0.85:t=3[blk];` +
               `[bg][blk]overlay=x='${xExpr}':y=124:shortest=1${post}[vout]`;

    const args = [...inputs, '-filter_complex', fc, '-map', '[vout]'];
    if (!noAudio) args.push('-map', '2:a', '-c:a', 'aac', '-b:a', '128k');
    args.push('-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-crf', '18', '-video_track_timescale', '90000', '-movflags', '+faststart', outFile);
    runFF(args);
  }

  function buildTwoPartTitleClip(outFile, seg1Dur, seg2Dur, seg1Freq, titleOpts) {
    const p1 = outFile + '.p1.mp4';
    const p2 = outFile + '.p2.mp4';
    try {
      buildAnimatedClip({ outFile: p1, dur: seg1Dur, blockColor: '#41E2F9', xExpr: `40+464*t/${seg1Dur}`, audioFreq: seg1Freq });
      makeTitleCardClip(p2, seg2Dur, titleOpts);
      concatMp4([p1, p2], outFile, runFF);
    } finally {
      safeUnlinkAll([p1, p2]);
    }
  }

  function makeVfrClip(outFile, seg1Dur, seg2Dur, freezeStart, freezeEnd, audioDur, freq) {
    const s1 = outFile + '.s1.mp4';
    const s2 = outFile + '.s2.mp4';
    const vOnly = outFile + '.v.mp4';
    try {
      buildAnimatedClip({ outFile: s1, dur: seg1Dur, fps: 30, blockColor: '#10B981', xExpr: `40+232*(if(between(t,${freezeStart},${freezeEnd}),${freezeStart},t))/${seg1Dur}`, noAudio: true });
      buildAnimatedClip({ outFile: s2, dur: seg2Dur, fps: 15, blockColor: '#10B981', xExpr: `272+232*t/${seg2Dur}`, noAudio: true });
      concatMp4([s1, s2], vOnly, runFF);
      runFF(['-i', vOnly, ...makeAudio(audioDur, freq), '-c:v', 'copy', '-c:a', 'aac', '-b:a', '128k', '-movflags', '+faststart', outFile]);
    } finally {
      safeUnlinkAll([s1, s2, vOnly]);
    }
  }

  function build60sTrialClip(outFile, { f1, f2, blackGap, titleCardStart, titleCardDur, blockColor, freq }) {
    const p1 = outFile + '.p1.mp4';
    const p2 = outFile + '.p2.mp4';
    const p3 = outFile + '.p3.mp4';
    try {
      const d1 = titleCardStart;
      const d3 = 60 - titleCardStart - titleCardDur;
      const tEff = `if(between(t,${f1[0]},${f1[1]}),${f1[0]},if(between(t,${f2[0]},${f2[1]}),${f2[0]},t))`;
      const xExpr1 = `40+abs(mod(160*(${tEff}),928)-464)`;
      buildAnimatedClip({
        outFile: p1,
        dur: d1,
        blockColor,
        xExpr: xExpr1,
        audioFreq: freq,
        extraPostVf: `drawbox=x=0:y=0:w=640:h=360:color=black:t=fill:enable='between(t,${blackGap[0]},${blackGap[1]})'`
      });
      makeTitleCardClip(p2, titleCardDur, { silent: false, audioFreq: freq, accent: '#F3F0E8' });
      buildAnimatedClip({
        outFile: p3,
        dur: d3,
        blockColor: '#41E2F9',
        xExpr: `40+abs(mod(160*t,928)-464)`,
        audioFreq: freq
      });
      concatMp4([p1, p2, p3], outFile, runFF);
    } finally {
      safeUnlinkAll([p1, p2, p3]);
    }
  }

  log('1/4 Generating dual-variant V01-V06 (12 clips)...');
  buildAnimatedClip({ outFile: path.join(samplesDir, 'V01a_single_freeze.mp4'), dur: 10, blockColor: '#F2549E', xExpr: '40+464*(if(between(t,3.0,5.0),3.0,t))/10', audioFreq: 440 });
  buildAnimatedClip({ outFile: path.join(samplesDir, 'V01b_single_freeze.mp4'), dur: 11, blockColor: '#F2549E', xExpr: '40+464*(if(between(t,5.2,6.8),5.2,t))/11', audioFreq: 466 });

  buildAnimatedClip({ outFile: path.join(samplesDir, 'V02a_double_freeze.mp4'), dur: 12, blockColor: '#7C44F0', xExpr: '40+464*(if(between(t,2.0,3.8),2.0,if(between(t,7.0,9.0),7.0,t)))/12', audioFreq: 494 });
  buildAnimatedClip({ outFile: path.join(samplesDir, 'V02b_double_freeze.mp4'), dur: 14, blockColor: '#7C44F0', xExpr: '40+464*(if(between(t,1.5,3.0),1.5,if(between(t,9.2,11.0),9.2,t)))/14', audioFreq: 523 });

  buildTwoPartTitleClip(path.join(samplesDir, 'V03a_title_card.mp4'), 8, 2, 523, { silent: true });
  buildTwoPartTitleClip(path.join(samplesDir, 'V03b_title_card.mp4'), 6.5, 2.5, 554, { silent: true });

  buildAnimatedClip({ outFile: path.join(samplesDir, 'V04a_black_gap.mp4'), dur: 10, blockColor: '#F59E0B', xExpr: '40+464*t/10', audioFreq: 392, extraPostVf: `drawbox=x=0:y=0:w=640:h=360:color=black:t=fill:enable='between(t,4.2,4.8)'` });
  buildAnimatedClip({ outFile: path.join(samplesDir, 'V04b_black_gap.mp4'), dur: 11, blockColor: '#F59E0B', xExpr: '40+464*t/11', audioFreq: 415, extraPostVf: `drawbox=x=0:y=0:w=640:h=360:color=black:t=fill:enable='between(t,6.4,7.1)'` });

  makeVfrClip(path.join(samplesDir, 'V05a_vfr_long_audio.mp4'), 4, 4, 2.5, 4.0, 10.5, 349);
  makeVfrClip(path.join(samplesDir, 'V05b_vfr_long_audio.mp4'), 5, 4, 1.8, 3.2, 11.2, 370);

  function makePanClip(outFile, dur, speedPx, freq) {
    runFF([
      '-f', 'lavfi', '-i', `color=c=#1A1D24:s=960x360:d=${dur}:r=30`,
      ...makeAudio(dur, freq),
      '-vf', `drawgrid=w=48:h=48:t=2:c=#41E2F9@0.28,drawbox=x=160:y=90:w=120:h=180:color=#334155:t=fill,drawbox=x=380:y=110:w=160:h=140:color=#475569:t=fill,drawbox=x=640:y=80:w=130:h=200:color=#334155:t=fill,crop=640:360:x='min(320,${speedPx}*t)':y=0`,
      '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-crf', '18', '-c:a', 'aac', '-b:a', '128k', '-movflags', '+faststart', outFile
    ]);
  }
  makePanClip(path.join(samplesDir, 'V06a_smooth_pan.mp4'), 10, 24, 330);
  makePanClip(path.join(samplesDir, 'V06b_smooth_pan.mp4'), 12, 18, 311);

  log('2/4 Generating robustness edge cases (Chinese/space path, no-audio, 1.5s short)...');
  const cnDir = path.join(samplesDir, '中文 目录 空格');
  fs.mkdirSync(cnDir, { recursive: true });
  const cnClip = path.join(cnDir, '测试 样片（中文 空格）.mp4');
  buildAnimatedClip({ outFile: cnClip, dur: 8, blockColor: '#EC4899', xExpr: '40+464*(if(between(t,2.0,3.6),2.0,t))/8', audioFreq: 440 });
  buildAnimatedClip({ outFile: path.join(samplesDir, 'E02_no_audio_freeze.mp4'), dur: 8, blockColor: '#38BDF8', xExpr: '40+464*(if(between(t,2.0,3.5),2.0,t))/8', noAudio: true });
  buildAnimatedClip({ outFile: path.join(samplesDir, 'E03_short_1.5s.mp4'), dur: 1.5, blockColor: '#A855F7', xExpr: '40+464*(if(between(t,0.4,1.1),0.4,t))/1.5', audioFreq: 523 });

  log('3/4 Generating 4 real-world boundary probes (B01-B04)...');
  buildTwoPartTitleClip(path.join(samplesDir, 'B01_bgm_title_card.mp4'), 7, 3, 440, { silent: false, audioFreq: 440, accent: '#F3F0E8' });

  buildAnimatedClip({
    outFile: path.join(samplesDir, 'B02_noisy_freeze_probe.mp4'),
    dur: 10,
    blockColor: '#F2549E',
    xExpr: '40+464*(if(between(t,3.0,5.5),3.0,t))/10',
    audioFreq: 440,
    extraPostVf: 'noise=alls=8:allf=t'
  });

  buildAnimatedClip({
    outFile: path.join(samplesDir, 'B03_dark_scene_control.mp4'),
    dur: 10,
    bgHex: '#151923',
    blockColor: '#2B3548',
    xExpr: '40+464*t/10',
    audioFreq: 330
  });

  buildAnimatedClip({
    outFile: path.join(samplesDir, 'B04_low_fps_5fps_anim.mp4'),
    dur: 8,
    fps: 5,
    blockColor: '#F59E0B',
    xExpr: '40+464*t/8',
    audioFreq: 392
  });

  log('4/4 Generating 2 equal-difficulty 60s A/B blind trial videos (Set X & Set Y)...');
  build60sTrialClip(path.join(abMediaDir, 'clip_x.mp4'), {
    f1: [9.0, 11.2],
    f2: [31.5, 33.8],
    blackGap: [21.0, 21.6],
    titleCardStart: 44.0,
    titleCardDur: 3.0,
    blockColor: '#F2549E',
    freq: 440
  });

  build60sTrialClip(path.join(abMediaDir, 'clip_y.mp4'), {
    f1: [12.5, 14.7],
    f2: [38.0, 40.3],
    blackGap: [26.4, 27.0],
    titleCardStart: 48.0,
    titleCardDur: 3.0,
    blockColor: '#7C44F0',
    freq: 494
  });

  const manifest = {
    generatedAt: new Date().toISOString(),
    toleranceSec: 0.3,
    dualBenchmark: [
      { id: 'V01a', file: 'V01a_single_freeze.mp4', desc: '单次冻结 A（3.0–5.0s，有声）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 3.0, end: 5.0, audioActive: true }] },
      { id: 'V01b', file: 'V01b_single_freeze.mp4', desc: '单次冻结 B（5.2–6.8s，有声）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 5.2, end: 6.8, audioActive: true }] },
      { id: 'V02a', file: 'V02a_double_freeze.mp4', desc: '两次冻结 A（2.0–3.8s、7.0–9.0s）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 2.0, end: 3.8, audioActive: true }, { type: 'freeze', start: 7.0, end: 9.0, audioActive: true }] },
      { id: 'V02b', file: 'V02b_double_freeze.mp4', desc: '两次冻结 B（1.5–3.0s、9.2–11.0s）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 1.5, end: 3.0, audioActive: true }, { type: 'freeze', start: 9.2, end: 11.0, audioActive: true }] },
      { id: 'V03a', file: 'V03a_title_card.mp4', desc: '片尾静音字幕卡 A（8.0–10.0s）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 8.0, end: 10.0, audioActive: false }] },
      { id: 'V03b', file: 'V03b_title_card.mp4', desc: '片尾静音字幕卡 B（6.5–9.0s）', expectVfr: false, expectMismatch: false, expected: [{ type: 'freeze', start: 6.5, end: 9.0, audioActive: false }] },
      { id: 'V04a', file: 'V04a_black_gap.mp4', desc: '短黑场 A（4.2–4.8s，有声）', expectVfr: false, expectMismatch: false, expected: [{ type: 'black', start: 4.2, end: 4.8, audioActive: true }] },
      { id: 'V04b', file: 'V04b_black_gap.mp4', desc: '短黑场 B（6.4–7.1s，有声）', expectVfr: false, expectMismatch: false, expected: [{ type: 'black', start: 6.4, end: 7.1, audioActive: true }] },
      { id: 'V05a', file: 'V05a_vfr_long_audio.mp4', desc: 'VFR + 长音轨 A（2.5–4.0s 冻结，设计音长 +2.5s）', expectVfr: true, expectMismatch: true, expected: [{ type: 'freeze', start: 2.5, end: 4.0, audioActive: true }] },
      { id: 'V05b', file: 'V05b_vfr_long_audio.mp4', desc: 'VFR + 长音轨 B（1.8–3.2s 冻结，设计音长 +2.2s）', expectVfr: true, expectMismatch: true, expected: [{ type: 'freeze', start: 1.8, end: 3.2, audioActive: true }] },
      { id: 'V06a', file: 'V06a_smooth_pan.mp4', desc: '匀速缓慢平移对照 A（0 异常）', expectVfr: false, expectMismatch: false, expected: [] },
      { id: 'V06b', file: 'V06b_smooth_pan.mp4', desc: '匀速缓慢平移对照 B（0 异常）', expectVfr: false, expectMismatch: false, expected: [] }
    ],
    edgeCases: [
      { id: 'E01', file: '中文 目录 空格/测试 样片（中文 空格）.mp4', desc: '中文+空格+全角括号目录与文件名', expected: [{ type: 'freeze', start: 2.0, end: 3.6, audioActive: true }] },
      { id: 'E02', file: 'E02_no_audio_freeze.mp4', desc: '无音轨视频冻结（2.0–3.5s）', expected: [{ type: 'freeze', start: 2.0, end: 3.5, audioActive: null }] },
      { id: 'E03', file: 'E03_short_1.5s.mp4', desc: '1.5s 极短片冻结（0.4–1.1s）', expected: [{ type: 'freeze', start: 0.4, end: 1.1, audioActive: true }] }
    ],
    boundaryProbes: [
      { id: 'B01', file: 'B01_bgm_title_card.mp4', desc: '带持续 BGM 的片尾刻意字幕卡（7.0–10.0s）' },
      { id: 'B02', file: 'B02_noisy_freeze_probe.mp4', desc: '带 AI 级细微像素噪点的冻结（3.0–5.5s，探噪声阈值边界）' },
      { id: 'B03', file: 'B03_dark_scene_control.mp4', desc: '暗色夜景移动画面（探 blackdetect 暗场防误报）' },
      { id: 'B04', file: 'B04_low_fps_5fps_anim.mp4', desc: '5fps 低帧率步进动画（探 0.2s 换帧防误报）' }
    ],
    abBlindTrial: {
      clipX: {
        file: 'media/clip_x.mp4',
        answers: [
          { type: 'freeze', start: 9.0, end: 11.2, verdict: 'rework', note: '意外冻结 #1' },
          { type: 'black', start: 21.0, end: 21.6, verdict: 'rework', note: '0.6s 意外黑场' },
          { type: 'freeze', start: 31.5, end: 33.8, verdict: 'rework', note: '意外冻结 #2' },
          { type: 'freeze', start: 44.0, end: 47.0, verdict: 'intentional', note: '带 BGM 的刻意字幕卡（应保留）' }
        ]
      },
      clipY: {
        file: 'media/clip_y.mp4',
        answers: [
          { type: 'freeze', start: 12.5, end: 14.7, verdict: 'rework', note: '意外冻结 #1' },
          { type: 'black', start: 26.4, end: 27.0, verdict: 'rework', note: '0.6s 意外黑场' },
          { type: 'freeze', start: 38.0, end: 40.3, verdict: 'rework', note: '意外冻结 #2' },
          { type: 'freeze', start: 48.0, end: 51.0, verdict: 'intentional', note: '带 BGM 的刻意字幕卡（应保留）' }
        ]
      }
    }
  };

  fs.writeFileSync(path.join(samplesDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8');
  fs.writeFileSync(path.join(abDir, 'answer-key.json'), JSON.stringify(manifest.abBlindTrial, null, 2), 'utf8');
  log('All synthetic validation media generated cleanly!');
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  try {
    generateAllSamples(parseArgs(process.argv.slice(2)));
  } catch (err) {
    const code = (err && typeof err.code === 'string' && err.code) ? err.code : 'GEN_FAILED';
    console.error(`[GenerateSamples ${code}] Failed to generate validation samples (local path and stack suppressed).`);
    process.exit(2);
  }
}
