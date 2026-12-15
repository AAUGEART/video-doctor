# Video Doctor (`v0.3.3`)

> **Zero-dependency local video freeze & black-gap review helper for creators.**  
> 面向独立创作者的本地视频“卡顿/静止帧/黑场”复核助手：纯 Node.js + FFmpeg 原始灰度流，零第三方 npm 依赖，全程离线运行。

Video Doctor scans local video files with an **orientation-adaptive 576-tile local motion & texture detector**, extracts **before / during / after** 3-frame thumbnails plus segment audio loudness cues, and builds a **single-file offline HTML review report** so you can tell accidental freezes apart from intentional title cards or pause holds in seconds.

---

## Core Highlights · 核心特性

1. **Orientation-Adaptive 576-Tile Local Motion + Intra-Tile Texture (`D_texture`)**
   - Automatically maps landscape (`160×90` → `32×18`), portrait (`90×160` → `18×32`, rotation-aware), and square (`120×120` → `24×24`) footage into 576 uniform `5×5` square tiles.
   - Detects motion whenever **any single tile** changes consistently—eliminating full-clip false freezes common to global FFmpeg `freezedetect` on screen recordings (cursor/popups) and typing animations.
   - Combines tile-mean difference (`--tile-diff 2.5`) with intra-tile structural MAD (`D_texture`) and bounded 1-frame weak-glitch confirmation, staying resilient against noisy AI-generated footage while refusing to swallow periodic motion.
2. **Constant-Memory Streaming Pipeline (`O(1)` RAM)**
   - Streams raw full-range gray frames from FFmpeg via `spawn` (no shell) into a fixed `14,400`-byte frame buffer with `for await` backpressure, 64 KiB bounded `stderr`, full-frame first-frame/stall/total timeouts, `AbortSignal` cancellation across probe & decode, strict `attached_pic` cover-art exclusion, and tail coverage verification.
   - Tested on a 60-minute 4K (`3840×2160`) clip (`741.6 MiB` raw gray stream): ~12s end-to-end with ~72 MiB peak RSS.
3. **Human-First Offline HTML Review Report**
   - Shows timeline markers, event position badges (`opening` / `middle` / `ending` / `whole_clip`), 3-frame evidence cards with honest boundary labels (no fake "before" frame at clip start, no fake "after" frame at EOF or truncated stream ends), segment audio cues, local browser playback jump-to-timestamp (zero upload), and structured JSON review export.
4. **Privacy-First by Default**
   - Output HTML/JSON/TXT and CLI logs default to anonymized clip IDs (`clip-<hash>`), strip container/EXIF metadata from extracted thumbnails (`-map_metadata -1`), block unsafe relative paths / drive paths / embedded secrets, and protect against overwriting the input video or NTFS alternate data streams.
   - Includes a self-contained static privacy & secret guard (`tools/privacy-guard.mjs`) you can run before committing or sharing reports.

---

## Requirements · 运行前提

- **Node.js `>= 20`**
- **FFmpeg** & **FFprobe** available in your system `PATH`
- Zero npm packages required (`npm install` is not needed)

---

## Quick Start · 快速上手

```bash
node video-doctor.mjs input.mp4 --out report.html --baseline baseline.txt --json result.json
```

### Common CLI Options · 常用参数

| Option | Default | Description |
|---|---:|---|
| `--out <file.html>` | — | Write single-file interactive HTML review report |
| `--baseline <file.txt>` | — | Write plain-text timestamp summary |
| `--json <file.json>` | — | Write structured `video-doctor-analysis-v3` JSON |
| `--tile-diff <0..255>` | `2.5` | Tile luma delta threshold (higher = easier to mark static) |
| `--freeze-dur <sec>` | `0.5` | Minimum static candidate duration `(0, 3600]` |
| `--black-dur <sec>` | `0.3` | Minimum black-gap duration `(0, 3600]` |
| `--black-pix-th <0..1>` | `0.06` | Full-range dark pixel threshold (`0.06` → luma `<= 15`) |
| `--label <id>` | `clip-<hash>` | Safe custom display ID (paths & secrets rejected) |
| `--keep-filename` | `false` | Keep original basename for local-only use (still auto-anonymizes sensitive names) |
| `--video-src <rel-path>` | — | Clean relative path to preview local source video inside the HTML report |
| `--engine tile\|legacy` | `tile` | Use default `tile` engine or legacy FFmpeg `freezedetect` (`--engine legacy --noise -50dB`) |

---

## Running Tests & Reproducing the Synthetic Benchmark · 测试与复现

```bash
# 1. Tile engine unit & streaming tests (T01–T08, zero external files needed)
npm test

# 2. Generate the full synthetic dataset (12 dual-variant clips + 3 edge cases + 4 probes + 60s A/B blind kit)
npm run samples

# 3. Run the full synthetic benchmark (12/12 + mandatory B02 high-noise gate + A/B kit builder)
npm run benchmark

# 4. Run the security, privacy, boundary & A/B evaluator test suite
node test-adversarial.mjs --samples-dir ./clean-run/samples --reports-dir ./clean-run/reports --guard-path ./tools/privacy-guard.mjs

# 5. Run the static privacy & secret guard across the repository
npm run guard
```

---

## Privacy & Security Notes · 隐私与安全说明

1. **Anonymized defaults**: Reports use `clip-<hash>` by default and never write local absolute paths, OS usernames, or sensitive original filenames into HTML/JSON/TXT or CLI errors.
2. **Thumbnail metadata stripping**: Frame extraction passes `-map_metadata -1` to clear source container/EXIF/GPS/XMP tags (standard JPEG/Lavc headers remain). **Note: visible video frames and audio content themselves may still contain private information—always review before sharing reports publicly.**
3. **Bundled privacy guard (`tools/privacy-guard.mjs`)**: Strictly validates UTF-8 and BOM UTF-16 encodings, scans raw text, decoded JSON values (arbitrary depth + `\uXXXX` escapes), and filenames/directory names, anonymizes sensitive segments without retaining suffixes, and fails closed (`INCOMPLETE`, exit code `2`) on undecodable files, unknown binaries, symlinks, or oversized files.

---

## Known Limitations · 已知局限

- Pure iso-luminant hue-only shifts (luma nearly unchanged), single-pixel 4K cursor blinks, ultra-slow sub-threshold gradients, sub-67ms transient flashes, or frozen frames overlaid with constantly ticking watermarks/timecodes are not guaranteed to be caught or separated.
- **Static, audio-active, and rework are three separate decisions**: intentional static slides or title cards are reported honestly as static candidates with 3-frame & audio cues so the creator can decide in one click.

---

## License

[MIT](./LICENSE) © 2026 AAUGEART
