# Retired call-video implementation comments

The native camera implementation replaced the FFmpeg call-video path. These comments record the retired implementation.

```rust
/// Valid libx264-encoded H.264 Constrained Baseline (320x240, 15 fps) SPS/PPS/IDR/P-slice NAL units
/// Concatenate NAL units (no start code) into one Annex-B access unit.
/// Choose the active capture camera device, falling back to the first non-failed enumerated camera
/// when `selected` is empty or refers to a disconnected device.
/// Spawn a background webcam capture thread via `ffmpeg -f dshow` (on Windows) that encodes live 320x240 15fps
/// Constrained Baseline H.264 access units for RTP transmission AND decodes a local PIP preview for the call window.
// Optional local preview decoder (`ffmpeg` H.264 -> 240x180 RGBA)
/// Normalize an H.264 Annex-B Access Unit so that:
/// 1) Both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes are parsed.
/// 2) AUD (`nal_type == 9`) and SEI (`nal_type == 6`) NAL units are stripped.
/// 3) Every remaining NAL unit (`SPS=7`, `PPS=8`, `IDR=5`, `Slice=1`) is prefixed with a 4-byte `00 00 00 01` start code.
/// Choose the outbound H.264 access unit for one 66ms video TX tick.
/// Returns `None` whenever `cam_enabled` is false so disabled cameras do not emit placeholder video.
// Drain latest live webcam access unit if available (or read shared webcam stream for extra legs)
/// Access Unit Delimiter NAL (`primary_pic_type=7`), written before every access unit sent to ffmpeg.
/// Trim black letterbox/pillarbox borders added by `ffmpeg pad` so the returned RGBA buffer
/// has the exact aspect ratio of the active video content with zero black bars.
```
