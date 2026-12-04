//! Phase 2 VoIP media: Opus encode/decode + RTP over UDP.
//!
//! v1: captures mic, encodes Opus, sends RTP to `rtp_addr`; receives RTP,
//! decodes Opus, plays to speaker. Simple blocking loop with 20 ms frames.
//! No jitter buffer / resampling / echo cancellation yet.

use anyhow::Result;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use opus::{Channels as OpusChannels, Decoder, Encoder};
use std::collections::VecDeque;
use std::net::UdpSocket;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SAMPLE_RATE: u32 = 16000;
const FRAME_SAMPLES: usize = 320; // 20 ms @ 16 kHz

static SELECTED_MIC_DEVICE: Mutex<String> = Mutex::new(String::new());
static SELECTED_CAMERA_DEVICE: Mutex<String> = Mutex::new(String::new());
static CACHED_DEVICES: Mutex<Option<(Vec<String>, Vec<String>)>> = Mutex::new(None);
static CACHED_CAMERA_DEVICES: Mutex<Option<Vec<ctdozlite_native_video_capture::CameraDevice>>> = Mutex::new(None);
static CAMERA_DISCOVERY_COMPLETE: AtomicBool = AtomicBool::new(false);
static DEVICES_SCANNING: AtomicBool = AtomicBool::new(false);
static MIC_GAIN_PERCENT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(100);
static MIC_LEVEL_PERMILLE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static REMOTE_AUDIO_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Set real-time microphone input gain (`0..=200` percent, `100` = unity gain).
pub fn set_mic_gain_percent(pct: u32) {
    MIC_GAIN_PERCENT.store(pct.min(200), Ordering::Relaxed);
}

/// Get current microphone input gain (`0..=200` percent).
pub fn mic_gain_percent() -> u32 {
    MIC_GAIN_PERCENT.load(Ordering::Relaxed)
}

/// Get instantaneous microphone peak level (`0..=1000` permille) for the live Call UI meter.
pub fn mic_level_permille() -> u32 {
    MIC_LEVEL_PERMILLE.load(Ordering::Relaxed)
}
/// Đặt mức mic tức thời từ peak tuyến tính (`0.0..=1.0`) — dùng cho meter khi thu voice.
pub fn set_mic_level_from_peak(peak: f32) {
    MIC_LEVEL_PERMILLE.store((peak.clamp(0.0, 1.0) * 1000.0) as u32, Ordering::Relaxed);
}


/// Whether remote peer audio is currently above the speaking threshold.
pub fn is_remote_speaking() -> bool {
    REMOTE_AUDIO_ACTIVE.load(Ordering::Relaxed)
}

/// Filter out infrared/Windows Hello depth cameras and virtual audio monitor loopbacks.
pub fn is_ignored_virtual_or_ir_device(name: &str) -> bool {
    let low = name.trim().to_lowercase();
    low.contains("ir camera")
        || low.contains("infrared")
        || low.contains("windows hello")
        || low.contains("depth camera")
        || low.starts_with("monitor of ")
}
pub fn set_selected_mic_device(name: &str) {
    if let Ok(mut g) = SELECTED_MIC_DEVICE.lock() {
        *g = name.trim().to_string();
    }
}

pub fn set_selected_camera_device(name: &str) {
    if let Ok(mut g) = SELECTED_CAMERA_DEVICE.lock() {
        *g = name.trim().to_string();
    }
}

pub fn selected_mic_device() -> String {
    SELECTED_MIC_DEVICE
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn selected_camera_device() -> String {
    SELECTED_CAMERA_DEVICE
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

static VERIFIED_FFMPEG_EXE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

#[cfg(target_os = "windows")]
const FFMPEG_BIN_NAME: &str = "ffmpeg.exe";
#[cfg(not(target_os = "windows"))]
const FFMPEG_BIN_NAME: &str = "ffmpeg";

fn is_usable_ffmpeg_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return false;
        }
    }
    true
}

fn scan_winget_gyan_ffmpeg(local_app_data: &std::path::Path) -> Option<std::path::PathBuf> {
    let pkgs = local_app_data.join("Microsoft").join("WinGet").join("Packages");
    let entries = std::fs::read_dir(&pkgs).ok()?;
    for entry in entries.take(64).flatten() {
        let name = entry.file_name();
        let name_lossy = name.to_string_lossy();
        if !name_lossy.to_ascii_lowercase().starts_with("gyan.ffmpeg") {
            continue;
        }
        let pkg_dir = entry.path();
        let direct = pkg_dir.join("bin").join("ffmpeg.exe");
        if is_usable_ffmpeg_file(&direct) {
            return Some(direct);
        }
        if let Ok(sub_entries) = std::fs::read_dir(&pkg_dir) {
            for sub in sub_entries.take(16).flatten() {
                let candidate = sub.path().join("bin").join("ffmpeg.exe");
                if is_usable_ffmpeg_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn resolve_ffmpeg_exe_with(
    env_overrides: &[Option<std::ffi::OsString>],
    exe_dir: Option<&std::path::Path>,
    path_env: Option<&std::ffi::OsStr>,
    win_userprofile: Option<&std::path::Path>,
    win_localappdata: Option<&std::path::Path>,
    win_programdata: Option<&std::path::Path>,
    win_programfiles: Option<&std::path::Path>,
    win_programfiles_x86: Option<&std::path::Path>,
    include_system_fallbacks: bool,
) -> Option<std::path::PathBuf> {
    for raw_opt in env_overrides {
        if let Some(raw) = raw_opt {
            let trimmed = raw.to_string_lossy().trim().trim_matches('"').to_string();
            if !trimmed.is_empty() {
                let p = std::path::PathBuf::from(trimmed);
                if is_usable_ffmpeg_file(&p) {
                    return Some(p);
                }
            }
        }
    }

    if let Some(dir) = exe_dir {
        for cand in [dir.join(FFMPEG_BIN_NAME), dir.join("bin").join(FFMPEG_BIN_NAME)] {
            if is_usable_ffmpeg_file(&cand) {
                return Some(cand);
            }
        }
    }

    if let Some(pv) = path_env {
        for dir in std::env::split_paths(pv) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(FFMPEG_BIN_NAME);
            if is_usable_ffmpeg_file(&cand) {
                return Some(cand);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(up) = win_userprofile {
            for cand in [
                up.join("scoop").join("apps").join("ffmpeg").join("current").join("bin").join("ffmpeg.exe"),
                up.join("scoop").join("shims").join("ffmpeg.exe"),
            ] {
                if is_usable_ffmpeg_file(&cand) {
                    return Some(cand);
                }
            }
        }
        if let Some(la) = win_localappdata {
            let link = la.join("Microsoft").join("WinGet").join("Links").join("ffmpeg.exe");
            if is_usable_ffmpeg_file(&link) {
                return Some(link);
            }
            if let Some(found) = scan_winget_gyan_ffmpeg(la) {
                return Some(found);
            }
        }
        if let Some(pd) = win_programdata {
            let choco = pd.join("chocolatey").join("bin").join("ffmpeg.exe");
            if is_usable_ffmpeg_file(&choco) {
                return Some(choco);
            }
        }
        if let Some(pf) = win_programfiles {
            let cand = pf.join("ffmpeg").join("bin").join("ffmpeg.exe");
            if is_usable_ffmpeg_file(&cand) {
                return Some(cand);
            }
        }
        if let Some(pf86) = win_programfiles_x86 {
            let cand = pf86.join("ffmpeg").join("bin").join("ffmpeg.exe");
            if is_usable_ffmpeg_file(&cand) {
                return Some(cand);
            }
        }
        if include_system_fallbacks {
            let root_cand = std::path::Path::new(r"C:\ffmpeg\bin\ffmpeg.exe");
            if is_usable_ffmpeg_file(root_cand) {
                return Some(root_cand.to_path_buf());
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (
            win_userprofile,
            win_localappdata,
            win_programdata,
            win_programfiles,
            win_programfiles_x86,
        );
        if include_system_fallbacks {
            for cand in [
                "/opt/homebrew/bin/ffmpeg",
                "/usr/local/bin/ffmpeg",
                "/usr/bin/ffmpeg",
            ] {
                let p = std::path::Path::new(cand);
                if is_usable_ffmpeg_file(p) {
                    return Some(p.to_path_buf());
                }
            }
        }
    }

    None
}

/// Resolve the `ffmpeg` executable path from env overrides, sibling binaries, `PATH`, and OS fallbacks.
pub fn resolve_ffmpeg_exe() -> Option<std::path::PathBuf> {
    let env_overrides = [
        std::env::var_os("FFMPEG_PATH"),
        std::env::var_os("CTDOZLITE_FFMPEG"),
    ];
    let current_exe = std::env::current_exe().ok();
    let exe_dir = current_exe.as_deref().and_then(|p| p.parent());
    let path_env = std::env::var_os("PATH");
    let win_userprofile = std::env::var_os("USERPROFILE").map(std::path::PathBuf::from);
    let win_localappdata = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
    let win_programdata = std::env::var_os("ProgramData").map(std::path::PathBuf::from);
    let win_programfiles = std::env::var_os("ProgramFiles").map(std::path::PathBuf::from);
    let win_programfiles_x86 = std::env::var_os("ProgramFiles(x86)").map(std::path::PathBuf::from);
    resolve_ffmpeg_exe_with(
        &env_overrides,
        exe_dir,
        path_env.as_deref(),
        win_userprofile.as_deref(),
        win_localappdata.as_deref(),
        win_programdata.as_deref(),
        win_programfiles.as_deref(),
        win_programfiles_x86.as_deref(),
        true,
    )
}

/// Build a `Command` targeting the resolved `ffmpeg` binary (suppressing console flash on Windows).
pub fn ffmpeg_command() -> std::process::Command {
    let mut cmd = match resolve_ffmpeg_exe() {
        Some(path) => std::process::Command::new(path),
        None => std::process::Command::new("ffmpeg"),
    };
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// Check whether `ffmpeg` is available and passes `-version` (caches only verified path, never poisons missing).
pub fn is_ffmpeg_available() -> bool {
    let Some(exe) = resolve_ffmpeg_exe() else {
        return false;
    };
    if let Ok(g) = VERIFIED_FFMPEG_EXE.lock() {
        if g.as_ref() == Some(&exe) {
            return true;
        }
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("-version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    if ok {
        if let Ok(mut g) = VERIFIED_FFMPEG_EXE.lock() {
            *g = Some(exe);
        }
    }
    ok
}
fn probe_media_devices_sync() -> (Vec<String>, Vec<String>) {
    let mut mics = Vec::new();
    let host = cpal::default_host();
    if let Ok(devs) = host.input_devices() {
        for d in devs {
            if let Ok(name) = d.name() {
                let trimmed = name.trim().to_string();
                if !trimmed.is_empty()
                    && !is_ignored_virtual_or_ir_device(&trimmed)
                    && !mics.contains(&trimmed)
                {
                    mics.push(trimmed);
                }
            }
        }
    }
    let cameras = match ctdozlite_native_video_capture::list_devices() {
        Ok(cameras) => {
            if let Ok(mut cached) = CACHED_CAMERA_DEVICES.lock() {
                *cached = Some(cameras.clone());
            }
            cameras
        }
        Err(error) => {
            crate::logger::log_error("media::camera_discovery", &error.to_string());
            CACHED_CAMERA_DEVICES.lock().ok().and_then(|devices| devices.clone()).unwrap_or_default()
        }
    };
    let cams = cameras.iter().map(|device| format!("{} [{}]", device.label, device.id)).collect();
    CAMERA_DISCOVERY_COMPLETE.store(true, Ordering::Release);
    (mics, cams)
}

/// Snapshot native camera IDs and labels for opening a capture session.
pub(crate) fn cached_camera_devices() -> Vec<ctdozlite_native_video_capture::CameraDevice> {
    CACHED_CAMERA_DEVICES.lock().ok().and_then(|devices| devices.clone()).unwrap_or_default()
}

/// Whether the initial native camera discovery has completed.
pub(crate) fn camera_discovery_complete() -> bool {
    CAMERA_DISCOVERY_COMPLETE.load(Ordering::Acquire)
}
/// Return cached `(mic_devices, camera_devices)` or enumerate once (with `refresh=true` to rescan).
pub fn list_media_devices(refresh: bool) -> (Vec<String>, Vec<String>) {
    if !refresh {
        if let Ok(g) = CACHED_DEVICES.lock() {
            if let Some(ref cached) = *g {
                return cached.clone();
            }
        }
    }
    let pair = probe_media_devices_sync();
    if let Ok(mut g) = CACHED_DEVICES.lock() {
        *g = Some(pair.clone());
    }
    pair
}

/// Return cached `(mics, cams, is_scanning)` immediately without blocking the UI thread.
/// Spawns a background scan on cold cache or when `refresh` is true.
pub fn list_media_devices_nonblocking(refresh: bool) -> (Vec<String>, Vec<String>, bool) {
    let cached = CACHED_DEVICES
        .lock()
        .ok()
        .and_then(|g| g.clone());
    if !refresh {
        if let Some(pair) = cached {
            return (pair.0, pair.1, DEVICES_SCANNING.load(Ordering::Acquire));
        }
    }
    let (mics, cams) = cached.unwrap_or_default();
    if DEVICES_SCANNING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        let spawned = std::thread::Builder::new()
            .name("media-device-scan".into())
            .spawn(|| {
                struct ScanResetGuard;
                impl Drop for ScanResetGuard {
                    fn drop(&mut self) {
                        DEVICES_SCANNING.store(false, Ordering::SeqCst);
                    }
                }
                let _guard = ScanResetGuard;
                let pair = probe_media_devices_sync();
                if let Ok(mut g) = CACHED_DEVICES.lock() {
                    *g = Some(pair);
                }
            });
        if spawned.is_err() {
            DEVICES_SCANNING.store(false, Ordering::SeqCst);
        }
    }
    (mics, cams, DEVICES_SCANNING.load(Ordering::Acquire))
}

pub struct MediaHandle {
    stop: Arc<AtomicBool>,
    mic_muted: Arc<AtomicBool>,
    video_session: Arc<crate::native_video_session::VideoSession>,
    threads: Vec<JoinHandle<()>>,
}
impl MediaHandle {
    pub fn start(rtp_addr: String, local_port: u16) -> Result<Self> {
        Self::start_with_sockets(
            rtp_addr,
            String::new(),
            0,
            0,
            true,
            0,
            None,
            None,
            local_port,
            false,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_sockets(
        rtp_addr: String,
        rtcp_addr: String,
        from_uid_u32: u32,
        partner_uid_u32: u32,
        is_caller: bool,
        relay_token: u32,
        udp_rtp_sock: Option<Arc<tokio::net::UdpSocket>>,
        udp_rtcp_sock: Option<Arc<tokio::net::UdpSocket>>,
        local_port: u16,
        is_video: bool,
        gui_tx: Option<crate::gui::GuiTx>,
        egui_ctx: Option<eframe::egui::Context>,
    ) -> Result<Self> {
        Self::start_with_sockets_camera(rtp_addr, rtcp_addr, from_uid_u32, partner_uid_u32, is_caller, relay_token, udp_rtp_sock, udp_rtcp_sock, local_port, is_video, is_video, gui_tx, egui_ctx)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_with_sockets_camera(
        rtp_addr: String,
        rtcp_addr: String,
        from_uid_u32: u32,
        partner_uid_u32: u32,
        is_caller: bool,
        relay_token: u32,
        udp_rtp_sock: Option<Arc<tokio::net::UdpSocket>>,
        udp_rtcp_sock: Option<Arc<tokio::net::UdpSocket>>,
        local_port: u16,
        is_video: bool,
        initial_camera_enabled: bool,
        gui_tx: Option<crate::gui::GuiTx>,
        egui_ctx: Option<eframe::egui::Context>,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let mic_muted = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        let slot_idx = if udp_rtp_sock.is_some() {
            local_port
        } else {
            0
        };
        let video_session = crate::native_video_session::VideoSession::acquire(
            gui_tx.clone(),
            slot_idx == 0,
            initial_camera_enabled,
        );
        let cam_enabled = video_session.camera_enabled();
        let fallback_sock = if udp_rtp_sock.is_none() {
            let s = UdpSocket::bind(format!("0.0.0.0:{local_port}"))?;
            let _ = s.set_read_timeout(Some(Duration::from_millis(10)));
            Some(Arc::new(s))
        } else {
            None
        };

        let stop_t = stop.clone();
        let mute_t = mic_muted.clone();
        let cam_t = cam_enabled.clone();
        let video_t = video_session.clone();
        let t = thread::spawn(move || {
            run_media_loop(
                stop_t,
                mute_t,
                cam_t,
                udp_rtp_sock,
                udp_rtcp_sock,
                fallback_sock,
                rtp_addr,
                rtcp_addr,
                from_uid_u32,
                partner_uid_u32,
                is_caller,
                relay_token,
                slot_idx,
                is_video,
                gui_tx,
                egui_ctx,
                video_t,
            );
        });
        threads.push(t);

        Ok(Self {
            stop,
            mic_muted,
            video_session,
            threads,
        })
    }

    pub fn set_mic_muted(&self, muted: bool) {
        self.mic_muted.store(muted, Ordering::Relaxed);
    }

    pub fn set_cam_enabled(&self, enabled: bool) {
        self.video_session.set_camera_enabled(enabled);
    }

    pub(crate) fn camera_enabled(&self) -> bool {
        self.video_session.camera_enabled().load(Ordering::Acquire)
    }
}

impl Drop for MediaHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Unwrap a Zalo UDP relay packet (`0x00893524..0x008936D1` in `ZaloCall.exe`) into its inner RTP slice.
pub fn unwrap_zalo_relay_rtp(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < 12 {
        return None;
    }
    let inner = match pkt[0] {
        // 1-byte relay media header (`0x04` = incoming audio RTP, `0x07` = P2P RTP, `0x0E` = incoming video RTP)
        0x04 | 0x07 | 0x0E => pkt.get(1..)?,
        // 5-byte relay media header (`0x03` / `0x05` / `0x0D` / `0x0F` + `token: u32 LE`)
        0x03 | 0x05 | 0x0D | 0x0F => pkt.get(5..)?,
        // 9-byte `0x7F` relay media header (`0x7F, 0x00, role, call_id: u32 LE, cmd: u16 LE`)
        0x7F if pkt.len() > 9 => {
            let cmd = u16::from_le_bytes([pkt[7], pkt[8]]);
            if (6..=10).contains(&cmd) {
                pkt.get(9..)?
            } else {
                return None;
            }
        }
        // 25-byte `0x02` relay media header (`cmd == 0x0032` at `0x008937C8`)
        0x02 if pkt.len() > 25 && u16::from_le_bytes([pkt[18], pkt[19]]) == 0x0032 => {
            pkt.get(25..)?
        }
        // Standard raw RTP v2 (`V=2` in top 2 bits)
        b if (b & 0xC0) == 0x80 => pkt,
        _ => return None,
    };
    if inner.len() >= 12 && (inner[0] & 0xC0) == 0x80 {
        Some(inner)
    } else {
        None
    }
}

/// Inbox for datagrams received on the RTCP socket. The ZRTP keepalive task in `call.rs` is the
/// permanent reader of that socket; it forwards everything that is not a ZRTP init reply here so
/// `run_media_loop` never competes with it for datagrams. Single active call assumed.
static RTCP_INBOX: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());
const RTCP_INBOX_MAX: usize = 512;

/// Queue a raw (still relay-framed) datagram read from the RTCP socket. Bounded; oldest is dropped.
pub fn push_rtcp_inbox(pkt: &[u8]) {
    if let Ok(mut q) = RTCP_INBOX.lock() {
        if q.len() >= RTCP_INBOX_MAX {
            q.pop_front();
        }
        q.push_back(pkt.to_vec());
    }
}

fn drain_rtcp_inbox() -> Vec<Vec<u8>> {
    RTCP_INBOX
        .lock()
        .map(|mut q| q.drain(..).collect())
        .unwrap_or_default()
}

fn clear_rtcp_inbox() {
    if let Ok(mut q) = RTCP_INBOX.lock() {
        q.clear();
    }
}

/// Cross-leg audio conference bridge for multi-member group calls (up to 4 slots).
/// Decoded PCM from slot `s` is pushed into every other slot's queue and mixed into
/// each slot's outbound Opus stream so all group call participants hear one another.
static PEER_AUDIO_BRIDGE: [Mutex<VecDeque<f32>>; 4] = [
    Mutex::new(VecDeque::new()),
    Mutex::new(VecDeque::new()),
    Mutex::new(VecDeque::new()),
    Mutex::new(VecDeque::new()),
];
const PEER_BRIDGE_MAX_SAMPLES: usize = FRAME_SAMPLES * 8;

fn push_peer_bridge_audio(from_slot: u16, pcm: &[f32]) {
    let idx = from_slot as usize;
    if idx >= PEER_AUDIO_BRIDGE.len() {
        return;
    }
    for (other, q_mtx) in PEER_AUDIO_BRIDGE.iter().enumerate() {
        if other == idx {
            continue;
        }
        if let Ok(mut q) = q_mtx.lock() {
            let q_len = q.len();
            if q_len + pcm.len() > PEER_BRIDGE_MAX_SAMPLES {
                let drop_n = ((q_len + pcm.len()) - PEER_BRIDGE_MAX_SAMPLES).min(q_len);
                q.drain(..drop_n);
            }
            q.extend(pcm.iter().copied());
        }
    }
}

fn mix_peer_bridge_audio(for_slot: u16, frame: &mut [f32]) {
    let idx = for_slot as usize;
    if idx >= PEER_AUDIO_BRIDGE.len() {
        return;
    }
    if let Ok(mut q) = PEER_AUDIO_BRIDGE[idx].lock() {
        if q.len() >= frame.len() {
            for s in frame.iter_mut() {
                if let Some(p) = q.pop_front() {
                    *s = (*s + p).clamp(-1.0, 1.0);
                }
            }
        }
    }
}

/// True if a raw relay-framed datagram is RTCP (PT 200..=207) containing a PLI or FIR.

const VIDEO_PT: u8 = 97;

/// Zalo video wire format, observed in two live calls (`voip.log` 2026-10-30, peer -> us), NOT RFC 6184:
/// * Whole access unit as Annex-B (`00 00 00 01 <NAL>...`) in one RTP packet, marker = 1.
/// * Larger access units: `0x1C, flags, <chunk of the Annex-B AU>` with flags `0x80` = first, `0x40` = last,
///   `0x00` = middle (low 5 bits 0); marker only on the last fragment. The AU is split **evenly** into
///   `ceil(len / ~1200)` parts (captured: 2x1083, 3x1062 in one call, 853/853/851 in another; the largest
///   unfragmented payload was 1212 bytes).
/// * Payload type: `PT 98` was seen only on the fragments of the first keyframe (SPS/PPS/SEI/IDR); fragmented
///   P frames used `PT 97`. So "PT 98 = keyframe" is an inference from two samples; receive ignores the PT.
const VIDEO_PT_FRAG: u8 = 98;
const ZALO_FRAG_INDICATOR: u8 = 0x1C;
/// Max RTP payload per packet (2-byte fragment header included). Peer packets reached 1212; 1200 is the
/// threshold that reproduces its split sizes. Whether the relay/peer accepts it from us is unverified.
const RTP_MAX_PAYLOAD: usize = 1200;
const VIDEO_IDR_INTERVAL_FRAMES: u32 = 15;

/// Build a 12-byte-header RTP v2 packet.
fn build_rtp_packet(pt: u8, marker: bool, seq: u16, ts: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(12 + payload.len());
    p.push(0x80);
    p.push(if marker { 0x80 | pt } else { pt });
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ts.to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// Build an RTP v2 audio packet with RFC 5285 one-byte header extensions (`0xBEDE`, 3 words = 12 bytes)
/// matching `ZaloCall.exe` group audio packets (`0x20` audio level + `0xD6` 64-bit NTP timestamp).
fn build_group_audio_rtp_packet(
    pt: u8,
    seq: u16,
    ts: u32,
    ssrc: u32,
    ntp: (u32, u32),
    payload: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(28 + payload.len());
    p.push(0x90); // V=2, P=0, X=1, CC=0
    p.push(pt);
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ts.to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.extend_from_slice(&[0xBE, 0xDE, 0x00, 0x03]);
    p.extend_from_slice(&[0x20, 0x4A]); // ID=2 (audio level), len=1
    p.push(0xD6); // ID=13 (Zalo NTP timestamp), len=7 (24-bitntp_sec + 32-bitntp_frac)
    let (ntp_sec, ntp_frac) = ntp;
    let sec_be = ntp_sec.to_be_bytes();
    p.extend_from_slice(&[sec_be[1], sec_be[2], sec_be[3]]);
    p.extend_from_slice(&ntp_frac.to_be_bytes());
    p.extend_from_slice(&[0x00, 0x00]); // 2 padding bytes -> 12 bytes (3 words)
    p.extend_from_slice(payload);
    p
}

/// Build an RTP v2 video packet with RFC 5285 one-byte header extensions (`0xBEDE`, 5 words = 20 bytes)
/// required by Zalo's Group Call SFU (`RtpHeaderExtensionMap` at `0x00A77943..0x00A77ED1` in `ZaloCall.exe`):
/// - Extension ID 3 (`abs-send-time`, len=3): `0x32, t2, t1, t0`
/// - Extension ID 5 (`transport-wide-cc-02`, len=2): `0x51, twcc_hi, twcc_lo`
/// - Extension ID 12 (`Zalo simulcast layer info`, len=3): `0xC2, layer_byte, pic_hi, pic_lo`
/// - Extension ID 13 (`Zalo 56-bit NTP timestamp`, len=7): `0xD6, sec24_be[0..3], frac32_be[0..4], 0x00`
fn build_group_video_rtp_packet(
    pt: u8,
    marker: bool,
    seq: u16,
    ts: u32,
    ssrc: u32,
    pic_id: u16,
    layer_byte: u8,
    ntp: (u32, u32),
    payload: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(36 + payload.len());
    p.push(0x90); // V=2, P=0, X=1 (header extension present), CC=0
    p.push(if marker { 0x80 | pt } else { pt });
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&ts.to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    // RFC 5285 1-byte header extension profile 0xBEDE, length = 5 (20 bytes)
    p.extend_from_slice(&[0xBE, 0xDE, 0x00, 0x05]);
    let abs_send_24 = ((ts / 3) & 0x00FF_FFFF).to_be_bytes();
    p.extend_from_slice(&[0x32, abs_send_24[1], abs_send_24[2], abs_send_24[3]]);
    let twcc = seq.wrapping_add(1).to_be_bytes();
    p.extend_from_slice(&[0x51, twcc[0], twcc[1]]);
    let pic = pic_id.to_be_bytes();
    p.extend_from_slice(&[0xC2, layer_byte, pic[0], pic[1]]);
    p.push(0xD6);
    let (ntp_sec, ntp_frac) = ntp;
    let sec_be = ntp_sec.to_be_bytes();
    p.extend_from_slice(&[sec_be[1], sec_be[2], sec_be[3]]);
    p.extend_from_slice(&ntp_frac.to_be_bytes());
    p.push(0x00); // 1 padding byte -> 20 bytes (5 words)
    p.extend_from_slice(payload);
    p
}

/// True if the Annex-B access unit contains a NAL unit whose type is in `types`.
fn au_has_nal_type(au: &[u8], types: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < au.len() {
        if au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 1 {
            if types.contains(&(au[i + 3] & 0x1F)) {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

/// True if the Annex-B access unit contains an IDR slice (NAL type 5).
fn au_has_idr(au: &[u8]) -> bool {
    au_has_nal_type(au, &[5])
}

/// Split one Annex-B access unit into Zalo video payloads: `(pt, payload)` per RTP packet.
/// Fits in one packet -> `(pt, au)`. Otherwise it is split evenly into `ceil(len / (max_payload - 2))` fragments;
/// keyframes (`au_has_idr`) always use `PT 98` (`0x62`) and delta frames use `PT 97` (`0x61`), matching
/// `RTPSender::SendOutgoingData` (`0x727948`) and `RTPReceiverVideo::ParseRtpPacket` (`0x7185c0`) in `libzrtc.so`.
fn packetize_zalo_au(au: &[u8], max_payload: usize) -> Vec<(u8, Vec<u8>)> {
    if au.is_empty() {
        return Vec::new();
    }
    let pt = if au_has_idr(au) {
        VIDEO_PT_FRAG
    } else {
        VIDEO_PT
    };
    if au.len() <= max_payload || max_payload < 3 {
        return vec![(pt, au.to_vec())];
    }
    let parts = au.len().div_ceil(max_payload - 2);
    let chunk = au.len().div_ceil(parts);
    let n = au.len().div_ceil(chunk); // actual number of fragments produced by `chunks(chunk)`
    au.chunks(chunk)
        .enumerate()
        .map(|(i, c)| {
            let mut flags = 0u8;
            if i == 0 {
                flags |= 0x80;
            }
            if i + 1 == n {
                flags |= 0x40;
            }
            let mut v = Vec::with_capacity(2 + c.len());
            v.push(ZALO_FRAG_INDICATOR);
            v.push(flags);
            v.extend_from_slice(c);
            (pt, v)
        })
        .collect()
}

/// RFC 6184 packetization of one NAL unit (header byte included, no start code).
/// No longer used on the wire (the peer sends/expects the Zalo format above); kept to test the RFC 6184 receive path.
/// Returns one single-NAL payload when it fits in `max_payload`, otherwise FU-A fragments.

/// Middle 32 bits of the NTP timestamp of the first Sender Report in a (compound) RTCP packet (the `LSR`
/// value a receiver echoes back in its report block), or `None` if there is no SR.
fn sr_middle_ntp(rtcp: &[u8]) -> Option<u32> {
    let mut i = 0usize;
    while i + 4 <= rtcp.len() {
        if (rtcp[i] & 0xC0) != 0x80 {
            return None;
        }
        let words = u16::from_be_bytes([rtcp[i + 2], rtcp[i + 3]]) as usize;
        if rtcp[i + 1] == 200 {
            let b = rtcp.get(i + 10..i + 14)?;
            return Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        }
        i += (words + 1) * 4;
    }
    None
}

/// Reception statistics of one incoming RTP stream (RFC 3550 A.1, jitter not computed).
#[derive(Default)]
struct RxStats {
    started: bool,
    base_seq: u16,
    max_seq: u16,
    cycles: u32,
    received: u32,
    expected_prior: u32,
    received_prior: u32,
}

impl RxStats {
    /// Count one received packet; returns true if it skipped ahead (at least one packet missing before it).
    fn update(&mut self, seq: u16) -> bool {
        let mut gap = false;
        if !self.started {
            self.started = true;
            self.base_seq = seq;
            self.max_seq = seq;
        } else {
            let d = seq.wrapping_sub(self.max_seq);
            if d != 0 && d < 0x8000 {
                gap = d > 1;
                if seq < self.max_seq {
                    self.cycles = self.cycles.wrapping_add(1 << 16);
                }
                self.max_seq = seq;
            }
        }
        self.received = self.received.wrapping_add(1);
        gap
    }

    /// 24-byte RTCP report block about `ssrc` (None until the first packet arrived). Advances the interval.
    fn block(&mut self, ssrc: u32, lsr: u32, dlsr: u32) -> Option<[u8; 24]> {
        if !self.started {
            return None;
        }
        let ext_max = self.cycles | self.max_seq as u32;
        let expected = ext_max.wrapping_sub(self.base_seq as u32).wrapping_add(1);
        let lost_total = expected.saturating_sub(self.received).min(0x7F_FFFF);
        let exp_int = expected.wrapping_sub(self.expected_prior);
        let rcv_int = self.received.wrapping_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received;
        let lost_int = exp_int.saturating_sub(rcv_int);
        let fraction = if exp_int == 0 {
            0
        } else {
            ((lost_int as u64 * 256) / exp_int as u64).min(255) as u8
        };
        let mut b = [0u8; 24];
        b[0..4].copy_from_slice(&ssrc.to_be_bytes());
        b[4] = fraction;
        b[5..8].copy_from_slice(&lost_total.to_be_bytes()[1..]);
        b[8..12].copy_from_slice(&ext_max.to_be_bytes());
        // b[12..16] interarrival jitter: not computed (0)
        b[16..20].copy_from_slice(&lsr.to_be_bytes());
        b[20..24].copy_from_slice(&dlsr.to_be_bytes());
        Some(b)
    }
}

/// NTP timestamp (seconds since 1900, 2^-32 s fraction) for "now".
fn ntp_now() -> (u32, u32) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs().wrapping_add(2_208_988_800) as u32;
    let frac = ((d.subsec_nanos() as u64) << 32) / 1_000_000_000;
    (secs, frac as u32)
}

/// RTCP Sender Report (PT 200) with an optional report block. Layout as captured from the peer
/// (`len=52` = 28 + one 24-byte block).
fn build_sender_report(
    ssrc: u32,
    ntp: (u32, u32),
    rtp_ts: u32,
    packets: u32,
    octets: u32,
    block: Option<[u8; 24]>,
) -> Vec<u8> {
    let rc = block.is_some() as u8;
    let words = 6 + 6 * rc as u16; // length field = total 32-bit words - 1
    let mut p = Vec::with_capacity(28 + 24);
    p.push(0x80 | rc);
    p.push(200);
    p.extend_from_slice(&words.to_be_bytes());
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.extend_from_slice(&ntp.0.to_be_bytes());
    p.extend_from_slice(&ntp.1.to_be_bytes());
    p.extend_from_slice(&rtp_ts.to_be_bytes());
    p.extend_from_slice(&packets.to_be_bytes());
    p.extend_from_slice(&octets.to_be_bytes());
    if let Some(b) = block {
        p.extend_from_slice(&b);
    }
    p
}

/// Empty SDES chunk (12 bytes, as sent by the peer): one source, no items.
fn build_sdes_empty(ssrc: u32) -> Vec<u8> {
    let mut p = vec![0x81, 202, 0, 2];
    p.extend_from_slice(&ssrc.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p
}

/// RTCP Picture Loss Indication (PSFB, fmt 1, 12 bytes): ask `media_ssrc` for a keyframe.
fn build_pli(sender_ssrc: u32, media_ssrc: u32) -> Vec<u8> {
    let mut p = vec![0x81, 206, 0, 2];
    p.extend_from_slice(&sender_ssrc.to_be_bytes());
    p.extend_from_slice(&media_ssrc.to_be_bytes());
    p
}
/// RTCP REMB (Payload-Specific Feedback fmt=15, PT=206, 24 bytes): advertise receiver max bitrate (`bitrate_bps`)
/// for `media_ssrc` (`RTCPSender::BuildREMB @ 0x706fb4` in `libzrtc.so`).
fn build_remb(sender_ssrc: u32, media_ssrc: u32, bitrate_bps: u32) -> Vec<u8> {
    let mut exp: u8 = 0;
    let mut mantissa: u32 = bitrate_bps;
    while mantissa > 0x3FFFF && exp < 63 {
        mantissa >>= 1;
        exp += 1;
    }
    let mut p = Vec::with_capacity(24);
    p.extend_from_slice(&[0x8F, 206, 0, 5]);
    p.extend_from_slice(&sender_ssrc.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(b"REMB");
    p.push(1); // num_ssrc = 1
    p.push((exp << 2) | ((mantissa >> 16) as u8 & 0x03));
    p.extend_from_slice(&(mantissa as u16).to_be_bytes());
    p.extend_from_slice(&media_ssrc.to_be_bytes());
    p
}

/// Build `ZRTPPacket::initZRTPPacketIncallNegotiateInfo` (`0x4ad5a0` / `0x48c9e0` in `libzrtc.so`):
/// `cmd = 0x0020`, `sub_cmd = 0x14`, payload = `[seq: u32 BE, count=2: u8, H264DecCapacityInfo(720p,30fps), NegoNetworkInfo(1)]`.
fn build_zrtp_incall_negotiate_packet(call_id: u32, relay_token: u32, nego_seq: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(11);
    body.extend_from_slice(&nego_seq.to_be_bytes());
    body.push(2);
    body.extend_from_slice(&[0x0B, 0x02, 0xD0, 0x1E]);
    body.extend_from_slice(&[0x29, 0x01]);

    let mut pkt = Vec::with_capacity(25 + body.len());
    pkt.push(0x01); // magic
    pkt.push(0x01); // version
    pkt.extend_from_slice(&nego_seq.to_le_bytes()); // seq
    pkt.extend_from_slice(&0u32.to_le_bytes()); // sub_seq
    pkt.extend_from_slice(&call_id.to_le_bytes()); // [0x10] callId
    pkt.extend_from_slice(&relay_token.to_le_bytes()); // [0x14] token
    pkt.extend_from_slice(&0x0020u16.to_le_bytes()); // [0x18] cmd = 0x0020
    pkt.push(0x14); // [0x1A] sub_cmd = 0x14 (IncallNegotiateInfo)
    pkt.extend_from_slice(&(body.len() as u32).to_le_bytes());
    pkt.extend_from_slice(&body);
    pkt
}

static GROUP_SRTP_KEY: Mutex<Option<(String, bool)>> = Mutex::new(None);

/// Set or clear the active Zavi SFU group call SRTP key (`AES_CM_128_NULL_AUTH` + `srtpNoSeq`).
pub fn set_group_srtp_key(key: Option<String>, no_seq: bool) {
    if let Ok(mut g) = GROUP_SRTP_KEY.lock() {
        *g = key.filter(|s| s.len() >= 30).map(|s| (s, no_seq));
    }
}

/// RFC 3711 AES-128-ICM SRTP context (`AES_CM_128_NULL_AUTH`) with Zalo's `srtpNoSeq` mode
/// (reverse-engineered from `ZaloCall.exe` `0x9474af` & `0x94764a`).
#[derive(Clone, Debug)]
pub struct SrtpContext {
    session_key: [u8; 16],
    session_salt: [u8; 14],
    no_seq: bool,
}

impl SrtpContext {
    /// Derive `session_key` (label `0x00`) and `session_salt` (label `0x02`) from a 30-byte ASCII `srtpKey`
    /// (`master_key = raw[0..16]`, `master_salt = raw[16..30]`).
    pub fn from_ascii_key(key_str: &str, no_seq: bool) -> Option<Self> {
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
        let raw = key_str.as_bytes();
        if raw.len() < 30 {
            return None;
        }
        let master_key = GenericArray::from_slice(&raw[0..16]);
        let master_salt = &raw[16..30];
        let cipher = aes::Aes128::new(master_key);

        let mut iv0 = [0u8; 16];
        iv0[0..14].copy_from_slice(master_salt);
        iv0[7] ^= 0x00;
        let mut blk0 = GenericArray::clone_from_slice(&iv0);
        cipher.encrypt_block(&mut blk0);
        let mut session_key = [0u8; 16];
        session_key.copy_from_slice(blk0.as_slice());

        let mut iv2 = [0u8; 16];
        iv2[0..14].copy_from_slice(master_salt);
        iv2[7] ^= 0x02;
        let mut blk2 = GenericArray::clone_from_slice(&iv2);
        cipher.encrypt_block(&mut blk2);
        let mut session_salt = [0u8; 14];
        session_salt.copy_from_slice(&blk2.as_slice()[0..14]);

        Some(Self {
            session_key,
            session_salt,
            no_seq,
        })
    }

    /// Return the byte offset where the RTP payload begins (after 12-byte header, CSRCs, and RFC 5285 extension).
    pub fn rtp_payload_offset(rtp: &[u8]) -> Option<usize> {
        if rtp.len() < 12 || (rtp[0] & 0xC0) != 0x80 {
            return None;
        }
        let cc = (rtp[0] & 0x0F) as usize;
        let has_ext = (rtp[0] & 0x10) != 0;
        let mut offset = 12 + cc * 4;
        if has_ext {
            if rtp.len() < offset + 4 {
                return None;
            }
            let ext_words = u16::from_be_bytes([rtp[offset + 2], rtp[offset + 3]]) as usize;
            offset += 4 + ext_words * 4;
        }
        if offset <= rtp.len() {
            Some(offset)
        } else {
            None
        }
    }

    /// XOR the RTP payload in-place with the RFC 3711 AES-128-ICM keystream.
    pub fn crypt_rtp_packet(&self, rtp: &mut [u8]) {
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
        let Some(offset) = Self::rtp_payload_offset(rtp) else {
            return;
        };
        if offset >= rtp.len() {
            return;
        }
        let mut base_iv = [0u8; 16];
        base_iv[0..14].copy_from_slice(&self.session_salt);
        base_iv[4] ^= rtp[8];
        base_iv[5] ^= rtp[9];
        base_iv[6] ^= rtp[10];
        base_iv[7] ^= rtp[11];
        if !self.no_seq {
            base_iv[12] ^= rtp[2];
            base_iv[13] ^= rtp[3];
        }
        let cipher = aes::Aes128::new(GenericArray::from_slice(&self.session_key));
        let payload = &mut rtp[offset..];
        for (blk_idx, chunk) in payload.chunks_mut(16).enumerate() {
            let mut iv = base_iv;
            let ctr = (blk_idx as u16).to_be_bytes();
            iv[14] = ctr[0];
            iv[15] = ctr[1];
            let mut ks = GenericArray::clone_from_slice(&iv);
            cipher.encrypt_block(&mut ks);
            for (b, k) in chunk.iter_mut().zip(ks.as_slice().iter()) {
                *b ^= *k;
            }
        }
    }

    /// Decrypt the payload of an incoming RTP packet (leaving already-plaintext Annex-B packets untouched).
    pub fn decrypt_rtp_payload(&self, rtp: &[u8]) -> Option<Vec<u8>> {
        let raw_payload = extract_rtp_opus_payload(rtp)?;
        // If a peer sent unencrypted Annex-B video (`00 00 00 01` or `1c 80 00 00 00 01`), keep as-is
        if (raw_payload.len() >= 4 && raw_payload[0..4] == [0x00, 0x00, 0x00, 0x01])
            || (raw_payload.len() >= 6 && raw_payload[0..6] == [0x1C, 0x80, 0x00, 0x00, 0x00, 0x01])
        {
            return Some(raw_payload.to_vec());
        }
        let offset = Self::rtp_payload_offset(rtp)?;
        let mut copy = rtp[..offset + raw_payload.len()].to_vec();
        self.crypt_rtp_packet(&mut copy);
        Some(copy[offset..].to_vec())
    }
}

pub(crate) type VideoFrameTx = crate::gui::GuiTx;

/// Result counters of every UDP send. They used to be dropped silently (`let _ = try_send_to`) while the
/// RTP sequence number still advanced. The peer's RTCP reported ~78% loss of our audio and video, in
/// bursts that hit both streams at once; whether any of that is a failed local send is **unknown** until
/// the `TXST` log line of the next call shows these counters.
#[derive(Default)]
struct TxStats {
    ok: u32,
    /// tokio answered `WouldBlock` (not necessarily a full OS buffer): the datagram was NOT sent.
    would_block: u32,
    short: u32,
    err: u32,
    last_err: Option<String>,
}

/// Send one datagram and record the outcome.
fn send_dgram(
    sock: &tokio::net::UdpSocket,
    data: &[u8],
    target: std::net::SocketAddr,
    st: &mut TxStats,
) {
    match sock.try_send_to(data, target) {
        Ok(n) if n == data.len() => st.ok += 1,
        Ok(_) => st.short += 1,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => st.would_block += 1,
        Err(e) => {
            st.err += 1;
            st.last_err = Some(e.to_string());
        }
    }
}

/// True if a (compound) RTCP packet contains a PLI (PSFB fmt 1) or FIR (PSFB fmt 4).

/// Extract the Opus payload slice from a standard RFC 3550 RTP v2 packet (handling CSRC & header extensions).
fn extract_rtp_opus_payload(rtp: &[u8]) -> Option<&[u8]> {
    if rtp.len() < 12 || (rtp[0] & 0xC0) != 0x80 {
        return None;
    }
    let cc = (rtp[0] & 0x0F) as usize;
    let has_ext = (rtp[0] & 0x10) != 0;
    let has_pad = (rtp[0] & 0x20) != 0;
    let mut offset = 12 + cc * 4;
    if has_ext {
        if rtp.len() < offset + 4 {
            return None;
        }
        let ext_words = u16::from_be_bytes([rtp[offset + 2], rtp[offset + 3]]) as usize;
        offset += 4 + ext_words * 4;
    }
    let mut end = rtp.len();
    if has_pad && end > offset {
        let pad_len = rtp[end - 1] as usize;
        if pad_len > 0 && pad_len <= end - offset {
            end -= pad_len;
        }
    }
    if offset < end {
        Some(&rtp[offset..end])
    } else {
        None
    }
}

fn run_media_loop(
    stop: Arc<AtomicBool>,
    mic_muted: Arc<AtomicBool>,
    cam_enabled: Arc<AtomicBool>,
    udp_rtp_sock: Option<Arc<tokio::net::UdpSocket>>,
    udp_rtcp_sock: Option<Arc<tokio::net::UdpSocket>>,
    fallback_sock: Option<Arc<UdpSocket>>,
    rtp_addr: String,
    rtcp_addr: String,
    from_uid_u32: u32,
    partner_uid_u32: u32,
    is_caller: bool,
    relay_token: u32,
    slot_idx: u16,
    is_video: bool,
    gui_tx: Option<crate::gui::GuiTx>,
    egui_ctx: Option<eframe::egui::Context>,
    video_session: Arc<crate::native_video_session::VideoSession>,
) {
    let camera = video_session.subscribe(&cam_enabled);
    let video_generation = video_session.generation;
    let h264_queue = Arc::new(ctdozlite_native_video_ingress::decode_queue::DecodeQueue::default());
    let video_synced = h264_queue.synced.clone();
    let want_keyframe = Arc::new(AtomicBool::new(false));
    let mut decoder_active = false;
    let tex_key = if slot_idx == 0 {
        "call_remote_video".to_string()
    } else {
        format!("call_remote_video_{slot_idx}")
    };
    if let (Some(tx), Some(ctx)) = (gui_tx.clone(), egui_ctx.clone()) {
        let stop_v = stop.clone();
        let queue = h264_queue.clone();
        decoder_active = true;
        thread::spawn(move || {
            run_native_h264_decoder(stop_v, queue, tx, ctx, tex_key, video_generation);
        });
    }
    let gui_tx_extra = gui_tx.clone();
    let egui_ctx_extra = egui_ctx.clone();
    let mut video_ingress = ctdozlite_native_video_ingress::ingress::VideoIngress::new();
    let host = cpal::default_host();
    let preferred_mic = selected_mic_device();
    let input_dev = host
        .input_devices()
        .ok()
        .and_then(|mut ds| {
            if preferred_mic.is_empty() {
                None
            } else {
                ds.find(|d| d.name().map(|n| n.trim() == preferred_mic).unwrap_or(false))
            }
        })
        .or_else(|| host.default_input_device());
    let input_dev = match input_dev {
        Some(d) => d,
        None => {
            eprintln!("media: no input device");
            return;
        }
    };
    let output_dev = match host.default_output_device() {
        Some(d) => d,
        None => {
            eprintln!("media: no output device");
            return;
        }
    };

    let in_cfg = match input_dev.default_input_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("media: input config err {e}");
            return;
        }
    };
    let out_cfg = match output_dev.default_output_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("media: output config err {e}");
            return;
        }
    };
    let in_rate = in_cfg.sample_rate().0.max(8000);
    let in_channels = (in_cfg.channels() as usize).max(1);
    let out_rate = out_cfg.sample_rate().0.max(8000);
    let out_channels = (out_cfg.channels() as usize).max(1);

    let input_buf: Arc<Mutex<Vec<f32>>> =
        Arc::new(Mutex::new(Vec::with_capacity(FRAME_SAMPLES * 8)));
    let output_buf: Arc<Mutex<Vec<f32>>> =
        Arc::new(Mutex::new(Vec::with_capacity(FRAME_SAMPLES * 8)));
    let ib = input_buf.clone();

    // Input stream: downmix stereo -> mono and downsample `in_rate` -> 16000 Hz
    let input_stream = match input_dev.build_input_stream(
        &in_cfg.into(),
        move |data: &[f32], _| {
            if let Ok(mut b) = ib.lock() {
                let total_frames = data.len() / in_channels;
                let step = (in_rate as f32 / SAMPLE_RATE as f32).max(1.0);
                let out_frames = (total_frames as f32 / step) as usize;
                for i in 0..out_frames {
                    let src_idx = ((i as f32 * step) as usize).min(total_frames.saturating_sub(1));
                    let mut sum = 0.0_f32;
                    for ch in 0..in_channels {
                        sum += data[src_idx * in_channels + ch];
                    }
                    b.push(sum / in_channels as f32);
                }
                if b.len() > FRAME_SAMPLES * 25 {
                    let drop_n = b.len() - FRAME_SAMPLES * 25;
                    b.drain(0..drop_n);
                }
            }
        },
        |e| eprintln!("input stream err {e}"),
        None,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("media: build input err {e}");
            return;
        }
    };
    if let Err(e) = input_stream.play() {
        eprintln!("media: play input err {e}");
    }

    // Output stream: upsample 16000 Hz mono -> `out_rate` and duplicate across `out_channels`
    let ob2 = output_buf.clone();
    let output_stream = match output_dev.build_output_stream(
        &out_cfg.into(),
        move |data: &mut [f32], _| {
            if let Ok(mut b) = ob2.lock() {
                let out_frames = data.len() / out_channels;
                let step = SAMPLE_RATE as f32 / out_rate as f32;
                let mut consumed = 0usize;
                for i in 0..out_frames {
                    let src_idx = (i as f32 * step) as usize;
                    let sample = if src_idx < b.len() {
                        consumed = consumed.max(src_idx + 1);
                        b[src_idx]
                    } else {
                        0.0
                    };
                    for ch in 0..out_channels {
                        data[i * out_channels + ch] = sample;
                    }
                }
                if consumed > 0 {
                    let drain_n = consumed.min(b.len());
                    b.drain(0..drain_n);
                }
            } else {
                for s in data.iter_mut() {
                    *s = 0.0;
                }
            }
        },
        |e| eprintln!("output stream err {e}"),
        None,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("media: build output err {e}");
            return;
        }
    };
    if let Err(e) = output_stream.play() {
        eprintln!("media: play output err {e}");
    }

    let mut encoder = match Encoder::new(SAMPLE_RATE, OpusChannels::Mono, opus::Application::Voip) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("media: encoder err {e}");
            return;
        }
    };
    let mut decoder = match Decoder::new(SAMPLE_RATE, OpusChannels::Mono) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("media: decoder err {e}");
            return;
        }
    };

    let mut seq: u16 = 0;
    let mut ts: u32 = 0;
    let ssrc = if from_uid_u32 != 0 {
        from_uid_u32
    } else {
        0x5A41_4C4F
    };
    let rtp_sock_addr = rtp_addr.parse::<std::net::SocketAddr>().ok();
    let rtcp_sock_addr = rtcp_addr.parse::<std::net::SocketAddr>().ok();
    let mut last_rtcp = std::time::Instant::now() - Duration::from_secs(2);
    let mut last_rtp_tx = std::time::Instant::now();
    let mut last_video_tx = std::time::Instant::now();
    let mut vid_seq: u16 = 0;
    let mut vid_ts: u32 = 0;
    let mut vid_frame_no: u32 = 0;
    clear_rtcp_inbox();
    // Reception stats for the peer's audio/video streams (they share one SSRC but have separate seq spaces),
    // and the last Sender Report seen (for LSR/DLSR in our report blocks).
    let mut rx_audio = RxStats::default();
    let mut rx_video = RxStats::default();
    let mut peer_ssrc: u32 = 0;
    let mut last_peer_sr: Option<(u32, std::time::Instant)> = None;
    let mut vid_pkts_tx: u32 = 0;
    let mut vid_octets_tx: u32 = 0;
    let mut wl = crate::voip_log::WireLog::new();
    // Send outcome counters + longest main-loop stall, reported as `TXST` every 5 s.
    let mut txs = TxStats::default();
    let mut last_txst = std::time::Instant::now();
    let mut last_iter = std::time::Instant::now();
    let mut max_loop_gap = Duration::ZERO;
    // Peer video that cannot be decoded yet (no SPS/IDR seen) or has a hole -> we ask for a keyframe (PLI).
    // `video_synced` is set by the decoder feeder when the first SPS/IDR access unit arrives.
    let mut pli_gap = false;
    let mut pli_sent: u32 = 0;
    let mut last_pli = std::time::Instant::now() - Duration::from_secs(10);
    crate::voip_log::line(
        "CALL",
        format!(
            "media start rtp={rtp_addr} rtcp={rtcp_addr} video={is_video} caller={is_caller} relay_token={} tx_video_pt={VIDEO_PT} tx_frag_pt={VIDEO_PT_FRAG} video_format=annexb-au tx_audio_pt=112 max_payload={RTP_MAX_PAYLOAD}",
            relay_token != 0
        ),
    );
    let vid_ssrc = ssrc;
    let srtp_ctx: Option<SrtpContext> = GROUP_SRTP_KEY
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .and_then(|(k, no_seq)| SrtpContext::from_ascii_key(&k, no_seq));
    let mut recent_vid_seqs: std::collections::VecDeque<(u32, u16)> =
        std::collections::VecDeque::with_capacity(64);
    let mut nego_seq: u32 = 1;
    let mut primary_video_ssrc: u32 = 0;
    let mut last_primary_vid_rx: Option<std::time::Instant> = None;
    let mut extra_vid_streams: Vec<(
        u32,
        String,
        ctdozlite_native_video_ingress::ingress::VideoIngress,
        Arc<ctdozlite_native_video_ingress::decode_queue::DecodeQueue>,
        Option<std::time::Instant>,
    )> = Vec::new();
    let mut room_partners: Vec<u32> = Vec::new();
    let mut tx_layer_byte: u8 = 0x00;
    if partner_uid_u32 != 0 && partner_uid_u32 != from_uid_u32 {
        room_partners.push(partner_uid_u32);
    }

    while !stop.load(Ordering::Relaxed) {
        let mut frame: Vec<f32> = {
            let mut b = input_buf.lock().unwrap();
            if b.len() >= FRAME_SAMPLES {
                b.drain(0..FRAME_SAMPLES).collect()
            } else {
                Vec::new()
            }
        };
        if frame.is_empty() && last_rtp_tx.elapsed() >= Duration::from_millis(20) {
            frame = vec![0.0_f32; FRAME_SAMPLES];
        }
        if frame.len() == FRAME_SAMPLES {
            last_rtp_tx = std::time::Instant::now();
            let gain = (MIC_GAIN_PERCENT.load(Ordering::Relaxed) as f32 / 100.0).clamp(0.0, 2.0);
            let mut peak = 0.0_f32;
            if mic_muted.load(Ordering::Relaxed) || gain <= 0.001 {
                frame.fill(0.0);
            } else {
                for s in &mut frame {
                    *s = (*s * gain).clamp(-1.0, 1.0);
                    peak = peak.max(s.abs());
                }
            }
            MIC_LEVEL_PERMILLE.store((peak * 1000.0).clamp(0.0, 1000.0) as u32, Ordering::Relaxed);
            mix_peer_bridge_audio(slot_idx, &mut frame);
            let mut out = vec![0u8; 4000];
            match encoder.encode_float(&frame, &mut out) {
                Ok(n) => {
                    let is_group_sfu = rtp_addr.ends_with(":3000") || rtcp_addr.ends_with(":3500");
                    let mut rtp_pkt = if is_group_sfu {
                        build_group_audio_rtp_packet(112, seq, ts, ssrc, ntp_now(), &out[..n])
                    } else {
                        let mut p = Vec::with_capacity(12 + n);
                        p.push(0x80); // V=2, P=0, X=0, CC=0
                        p.push(112); // payload type 112 (opus/16000/1)
                        p.extend_from_slice(&seq.to_be_bytes());
                        p.extend_from_slice(&ts.to_be_bytes());
                        p.extend_from_slice(&ssrc.to_be_bytes());
                        p.extend_from_slice(&out[..n]);
                        p
                    };
                    if is_group_sfu {
                        if let Some(ref srtp) = srtp_ctx {
                            srtp.crypt_rtp_packet(&mut rtp_pkt);
                        }
                    }

                    if let (Some(tsock), Some(target)) = (&udp_rtp_sock, rtp_sock_addr) {
                        if relay_token != 0 {
                            let type_byte: u8 = 0x03; // `ZRTPPacket::initZRTPPacketAudio` (`isRtcp=false`)
                            let mut wire = Vec::with_capacity(5 + rtp_pkt.len());
                            wire.push(type_byte);
                            wire.extend_from_slice(&relay_token.to_le_bytes());
                            wire.extend_from_slice(&rtp_pkt);
                            send_dgram(tsock, &wire, target, &mut txs);
                            wl.rtp(">", type_byte, wire.len(), &rtp_addr, &rtp_pkt);
                        } else {
                            send_dgram(tsock, &rtp_pkt, target, &mut txs);
                            wl.rtp(">", rtp_pkt[0], rtp_pkt.len(), &rtp_addr, &rtp_pkt);
                        }
                    } else if let Some(fsock) = &fallback_sock {
                        let _ = fsock.send_to(&rtp_pkt, &rtp_addr);
                    }
                    seq = seq.wrapping_add(1);
                    ts = ts.wrapping_add(FRAME_SAMPLES as u32);
                }
                Err(e) => eprintln!("media: encode err {e}"),
            }
        }

        // One Annex-B access unit per frame: `PT 97` when it fits `RTP_MAX_PAYLOAD`, else `PT 98` fragments
        // (see `packetize_zalo_au`); marker bit only on the last packet of the frame.
        // A PLI/FIR from the peer (RTCP inbox, or RTP socket if the relay mixes them) forces an immediate SPS+PPS+IDR.
        if (is_video || cam_enabled.load(Ordering::Relaxed))
            && last_video_tx.elapsed() >= Duration::from_millis(66)
        {
            last_video_tx = std::time::Instant::now();
            let cam_on = cam_enabled.load(Ordering::Relaxed);
            let force_kf = vid_frame_no == 0
                || vid_frame_no % VIDEO_IDR_INTERVAL_FRAMES == 0
                || want_keyframe.swap(false, Ordering::Relaxed);

            if force_kf {
                camera.request_keyframe();
            }
            let au_opt = if cam_on { camera.try_recv() } else { None };

            if let Some(au_bytes) = au_opt {
                let is_group_sfu = rtp_addr.ends_with(":3000") || rtcp_addr.ends_with(":3500");
                let payloads = packetize_zalo_au(&au_bytes, RTP_MAX_PAYLOAD);
                let last = payloads.len().saturating_sub(1);
                let pic_id = (vid_frame_no as u16).wrapping_add(1);
                let cur_ntp = ntp_now();
                for (i, (vpt, payload)) in payloads.iter().enumerate() {
                    let mut vpkt = if is_group_sfu {
                        build_group_video_rtp_packet(
                            *vpt,
                            i == last,
                            vid_seq,
                            vid_ts,
                            vid_ssrc,
                            pic_id,
                            tx_layer_byte,
                            cur_ntp,
                            payload,
                        )
                    } else {
                        build_rtp_packet(*vpt, i == last, vid_seq, vid_ts, vid_ssrc, payload)
                    };
                    if is_group_sfu {
                        if let Some(ref srtp) = srtp_ctx {
                            srtp.crypt_rtp_packet(&mut vpkt);
                        }
                    }
                    vid_seq = vid_seq.wrapping_add(1);
                    vid_pkts_tx = vid_pkts_tx.wrapping_add(1);
                    vid_octets_tx = vid_octets_tx.wrapping_add(payload.len() as u32);
                    if let (Some(tsock), Some(target)) = (&udp_rtp_sock, rtp_sock_addr) {
                        if relay_token != 0 {
                            let type_byte: u8 = 0x0D; // `ZRTPPacket::initZRTPPacketVideo` (`isRtcp=false`)
                            let mut wire = Vec::with_capacity(5 + vpkt.len());
                            wire.push(type_byte);
                            wire.extend_from_slice(&relay_token.to_le_bytes());
                            wire.extend_from_slice(&vpkt);
                            send_dgram(tsock, &wire, target, &mut txs);
                            wl.rtp(">", type_byte, wire.len(), &rtp_addr, &vpkt);
                        } else {
                            send_dgram(tsock, &vpkt, target, &mut txs);
                            wl.rtp(">", vpkt[0], vpkt.len(), &rtp_addr, &vpkt);
                        }
                    }
                }
                vid_frame_no = vid_frame_no.wrapping_add(1);
                vid_ts = vid_ts.wrapping_add(6000); // 90000 Hz / 15 fps
            }
        }
        if last_rtcp.elapsed() >= Duration::from_secs(2) {
            last_rtcp = std::time::Instant::now();
            if let (Some(ref rtcp_s), Some(target)) = (&udp_rtcp_sock, rtcp_sock_addr) {
                // LSR/DLSR of the peer's last SR (RFC 3550 6.4.1); DLSR is in 1/65536 s.
                let (lsr, dlsr) = match last_peer_sr {
                    Some((m, at)) => (m, (at.elapsed().as_secs_f64() * 65536.0) as u32),
                    None => (0, 0),
                };
                let mut pkts: Vec<(u8, Vec<u8>)> = Vec::new();
                // Audio: RR (`0x05` = `initZRTPPacketAudio` with `isRtcp=true`) from our audio SSRC.
                let mut rr = vec![0x80u8, 201, 0, 1];
                rr.extend_from_slice(&ssrc.to_be_bytes());
                if let Some(b) = rx_audio.block(peer_ssrc, lsr, dlsr) {
                    rr[0] = 0x81;
                    rr[2..4].copy_from_slice(&7u16.to_be_bytes());
                    rr.extend_from_slice(&b);
                }
                pkts.push((0x05, rr));
                // Video: SR + SDES + REMB (`0x0F` = `initZRTPPacketVideo` with `isRtcp=true`) from our video SSRC.
                if is_video || cam_enabled.load(Ordering::Relaxed) {
                    let sr = build_sender_report(
                        vid_ssrc,
                        ntp_now(),
                        vid_ts,
                        vid_pkts_tx,
                        vid_octets_tx,
                        rx_video.block(peer_ssrc, lsr, dlsr),
                    );
                    let mut c = sr;
                    c.extend_from_slice(&build_sdes_empty(vid_ssrc));
                    if peer_ssrc != 0 {
                        c.extend_from_slice(&build_remb(vid_ssrc, peer_ssrc, 1_500_000));
                    }
                    pkts.push((0x0F, c));
                }
                // Also send ZRTP IncallNegotiateInfo (`H264DecCapacityInfo(720, 30)`) on RTP socket
                if (is_video || cam_enabled.load(Ordering::Relaxed)) && relay_token != 0 {
                    if let (Some(tsock), Some(rtarget)) = (&udp_rtp_sock, rtp_sock_addr) {
                        let nego_pkt = build_zrtp_incall_negotiate_packet(
                            partner_uid_u32,
                            relay_token,
                            nego_seq,
                        );
                        nego_seq = nego_seq.wrapping_add(1);
                        send_dgram(tsock, &nego_pkt, rtarget, &mut txs);
                        if rtp_addr.ends_with(":3000") || rtcp_addr.ends_with(":3500") {
                            let lay_pkt = crate::call::build_zrtp_group_video_layers_packet(
                                from_uid_u32,
                                relay_token,
                                nego_seq,
                            );
                            nego_seq = nego_seq.wrapping_add(1);
                            send_dgram(tsock, &lay_pkt, rtarget, &mut txs);
                            if !room_partners.is_empty() {
                                let sub_pkt = crate::call::build_zrtp_group_subscribe_video_packet(
                                    from_uid_u32,
                                    relay_token,
                                    nego_seq,
                                    &room_partners,
                                );
                                nego_seq = nego_seq.wrapping_add(1);
                                send_dgram(tsock, &sub_pkt, rtarget, &mut txs);
                            }
                        }
                    }
                }
                let rtcp_sender = udp_rtp_sock.as_ref().unwrap_or(rtcp_s);
                for (rtcp_type, rtcp_pkt) in pkts {
                    if relay_token != 0 {
                        let mut wire = Vec::with_capacity(5 + rtcp_pkt.len());
                        wire.push(rtcp_type);
                        wire.extend_from_slice(&relay_token.to_le_bytes());
                        wire.extend_from_slice(&rtcp_pkt);
                        send_dgram(rtcp_sender, &wire, target, &mut txs);
                        if let Some(rtarget) = rtp_sock_addr {
                            if rtarget != target {
                                send_dgram(rtcp_sender, &wire, rtarget, &mut txs);
                            }
                        }
                        wl.rtcp(
                            ">",
                            crate::voip_log::Via::RtcpSock,
                            rtcp_type,
                            wire.len(),
                            &rtcp_addr,
                            &rtcp_pkt,
                        );
                    } else {
                        send_dgram(rtcp_sender, &rtcp_pkt, target, &mut txs);
                        wl.rtcp(
                            ">",
                            crate::voip_log::Via::RtcpSock,
                            rtcp_pkt[0],
                            rtcp_pkt.len(),
                            &rtcp_addr,
                            &rtcp_pkt,
                        );
                    }
                }
            }
        }

        let mut incoming_dgrams: Vec<(crate::voip_log::Via, String, Vec<u8>)> = drain_rtcp_inbox()
            .into_iter()
            .map(|w| (crate::voip_log::Via::RtcpSock, rtcp_addr.clone(), w))
            .collect();
        let mut buf = [0u8; 4000];
        for _ in 0..64 {
            let recv_info = if let Some(tsock) = &udp_rtp_sock {
                tsock.try_recv_from(&mut buf).ok()
            } else if let Some(fsock) = &fallback_sock {
                fsock.recv_from(&mut buf).ok()
            } else {
                None
            };
            let Some((n, peer)) = recv_info else {
                break;
            };
            incoming_dgrams.push((
                crate::voip_log::Via::RtpSock,
                peer.to_string(),
                buf[..n].to_vec(),
            ));
        }
        for (via, peer_s, raw_pkt) in incoming_dgrams {
            let n = raw_pkt.len();
            // Parse `CMD_ZAVI_ROOM_UPDATED` (`0x02 0x7E ... cmd=0x0032` at `0x0092B922` in `ZaloCall.exe`)
            if n >= 29
                && matches!(raw_pkt[0], 0x01 | 0x02)
                && matches!(raw_pkt[1], 0x00 | 0x7E)
                && u16::from_le_bytes([raw_pkt[18], raw_pkt[19]]) == 0x0032
            {
                let res_code =
                    i32::from_le_bytes([raw_pkt[21], raw_pkt[22], raw_pkt[23], raw_pkt[24]]);
                if res_code == 0 {
                    let mut idx = 25usize;
                    let mut added = false;
                    while idx + 4 <= n {
                        let p_uid = u32::from_le_bytes([
                            raw_pkt[idx],
                            raw_pkt[idx + 1],
                            raw_pkt[idx + 2],
                            raw_pkt[idx + 3],
                        ]);
                        idx += 4;
                        if p_uid != 0 && p_uid != from_uid_u32 && !room_partners.contains(&p_uid) {
                            room_partners.push(p_uid);
                            added = true;
                        }
                    }
                    crate::call::trace_line(
                        "ZRTP",
                        format!("CMD_ZAVI_ROOM_UPDATED partners={room_partners:?}"),
                    );
                    if (added || !room_partners.is_empty()) && relay_token != 0 {
                        if let (Some(tsock), Some(rtarget)) = (&udp_rtp_sock, rtp_sock_addr) {
                            let sub_pkt = crate::call::build_zrtp_group_subscribe_video_packet(
                                from_uid_u32,
                                relay_token,
                                nego_seq,
                                &room_partners,
                            );
                            nego_seq = nego_seq.wrapping_add(1);
                            send_dgram(tsock, &sub_pkt, rtarget, &mut txs);
                        }
                        want_keyframe.store(true, Ordering::Relaxed);
                    }
                }
                continue;
            }
            // Parse group SFU `cmd = 0x0020` control packets (`0x00924325` in `ZaloCall.exe`):
            // - `sub_cmd = 0x0C` (spatial layers announcement from a partner or our own echo)
            // - `sub_cmd = 0x0D` (video subscription request from a partner or our own echo)
            if n >= 21
                && matches!(raw_pkt[0], 0x01 | 0x02)
                && raw_pkt[1] == 0x01
                && u16::from_le_bytes([raw_pkt[18], raw_pkt[19]]) == 0x0020
            {
                let sub_cmd_20 = raw_pkt[20];
                let sender_uid =
                    u32::from_le_bytes([raw_pkt[10], raw_pkt[11], raw_pkt[12], raw_pkt[13]]);
                if sender_uid != 0
                    && sender_uid != from_uid_u32
                    && !room_partners.contains(&sender_uid)
                {
                    room_partners.push(sender_uid);
                }
                if sub_cmd_20 == 0x0C
                    && sender_uid != 0
                    && sender_uid != from_uid_u32
                    && relay_token != 0
                {
                    // Partner just announced video spatial layers: immediately subscribe to their video!
                    if let (Some(tsock), Some(rtarget)) = (&udp_rtp_sock, rtp_sock_addr) {
                        let sub_pkt = crate::call::build_zrtp_group_subscribe_video_packet(
                            from_uid_u32,
                            relay_token,
                            nego_seq,
                            &room_partners,
                        );
                        nego_seq = nego_seq.wrapping_add(1);
                        send_dgram(tsock, &sub_pkt, rtarget, &mut txs);
                    }
                } else if sub_cmd_20 == 0x0D && sender_uid != from_uid_u32 {
                    // Parse requested quality_id for our UID (`0x009246DD` in `ZaloCall.exe`):
                    // payload @ 21: `[u16_len][count: u8]([uid: u32 LE][quality_id: u8])*`
                    if n >= 24 {
                        let cnt = raw_pkt[23] as usize;
                        let mut off = 24usize;
                        for _ in 0..cnt {
                            if off + 5 <= n {
                                let req_uid = u32::from_le_bytes([
                                    raw_pkt[off],
                                    raw_pkt[off + 1],
                                    raw_pkt[off + 2],
                                    raw_pkt[off + 3],
                                ]);
                                let req_q = raw_pkt[off + 4];
                                off += 5;
                                if (req_uid == from_uid_u32 || cnt == 1) && req_q != 0xFF {
                                    tx_layer_byte = (req_q << 4) | (req_q & 0x0F);
                                }
                            }
                        }
                    }
                    // A partner subscribed to our video stream: force an immediate IDR keyframe!
                    want_keyframe.store(true, Ordering::Relaxed);
                }
                continue;
            }
            if unwrap_zalo_relay_rtp(&raw_pkt).is_none() {
                wl.unknown(via, n, &peer_s, &raw_pkt);
            }
            if let Some(inner_rtp) = unwrap_zalo_relay_rtp(&raw_pkt) {
                // RTCP (RFC 5761 range 200..=207): react to PLI / FIR by forcing a keyframe.
                if matches!(inner_rtp.get(1), Some(b) if (200..=207).contains(b)) {
                    if let Some(m) = sr_middle_ntp(inner_rtp) {
                        last_peer_sr = Some((m, std::time::Instant::now()));
                    }
                    if wl.rtcp("<", via, raw_pkt[0], n, &peer_s, inner_rtp) {
                        want_keyframe.store(true, Ordering::Relaxed);
                        crate::call::trace_line(
                            "RTCP<",
                            format!("from={peer_s} PLI/FIR -> force IDR"),
                        );
                    }
                    continue;
                }
                let pt = inner_rtp.get(1).map(|b| b & 0x7F).unwrap_or(0);
                wl.rtp("<", raw_pkt[0], n, &peer_s, inner_rtp);
                let parsed_h = crate::voip_log::parse_rtp(inner_rtp);
                if matches!(pt, 96 | 97 | VIDEO_PT_FRAG | 121 | 122) || raw_pkt[0] == 0x0E {
                    if let Some(ref h) = parsed_h {
                        let key = (h.ssrc, h.seq);
                        if recent_vid_seqs.contains(&key) {
                            continue;
                        }
                        if recent_vid_seqs.len() >= 64 {
                            recent_vid_seqs.pop_front();
                        }
                        recent_vid_seqs.push_back(key);
                    }
                }
                if let Some(ref h) = parsed_h {
                    if pt == 112 {
                        rx_audio.update(h.seq);
                        peer_ssrc = h.ssrc;
                    } else if matches!(pt, 96 | 97 | VIDEO_PT_FRAG | 121 | 122) {
                        if ctdozlite_native_video_ingress::recovery::is_primary_stream(primary_video_ssrc, h.ssrc)
                            && rx_video.update(h.seq)
                        {
                            pli_gap = true;
                        }
                        peer_ssrc = h.ssrc;
                    }
                }
                static LOGGED_RX: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(0);
                let cnt = LOGGED_RX.fetch_add(1, Ordering::Relaxed);
                if cnt < 16 || cnt % 100 == 0 {
                    crate::call::trace_line(
                        "RTP<",
                        format!("from={peer_s} len={n} outer=0x{:02x} pt={pt}", raw_pkt[0]),
                    );
                }
                let is_group_sfu = rtp_addr.ends_with(":3000") || rtcp_addr.ends_with(":3500");
                if pt == 112 {
                    let dec_payload: Option<Vec<u8>> = if is_group_sfu {
                        if let Some(ref srtp) = srtp_ctx {
                            srtp.decrypt_rtp_payload(inner_rtp)
                        } else {
                            extract_rtp_opus_payload(inner_rtp).map(|s| s.to_vec())
                        }
                    } else {
                        extract_rtp_opus_payload(inner_rtp).map(|s| s.to_vec())
                    };
                    if let Some(payload) = dec_payload.as_deref() {
                        let mut pcm = vec![0f32; FRAME_SAMPLES];
                        if decoder.decode_float(payload, &mut pcm, false).is_ok() {
                            let r_peak = pcm.iter().fold(0.0_f32, |m, v| m.max(v.abs()));
                            REMOTE_AUDIO_ACTIVE.store(r_peak > 0.025, Ordering::Relaxed);
                            push_peer_bridge_audio(slot_idx, &pcm);
                            if let Ok(mut b) = output_buf.lock() {
                                b.extend_from_slice(&pcm);
                            }
                        }
                    }
                } else if matches!(pt, 96 | 97 | VIDEO_PT_FRAG | 121 | 122) || raw_pkt[0] == 0x0E {
                    let pkt_ssrc = parsed_h.as_ref().map(|h| h.ssrc).unwrap_or(0);
                    let dec_vid_payload: Option<Vec<u8>> = if is_group_sfu {
                        if let Some(ref srtp) = srtp_ctx {
                            srtp.decrypt_rtp_payload(inner_rtp)
                        } else {
                            extract_rtp_opus_payload(inner_rtp).map(|s| s.to_vec())
                        }
                    } else {
                        extract_rtp_opus_payload(inner_rtp).map(|s| s.to_vec())
                    };
                    if primary_video_ssrc == 0 || pkt_ssrc == 0 || pkt_ssrc == primary_video_ssrc {
                        if pkt_ssrc != 0 {
                            primary_video_ssrc = pkt_ssrc;
                        }
                        last_primary_vid_rx = Some(std::time::Instant::now());
                        if let Some(payload) = dec_vid_payload.as_deref() {
                            let _ = ctdozlite_native_video_ingress::receiver::receive_packet(&mut video_ingress, &h264_queue, inner_rtp, payload);
                        }
                    } else if slot_idx == 0 {
                        let stream_pos = extra_vid_streams
                            .iter()
                            .position(|(ssrc, _, _, _, _)| *ssrc == pkt_ssrc);
                        let idx = if let Some(pos) = stream_pos {
                            Some(pos)
                        } else if extra_vid_streams.len() < 5 {
                            if let (Some(tx), Some(ctx)) =
                                (gui_tx_extra.clone(), egui_ctx_extra.clone())
                            {
                                let stream_num = extra_vid_streams.len() + 1;
                                let tex_key = format!("call_remote_video_{stream_num}");
                                let tex_key_cl = tex_key.clone();
                                let queue = Arc::new(ctdozlite_native_video_ingress::decode_queue::DecodeQueue::default());
                                let decoder_queue = queue.clone();
                                let stop_vn = stop.clone();
                                thread::spawn(move || {
                                    run_native_h264_decoder(stop_vn, decoder_queue, tx, ctx, tex_key_cl, video_generation);
                                });
                                extra_vid_streams.push((
                                    pkt_ssrc,
                                    tex_key,
                                    ctdozlite_native_video_ingress::ingress::VideoIngress::new(),
                                    queue,
                                    None,
                                ));
                                Some(extra_vid_streams.len() - 1)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(i) = idx {
                            if let Some(payload) = dec_vid_payload.as_deref() {
                                let (_, _, ref mut ingress, ref queue, ref mut last_rx) =
                                    extra_vid_streams[i];
                                *last_rx = Some(std::time::Instant::now());
                                let _ = ctdozlite_native_video_ingress::receiver::receive_packet(ingress, queue, inner_rtp, payload);
                            }
                        }
                    }
                }
            }
        }
        // Clear frozen remote video texture if a peer stops sending video RTP for > 1.8s (camera turned off)
        if let Some(t) = last_primary_vid_rx {
            if t.elapsed() >= Duration::from_millis(1800) {
                last_primary_vid_rx = None;
                video_ingress.reset();
                h264_queue.reset();
                let pri_key = if slot_idx == 0 {
                    "call_remote_video".to_string()
                } else {
                    format!("call_remote_video_{slot_idx}")
                };
                if let Some(gui) = &gui_tx_extra { gui.clear_video_frame(video_generation, &pri_key); }
            }
        }
        for (_, tex_key, ingress, queue, last_rx) in &mut extra_vid_streams {
            if let Some(t) = *last_rx {
                if t.elapsed() >= Duration::from_millis(1800) {
                    *last_rx = None;
                    ingress.reset();
                    queue.reset();
                    if let Some(gui) = &gui_tx_extra { gui.clear_video_frame(video_generation, tex_key); }
                }
            }
        }
        wl.tick();
        // Live log (call at 18:28 UTC): the peer sent only P frames, no SPS/IDR ever arrived, ffmpeg printed
        // "non-existing PPS 0 referenced" for all of them and decoded 0 frames; we never sent a PLI back.
        let pli_targets = if last_pli.elapsed() >= Duration::from_millis(500) {
            ctdozlite_native_video_ingress::recovery::keyframe_targets(
                primary_video_ssrc,
                peer_ssrc,
                !video_synced.load(Ordering::Acquire) || pli_gap,
                extra_vid_streams.iter().map(|(stream, _, _, queue, last_rx)| {
                    (*stream, last_rx.is_some(), queue.synced.load(Ordering::Acquire))
                }),
            )
        } else {
            Vec::new()
        };
        if (is_video || cam_enabled.load(Ordering::Relaxed))
            && decoder_active
            && (rx_video.started || rx_audio.started)
            && !pli_targets.is_empty()
            && last_pli.elapsed() >= Duration::from_millis(500)
        {
            last_pli = std::time::Instant::now();
            pli_gap = false;
            if let (Some(ref rtcp_s), Some(target)) = (&udp_rtcp_sock, rtcp_sock_addr) {
                let rtcp_sender = udp_rtp_sock.as_ref().unwrap_or(rtcp_s);
                for requested_ssrc in pli_targets {
                    // Compound packet: empty RR first (RFC 3550 6.1), then the PLI.
                    let mut pkt = vec![0x80u8, 201, 0, 1];
                    pkt.extend_from_slice(&ssrc.to_be_bytes());
                    pkt.extend_from_slice(&build_pli(ssrc, requested_ssrc));
                    if relay_token != 0 {
                        let rtcp_type: u8 = 0x0F; // `ZRTPPacket::initZRTPPacketVideo` (`isRtcp=true`)
                        let mut wire = Vec::with_capacity(5 + pkt.len());
                        wire.push(rtcp_type);
                        wire.extend_from_slice(&relay_token.to_le_bytes());
                        wire.extend_from_slice(&pkt);
                        send_dgram(rtcp_sender, &wire, target, &mut txs);
                        if let Some(rtarget) = rtp_sock_addr {
                            if rtarget != target {
                                send_dgram(rtcp_sender, &wire, rtarget, &mut txs);
                            }
                        }
                        wl.rtcp(
                            ">",
                            crate::voip_log::Via::RtcpSock,
                            rtcp_type,
                            wire.len(),
                            &rtcp_addr,
                            &pkt,
                        );
                    } else {
                        send_dgram(rtcp_sender, &pkt, target, &mut txs);
                        wl.rtcp(
                            ">",
                            crate::voip_log::Via::RtcpSock,
                            pkt[0],
                            pkt.len(),
                            &rtcp_addr,
                            &pkt,
                        );
                    }
                    pli_sent += 1;
                }
            }
        }
        let gap = last_iter.elapsed();
        last_iter = std::time::Instant::now();
        if gap > max_loop_gap {
            max_loop_gap = gap;
        }
        if last_txst.elapsed() >= Duration::from_secs(5) {
            last_txst = std::time::Instant::now();
            crate::voip_log::line(
                "TXST",
                format!(
                    "sent_ok={} would_block={} short={} err={} last_err={} max_loop_gap_ms={} pli_sent={} video_synced={}",
                    txs.ok,
                    txs.would_block,
                    txs.short,
                    txs.err,
                    txs.last_err.as_deref().unwrap_or("-"),
                    max_loop_gap.as_millis(),
                    pli_sent,
                    video_synced.load(Ordering::Relaxed)
                ),
            );
            max_loop_gap = Duration::ZERO;
        }
        thread::sleep(Duration::from_millis(5));
    }
    crate::voip_log::line("CALL", "media stop");

    drop(input_stream);
    drop(output_stream);
}

fn run_native_h264_decoder(
    stop: Arc<AtomicBool>,
    queue: Arc<ctdozlite_native_video_ingress::decode_queue::DecodeQueue>,
    gui_tx: VideoFrameTx,
    _egui_ctx: eframe::egui::Context,
    tex_key: String,
    generation: u64,
) {
    let mut decoder = match ctdozlite_native_video_codec::VideoDecoder::new() {
        Ok(decoder) => decoder,
        Err(error) => {
            crate::voip_log::line("VDEC", format!("native decoder initialization failed: {error}"));
            return;
        }
    };
    while !stop.load(Ordering::Acquire) {
        let (reset, unit) = queue.pop(Duration::from_millis(100));
        if reset {
            if let Err(error) = decoder.reset() {
                crate::voip_log::line("VDEC", format!("native decoder reset failed: {error}"));
                break;
            }
        }
        let Some(unit) = unit else { continue; };
        match decoder.decode(&unit) {
            Ok(Some(frame)) => {
                let image = eframe::egui::ColorImage::from_rgba_unmultiplied(
                    [frame.width, frame.height], &frame.rgba,
                );
                queue.commit_frame(|| {
                    gui_tx.send_video_frame(generation, &tex_key, image);
                });
            }
            Ok(None) => {}
            Err(error) => {
                crate::voip_log::line("VDEC", format!("native decoder rejected access unit: {error}"));
                queue.reset();
            }
        }
    }
    queue.reset();
}

/// Play a pleasant, zero-latency Zalo-style two-tone notification chime (`E5` -> `B5`) via a warm background thread.
pub fn play_notification_chime() {
    static CHIME_TX: std::sync::OnceLock<std::sync::mpsc::SyncSender<()>> =
        std::sync::OnceLock::new();
    let tx = CHIME_TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        thread::spawn(move || {
            let host = cpal::default_host();
            while rx.recv().is_ok() {
                let Some(out_dev) = host.default_output_device() else {
                    continue;
                };
                let Ok(cfg) = out_dev.default_output_config() else {
                    continue;
                };
                let sr = cfg.sample_rate().0 as f32;
                let ch = cfg.channels() as usize;
                let stream_cfg: cpal::StreamConfig = cfg.into();
                let sample_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let idx_cl = sample_idx.clone();
                let total_samples = (sr * 0.21) as usize;
                let split_sample = (sr * 0.075) as usize;

                if let Ok(stream) = out_dev.build_output_stream(
                    &stream_cfg,
                    move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                        for frame in data.chunks_mut(ch) {
                            let i = idx_cl.fetch_add(1, Ordering::Relaxed);
                            let val = if i < total_samples {
                                let t = i as f32 / sr;
                                let (freq, local_t, dur) = if i < split_sample {
                                    (659.25_f32, t, 0.075_f32)
                                } else {
                                    (987.77_f32, (i - split_sample) as f32 / sr, 0.135_f32)
                                };
                                let env = ((local_t / 0.005).min(1.0))
                                    * (1.0 - (local_t / dur).clamp(0.0, 1.0)).powi(2);
                                let fundamental = (2.0 * std::f32::consts::PI * freq * t).sin();
                                let harmonic =
                                    (2.0 * std::f32::consts::PI * (freq * 2.0) * t).sin() * 0.25;
                                (fundamental + harmonic) * 0.20 * env
                            } else {
                                0.0
                            };
                            for s in frame.iter_mut() {
                                *s = val;
                            }
                        }
                    },
                    |_| {},
                    None,
                ) {
                    if stream.play().is_ok() {
                        thread::sleep(Duration::from_millis(220));
                    }
                }
            }
        });
        tx
    });
    let _ = tx.try_send(());
}
