# Native call-video receive path

The receive path retains the Zalo `1c` fragmentation and RTP packet handling described in [08_video_call.md](08_video_call.md). It assembles each SSRC separately, uses bounded decoder queues, and requests a keyframe for each active stream that loses synchronization. The existing send-side packet format is unchanged. The native decoder rejects visible frames above 1920×1080 and access units above 1 MiB.

Automated verification: `cargo test --locked --manifest-path crates/native-video-ingress/Cargo.toml` covers sequence gaps, recovery units, queue reset, concurrent frame publication, per-stream keyframe targets, and an OpenH264 encode/fragment/reassemble/decode round trip.

Live direct, relay, and multi-party calls still require device verification. Capture and local preview continue to use the existing FFmpeg path until the later capture integration.
