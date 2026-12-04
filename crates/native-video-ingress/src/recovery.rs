//! Select keyframe recovery targets for independent video streams.

/// Identify packets belonging to the primary stream before or after its first SSRC is known.
pub fn is_primary_stream(primary_ssrc: u32, packet_ssrc: u32) -> bool {
    primary_ssrc == 0 || packet_ssrc == primary_ssrc
}

/// Return each active SSRC that needs a keyframe once, with a fallback for the primary stream.
pub fn keyframe_targets(
    primary_ssrc: u32,
    peer_ssrc: u32,
    primary_needs_recovery: bool,
    extra_streams: impl IntoIterator<Item = (u32, bool, bool)>,
) -> Vec<u32> {
    let mut targets = Vec::new();
    if primary_needs_recovery {
        let target = if primary_ssrc != 0 {
            primary_ssrc
        } else {
            peer_ssrc
        };
        if target != 0 {
            targets.push(target);
        }
    }
    for (ssrc, active, synced) in extra_streams {
        if active && !synced && ssrc != 0 && !targets.contains(&ssrc) {
            targets.push(ssrc);
        }
    }
    targets
}
