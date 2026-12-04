use ctdozlite_native_video_ingress::recovery::{is_primary_stream, keyframe_targets};

#[test]
fn recovery_targets_only_unsynchronized_active_streams() {
    let extras = [(12, true, true), (13, false, false), (11, true, false)];
    assert_eq!(keyframe_targets(10, 11, false, extras), vec![11]);
    assert_eq!(keyframe_targets(10, 11, true, extras), vec![10, 11]);
    assert_eq!(keyframe_targets(0, 11, true, extras), vec![11]);
    assert!(keyframe_targets(0, 0, true, []).is_empty());
}

#[test]
fn secondary_stream_cannot_be_mistaken_for_primary() {
    assert!(is_primary_stream(0, 10));
    assert!(is_primary_stream(10, 10));
    assert!(!is_primary_stream(10, 11));
}
