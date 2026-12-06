//! Friendship status cache refresh policy and friend-accept notice detection.
use std::time::Duration;
use zalo_rust::chat::FriendshipStatus;
use zalo_rust::friend_status::{
    is_friend_accept_notice, needs_refresh, NON_FRIEND_RECHECK_INTERVAL,
};

#[test]
fn needs_refresh_when_status_never_fetched() {
    assert!(needs_refresh(None, None));
}

#[test]
fn needs_refresh_never_for_friend() {
    let old = Some(Duration::from_secs(86_400));
    assert!(!needs_refresh(Some(FriendshipStatus::Friend), old));
}

#[test]
fn needs_refresh_for_pending_only_after_interval() {
    let fresh = Some(NON_FRIEND_RECHECK_INTERVAL - Duration::from_secs(1));
    let stale = Some(NON_FRIEND_RECHECK_INTERVAL);
    for status in [
        FriendshipStatus::OutgoingPending,
        FriendshipStatus::IncomingPending,
        FriendshipStatus::Stranger,
        FriendshipStatus::Unknown,
    ] {
        assert!(!needs_refresh(Some(status), fresh), "{status:?} fresh");
        assert!(needs_refresh(Some(status), stale), "{status:?} stale");
    }
}

#[test]
fn friend_accept_notice_matches_known_texts() {
    assert!(is_friend_accept_notice(
        "Bạn vừa kết bạn với Nguyễn Trúc Vy"
    ));
    assert!(is_friend_accept_notice("Bạn và Vy đã trở thành bạn bè"));
}

#[test]
fn friend_accept_notice_ignores_ordinary_chat() {
    assert!(!is_friend_accept_notice("ok mình kết bạn nhé"));
    assert!(!is_friend_accept_notice("Đã gửi lời mời kết bạn"));
}

#[test]
fn failed_check_without_status_waits_for_the_interval() {
    let fresh = Some(NON_FRIEND_RECHECK_INTERVAL - Duration::from_secs(1));
    assert!(!needs_refresh(None, fresh));
    assert!(needs_refresh(None, Some(NON_FRIEND_RECHECK_INTERVAL)));
}
