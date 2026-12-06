//! Cache policy for per-user friendship status shown in the chat header.
//!
//! The status is fetched once per conversation, so without an invalidation rule a pending
//! invitation that the other side accepted would stay "pending" until the app restarts.
use crate::chat::FriendshipStatus;
use std::time::Duration;

/// How long a non-friend status stays trusted while its conversation is open.
pub const NON_FRIEND_RECHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Decides whether the cached `status` (last confirmed `age` ago) must be fetched again.
///
/// `Friend` is final for the session. Everything else (pending, stranger, unknown, or a
/// failed check with no status) can flip at any moment, so it is re-checked once the last
/// attempt is older than the interval; a user never checked at all is fetched at once.
pub fn needs_refresh(status: Option<FriendshipStatus>, age: Option<Duration>) -> bool {
    match (status, age) {
        (_, None) => true,
        (Some(FriendshipStatus::Friend), _) => false,
        (_, Some(age)) => age >= NON_FRIEND_RECHECK_INTERVAL,
    }
}

/// Recognises the system notice Zalo inserts when a friend request is accepted.
///
/// The wire message carries no structured friend-accept field in our captures, so this
/// matches the visible Vietnamese text. A match only triggers a status re-check against the
/// server; it never sets `Friend` by itself, so a spoofed text cannot fake the state.
pub fn is_friend_accept_notice(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("Bạn vừa kết bạn với")
        || (text.starts_with("Bạn và ") && text.ends_with("đã trở thành bạn bè"))
}
