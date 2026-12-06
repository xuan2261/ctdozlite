//! The mention popup must claim Tab/arrows before the composer TextEdit processes them.
use eframe::egui::{self, Event, Key, Modifiers, RawInput};
use zalo_rust::mention_keys::{consume_mention_nav_keys, MentionNavKeys};

fn key_event(key: Key) -> Event {
    Event::Key {
        key,
        physical_key: Some(key),
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    }
}

/// Runs three frames (focus, settle, then `key`) over a multiline editor; returns the editor text and
/// the keys the popup claimed.
fn run_composer(key: Key, popup_open: bool, lock_focus: bool) -> (String, MentionNavKeys, bool) {
    let ctx = egui::Context::default();
    let mut text = String::from("@Tr");
    let id = egui::Id::new("composer");
    let mut claimed = MentionNavKeys::default();
    let mut focused = false;
    // Frame 0 requests focus, frame 1 lets the editor register its key filter, frame 2 types.
    for frame in 0..3 {
        let mut input = RawInput::default();
        if frame == 2 {
            input.events.push(key_event(key));
        }
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if frame == 2 && popup_open {
                    claimed = ui.input_mut(consume_mention_nav_keys);
                }
                let resp = ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .id(id)
                        .lock_focus(lock_focus),
                );
                focused = resp.has_focus();
                if frame == 0 {
                    resp.request_focus();
                }
            });
        });
    }
    (text, claimed, focused)
}

#[test]
fn tab_is_claimed_by_popup_and_not_inserted_when_popup_is_open() {
    let (text, claimed, focused) = run_composer(Key::Tab, true, true);
    assert!(claimed.tab);
    assert_eq!(text, "@Tr");
    assert!(
        focused,
        "composer must keep focus after the popup claims Tab"
    );
}

#[test]
fn tab_is_inserted_by_editor_when_popup_does_not_claim_it() {
    let (text, claimed, _) = run_composer(Key::Tab, false, true);
    assert!(!claimed.tab);
    assert!(
        text.contains('\t'),
        "editor should have received Tab: {text:?}"
    );
}

#[test]
fn tab_moves_focus_away_when_editor_does_not_lock_focus() {
    // Root cause of the bug: without `lock_focus`, egui turns Tab into focus traversal before
    // any widget code (including a post-render `key_pressed` check) runs.
    let (_, _, focused) = run_composer(Key::Tab, false, false);
    assert!(!focused);
}

#[test]
fn arrow_keys_are_claimed_separately() {
    let (_, down, _) = run_composer(Key::ArrowDown, true, true);
    assert!(down.down && !down.up && !down.tab);
    let (_, up, _) = run_composer(Key::ArrowUp, true, true);
    assert!(up.up && !up.down);
}

#[test]
fn shift_arrow_is_left_for_text_selection() {
    let ctx = egui::Context::default();
    let mut raw = RawInput::default();
    raw.events.push(Event::Key {
        key: Key::ArrowUp,
        physical_key: Some(Key::ArrowUp),
        pressed: true,
        repeat: false,
        modifiers: Modifiers::SHIFT,
    });
    let mut claimed = MentionNavKeys::default();
    let mut still_there = false;
    let _ = ctx.run(raw, |ctx| {
        claimed = ctx.input_mut(consume_mention_nav_keys);
        still_there = ctx.input(|i| {
            i.events.iter().any(|e| {
                matches!(
                    e,
                    Event::Key {
                        key: Key::ArrowUp,
                        ..
                    }
                )
            })
        });
    });
    assert!(!claimed.up, "Shift+Up must not move the popup selection");
    assert!(still_there, "Shift+Up must reach the editor");
}
