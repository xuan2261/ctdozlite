#[test]
fn video_frames_are_bounded_and_old_calls_cannot_overwrite_new_frames() {
    use super::{GuiEvent, GuiTx};
    use eframe::egui::{Color32, ColorImage, Context};
    let (sender, receiver) = std::sync::mpsc::channel();
    let tx = GuiTx::new(sender, Context::default());
    let old = tx.begin_video_generation();
    let frame = |color| ColorImage::new([1, 1], color);
    for _ in 0..100 {
        assert!(tx.send_video_frame(old, "call_local_video", frame(Color32::RED)));
    }
    let GuiEvent::VideoFramesReady(mailbox) = receiver.try_recv().unwrap() else {
        panic!("expected video frame wake");
    };
    assert!(receiver.try_recv().is_err());
    let frames = {
        let mut state = mailbox.state.lock().unwrap();
        state.notification_pending = false;
        std::mem::take(&mut state.frames)
    };
    assert_eq!(frames.len(), 1);
    assert_eq!(frames["call_local_video"].pixels, [Color32::RED]);

    let current = tx.begin_video_generation();
    assert!(!tx.send_video_frame(old, "call_local_video", frame(Color32::RED)));
    tx.end_video_generation(old);
    assert!(tx.send_video_frame(current, "call_local_video", frame(Color32::BLUE)));
    let GuiEvent::VideoFramesReady(mailbox) = receiver.try_recv().unwrap() else {
        panic!("expected new-call wake");
    };
    let frames = {
        let mut state = mailbox.state.lock().unwrap();
        state.notification_pending = false;
        std::mem::take(&mut state.frames)
    };
    assert_eq!(frames["call_local_video"].pixels, [Color32::BLUE]);
}
