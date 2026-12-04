use ctdozlite_native_video_ingress::{
    decode_queue::DecodeQueue, ingress::VideoIngress, receiver::receive_packet,
};
use std::time::Duration;

fn packet(seq: u16, ts: u32, marker: bool) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[0] = 0x80;
    p[1] = 97 | if marker { 0x80 } else { 0 };
    p[2..4].copy_from_slice(&seq.to_be_bytes());
    p[4..8].copy_from_slice(&ts.to_be_bytes());
    p
}

#[test]
fn loss_discards_partial_frame_and_retains_new_recovery_unit() {
    let mut ingress = VideoIngress::new();
    let queue = DecodeQueue::default();
    receive_packet(
        &mut ingress,
        &queue,
        &packet(1, 1, false),
        &[0x1c, 0x80, 0, 0, 1, 0x65],
    )
    .unwrap();
    assert!(receive_packet(
        &mut ingress,
        &queue,
        &packet(3, 2, true),
        &[0, 0, 1, 0x65, 3]
    )
    .is_err());
    let (reset, unit) = queue.pop(Duration::ZERO);
    assert!(reset);
    assert_eq!(unit, Some(vec![0, 0, 1, 0x65, 3]));
}

#[test]
fn short_header_resets_prior_queued_data() {
    let mut ingress = VideoIngress::new();
    let queue = DecodeQueue::default();
    queue.push(vec![1]);
    assert!(receive_packet(&mut ingress, &queue, &[0; 5], &[1]).is_err());
    assert_eq!(queue.pop(Duration::ZERO), (true, None));
}

#[test]
fn reset_before_publication_rejects_decoded_frame() {
    let queue = DecodeQueue::default();
    queue.push(vec![1]);
    assert_eq!(queue.pop(Duration::ZERO), (false, Some(vec![1])));
    queue.reset();
    let mut published = false;
    assert!(!queue.commit_frame(|| published = true));
    assert!(!published);
    assert_eq!(queue.pop(Duration::ZERO), (true, None));
    assert!(queue.commit_frame(|| published = true));
    assert!(published);
}

#[test]
fn reset_waits_until_frame_publication_finishes() {
    use std::{
        sync::{mpsc, Arc},
        thread,
    };
    let queue = Arc::new(DecodeQueue::default());
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let publisher_queue = queue.clone();
    let publisher = thread::spawn(move || {
        assert!(publisher_queue.commit_frame(|| {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
    });
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let (attempt_tx, attempt_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    let resetting_queue = queue.clone();
    let resetter = thread::spawn(move || {
        attempt_tx.send(()).unwrap();
        resetting_queue.reset();
        finished_tx.send(()).unwrap();
    });
    attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(finished_rx.recv_timeout(Duration::from_millis(50)).is_err());
    release_tx.send(()).unwrap();
    publisher.join().unwrap();
    finished_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    resetter.join().unwrap();
    assert_eq!(queue.pop(Duration::ZERO), (true, None));
}
