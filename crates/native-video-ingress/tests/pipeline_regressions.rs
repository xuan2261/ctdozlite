use ctdozlite_native_video_codec::{VideoDecoder, VideoEncoder};
use ctdozlite_native_video_ingress::{
    decode_queue::DecodeQueue, ingress::VideoIngress, receiver::receive_packet,
};
use std::{sync::atomic::Ordering, time::Duration};

fn fragments(unit: &[u8]) -> Vec<Vec<u8>> {
    let chunks: Vec<_> = unit.chunks(78).collect();
    chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut p = vec![
                0x1c,
                (if i == 0 { 0x80 } else { 0 }) | (if i + 1 == chunks.len() { 0x40 } else { 0 }),
            ];
            p.extend_from_slice(chunk);
            p
        })
        .collect()
}

#[test]
fn encoded_video_recovers_after_a_lost_fragment() {
    let mut encoder = VideoEncoder::new().unwrap();
    let mut decoder = VideoDecoder::new().unwrap();
    let mut ingress = VideoIngress::new();
    let queue = DecodeQueue::default();
    let pixels: Vec<u8> = (0..320 * 240 * 3).map(|i| (i % 251) as u8).collect();
    let mut sequence = u16::MAX - 2;
    for frame in 0..3 {
        let unit = encoder.encode_rgb(&pixels, 320, 240, frame != 1).unwrap();
        let packets = fragments(&unit);
        assert!(packets.len() > 2);
        for (i, payload) in packets.iter().enumerate() {
            sequence = sequence.wrapping_add(1);
            if frame == 1 && i == 1 {
                continue;
            }
            let mut rtp = [0u8; 12];
            rtp[0] = 0x80;
            rtp[1] = 97 | if i + 1 == packets.len() { 0x80 } else { 0 };
            rtp[2..4].copy_from_slice(&sequence.to_be_bytes());
            rtp[4..8].copy_from_slice(&(frame * 6000u32).to_be_bytes());
            let _ = receive_packet(&mut ingress, &queue, &rtp, payload);
        }
        let (reset, assembled) = queue.pop(Duration::ZERO);
        if reset {
            decoder.reset().unwrap();
        }
        if frame == 1 {
            assert!(reset);
            assert!(assembled.is_none());
            assert!(!queue.synced.load(Ordering::Acquire));
        } else {
            let assembled = assembled.unwrap();
            assert_eq!(assembled, unit);
            let image = decoder.decode(&assembled).unwrap().unwrap();
            assert_eq!((image.width, image.height), (320, 240));
            assert!(queue.finish_frame());
        }
    }
}
