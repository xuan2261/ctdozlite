//! Assemble RTP video packets and invalidate queued references on loss.
use crate::{decode_queue::DecodeQueue, ingress::VideoIngress};

/// Submit a decrypted RTP payload for assembly and decoding.
///
/// # Errors
/// Returns an error on a truncated header or invalid packet. The queue is reset;
/// a valid recovery unit in the same packet is retained when possible.
pub fn receive_packet(
    ingress: &mut VideoIngress,
    queue: &DecodeQueue,
    rtp: &[u8],
    payload: &[u8],
) -> anyhow::Result<()> {
    if rtp.len() < 12 {
        ingress.reset();
        queue.reset();
        anyhow::bail!("truncated video RTP header");
    }
    let sequence = u16::from_be_bytes([rtp[2], rtp[3]]);
    let timestamp = u32::from_be_bytes([rtp[4], rtp[5], rtp[6], rtp[7]]);
    let marker = rtp[1] & 0x80 != 0;
    match ingress.push(sequence, timestamp, marker, payload) {
        Ok(Some(unit)) => {
            queue.push(unit);
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => {
            queue.reset();
            ingress.reset();
            if let Ok(Some(unit)) = ingress.push(sequence, timestamp, marker, payload) {
                queue.push(unit);
            }
            Err(error)
        }
    }
}
