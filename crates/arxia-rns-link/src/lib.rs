//! The link between a standalone witness on a microcontroller and the
//! bridge that gives it a place in a Reticulum network.
//!
//! No Reticulum implementation runs on a microcontroller. The board
//! uses the one part of Reticulum it needs: **plain broadcast packets**.
//! Those are unencrypted and carry a fixed header, and they travel on
//! the same LoRa channel and settings as the network's RNodes. A bridge
//! on a Reticulum node sends and receives them through its own RNode. It
//! also answers for the witness on Reticulum: confirmation requests,
//! sync and announces. The witness's keys, its ledger and every decision
//! stay on the board.
//!
//! # On the air
//!
//! A LoRa frame is the RNode header byte followed by a Reticulum packet:
//!
//! ```text
//! [RNode header][0x08][hops][destination hash, 16][context 0x00][link frame]
//! ```
//!
//! - The RNode header has a random sequence in its high nibble, and bit
//!   0 set for a split packet. This link never splits, so a frame fits
//!   one 255-byte LoRa packet.
//! - `0x08` is a plain, broadcast, data packet with a single address.
//! - The destination hash is Reticulum's, for the names
//!   `arxia.mcu.NETWORK.down` (to the board) and `arxia.mcu.NETWORK.up`
//!   (to the bridge). It is computed on the bridge side and given to the
//!   board.
//!
//! # Link frames and messages
//!
//! ```text
//! [message id, u16][attempt, u8][index, u8][count, u8][data, up to 224 bytes]
//! ```
//!
//! A message is the data of its `count` frames in order. The attempt
//! byte makes every retransmission a different packet. Reticulum drops a
//! packet it has seen before, so a resent fragment that was identical
//! to the first would never arrive.
//!
//! A message to the board (**downlink**) is
//! `[kind][now, u32][request, u32][content]`, followed by the bridge's
//! Ed25519 signature over [`DOWN_DOMAIN`] and everything before it.
//! The board acts only on messages its commissioned bridge key signed.
//! The time in a downlink is the board's clock: it has no clock of its
//! own.
//!
//! A message from the board (**uplink**) is `[kind][request, u32][content]`.
//! It is not signed as a whole: what it carries is signed already
//! (confirmations, attestations), or is only status.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Plain, broadcast, data, single address.
pub const PLAIN_FLAGS: u8 = 0x08;
/// Reticulum header: flags, hops, destination hash, context.
pub const RNS_HEADER_LEN: usize = 2 + 16 + 1;
/// The RNode split flag in its header byte.
pub const RNODE_SPLIT: u8 = 0x01;
/// Link frame header: message id, attempt, index, count.
pub const FRAME_HEADER_LEN: usize = 5;
/// Data bytes per link frame, so that a frame fits one LoRa packet:
/// 1 + 19 + 5 + 224 = 249 bytes, below 255.
pub const FRAME_DATA: usize = 224;
/// Largest message: 255 frames.
pub const MAX_MESSAGE: usize = 255 * FRAME_DATA;
/// Signature domain of downlink messages.
pub const DOWN_DOMAIN: &[u8] = b"arxia-mcu-down-v1";

/// Downlink: confirm the payment in a bundle. Content: the bundle.
pub const DOWN_CONFIRM: u8 = 1;
/// Downlink: items of a peer's sync log. Content: peer key (32), then
/// items, each `[kind, u8][length, u16][data]` (kind 1 bundle, 2
/// proofs, 3 batch), then a final byte 1 if this completed a pull.
pub const DOWN_SYNC: u8 = 2;
/// Downlink: report status. No content.
pub const DOWN_STATUS: u8 = 3;

/// Uplink: confirmed. Content: confirmation record, then the 76-byte
/// freshness attestation.
pub const UP_CONFIRMED: u8 = 0x81;
/// Uplink: refused. Content: the reason, UTF-8.
pub const UP_REFUSED: u8 = 0x82;
/// Uplink: status. Content: key (32), synced at (u32), blocks (u32),
/// free heap (u32), epoch (u32).
pub const UP_STATUS: u8 = 0x83;
/// Uplink: sync items taken in. Content: peer key (32), items taken in
/// (u16), synced at (u32).
pub const UP_SYNCED: u8 = 0x84;

/// Why bytes heard on the air were not a link frame for us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Not a plain broadcast data packet, or too short.
    NotPlain,
    /// For another destination.
    OtherDestination,
    /// A split RNode packet (this link never sends one).
    Split,
    /// The link frame header is inconsistent.
    BadFrame,
    /// The message is too long for the link.
    TooLong,
    /// A downlink message whose signature does not verify.
    BadSignature,
}

/// Wrap a link frame for the air: RNode header byte `sequence` (its
/// high nibble), Reticulum header for `destination`, the frame.
pub fn air_frame(sequence: u8, destination: &[u8; 16], frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + RNS_HEADER_LEN + frame.len());
    out.push(sequence & 0xF0);
    out.push(PLAIN_FLAGS);
    out.push(0);
    out.extend_from_slice(destination);
    out.push(0);
    out.extend_from_slice(frame);
    out
}

/// The link frame in a LoRa packet heard on the air, if it is a plain
/// packet for `destination`.
///
/// # Errors
///
/// A [`LinkError`] for anything else; such packets are simply ignored.
pub fn from_air<'a>(packet: &'a [u8], destination: &[u8; 16]) -> Result<&'a [u8], LinkError> {
    let [header, rns @ ..] = packet else {
        return Err(LinkError::NotPlain);
    };
    if header & RNODE_SPLIT != 0 {
        return Err(LinkError::Split);
    }
    from_reticulum(rns, destination)
}

/// The link frame in a Reticulum packet (without the RNode byte).
///
/// # Errors
///
/// As [`from_air`].
pub fn from_reticulum<'a>(rns: &'a [u8], destination: &[u8; 16]) -> Result<&'a [u8], LinkError> {
    if rns.len() < RNS_HEADER_LEN || rns[0] != PLAIN_FLAGS || rns[18] != 0 {
        return Err(LinkError::NotPlain);
    }
    if &rns[2..18] != destination {
        return Err(LinkError::OtherDestination);
    }
    Ok(&rns[RNS_HEADER_LEN..])
}

/// Split a message into link frames.
///
/// # Errors
///
/// [`LinkError::TooLong`] above [`MAX_MESSAGE`] bytes.
pub fn frames(message_id: u16, attempt: u8, message: &[u8]) -> Result<Vec<Vec<u8>>, LinkError> {
    if message.len() > MAX_MESSAGE {
        return Err(LinkError::TooLong);
    }
    let parts: Vec<&[u8]> = if message.is_empty() {
        alloc::vec![&[][..]]
    } else {
        message.chunks(FRAME_DATA).collect()
    };
    let count = parts.len() as u8;
    Ok(parts
        .iter()
        .enumerate()
        .map(|(index, part)| {
            let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + part.len());
            frame.extend_from_slice(&message_id.to_be_bytes());
            frame.push(attempt);
            frame.push(index as u8);
            frame.push(count);
            frame.extend_from_slice(part);
            frame
        })
        .collect())
}

/// A message being collected: its frame count, and the frames held.
type Partial = (u8, Vec<Option<Vec<u8>>>);

/// The parts of a [`DOWN_SYNC`] message: peer key, items `(kind, data)`,
/// and whether the pull completed.
pub type SyncItems<'a> = ([u8; 32], Vec<(u8, &'a [u8])>, bool);

/// Collects link frames into messages. Frames of a message may arrive
/// in any order, from any attempt; repeats are harmless. At most
/// `capacity` messages are held incomplete; the oldest is dropped to
/// make room.
#[derive(Debug)]
pub struct Reassembler {
    capacity: usize,
    partial: BTreeMap<u16, Partial>,
    order: Vec<u16>,
    done: Vec<u16>,
}

impl Reassembler {
    /// A reassembler holding up to `capacity` incomplete messages.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            partial: BTreeMap::new(),
            order: Vec::new(),
            done: Vec::new(),
        }
    }

    /// Take in one link frame. Returns `(message id, message)` when this
    /// frame completes a message not completed before.
    ///
    /// # Errors
    ///
    /// [`LinkError::BadFrame`] for a frame that contradicts itself or
    /// earlier frames of its message.
    pub fn feed(&mut self, frame: &[u8]) -> Result<Option<(u16, Vec<u8>)>, LinkError> {
        if frame.len() < FRAME_HEADER_LEN {
            return Err(LinkError::BadFrame);
        }
        let id = u16::from_be_bytes([frame[0], frame[1]]);
        let (index, count) = (frame[3], frame[4]);
        let data = &frame[FRAME_HEADER_LEN..];
        if count == 0 || index >= count || data.len() > FRAME_DATA {
            return Err(LinkError::BadFrame);
        }
        if self.done.contains(&id) {
            return Ok(None);
        }
        if !self.partial.contains_key(&id) {
            if self.partial.len() >= self.capacity {
                let oldest = self.order.remove(0);
                self.partial.remove(&oldest);
            }
            self.partial
                .insert(id, (count, alloc::vec![None; usize::from(count)]));
            self.order.push(id);
        }
        let (held_count, parts) = self.partial.get_mut(&id).ok_or(LinkError::BadFrame)?;
        if *held_count != count {
            return Err(LinkError::BadFrame);
        }
        parts[usize::from(index)] = Some(data.to_vec());
        if parts.iter().all(Option::is_some) {
            let (_, parts) = self.partial.remove(&id).ok_or(LinkError::BadFrame)?;
            self.order.retain(|held| *held != id);
            self.done.push(id);
            if self.done.len() > 64 {
                self.done.remove(0);
            }
            let message = parts.into_iter().flatten().flatten().collect();
            return Ok(Some((id, message)));
        }
        Ok(None)
    }

    /// Forget that `id` was completed, so it can be taken in again (the
    /// sender reuses ids after 65,536 messages).
    pub fn forget(&mut self, id: u16) {
        self.done.retain(|held| *held != id);
    }
}

/// A downlink message, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downlink {
    /// What is asked.
    pub kind: u8,
    /// The bridge's clock (Unix seconds).
    pub now: u32,
    /// The request number the answer carries.
    pub request: u32,
    /// The content.
    pub content: Vec<u8>,
}

/// The bytes the bridge signs for a downlink message.
fn down_signed(kind: u8, now: u32, request: u32, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOWN_DOMAIN.len() + 9 + content.len());
    out.extend_from_slice(DOWN_DOMAIN);
    out.push(kind);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&request.to_be_bytes());
    out.extend_from_slice(content);
    out
}

impl Downlink {
    /// Encode and sign (the bridge side; also for tests).
    pub fn sign(&self, key: &ed25519_dalek::SigningKey) -> Vec<u8> {
        use ed25519_dalek::Signer;
        let signed = down_signed(self.kind, self.now, self.request, &self.content);
        let mut out = signed[DOWN_DOMAIN.len()..].to_vec();
        out.extend_from_slice(&key.sign(&signed).to_bytes());
        out
    }

    /// Decode a downlink message and check the bridge's signature.
    ///
    /// # Errors
    ///
    /// [`LinkError::BadFrame`] if too short; [`LinkError::BadSignature`]
    /// unless `bridge` signed exactly these bytes.
    pub fn open(message: &[u8], bridge: &[u8; 32]) -> Result<Self, LinkError> {
        if message.len() < 9 + 64 {
            return Err(LinkError::BadFrame);
        }
        let (body, signature) = message.split_at(message.len() - 64);
        let kind = body[0];
        let now = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
        let request = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
        let content = body[9..].to_vec();
        let mut sig = [0u8; 64];
        sig.copy_from_slice(signature);
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(bridge).map_err(|_| LinkError::BadSignature)?;
        key.verify_strict(
            &down_signed(kind, now, request, &content),
            &ed25519_dalek::Signature::from_bytes(&sig),
        )
        .map_err(|_| LinkError::BadSignature)?;
        Ok(Self {
            kind,
            now,
            request,
            content,
        })
    }
}

impl Downlink {
    /// As [`Downlink::open`], taking the message by value: the content is
    /// the same allocation, cut down, not a copy. On a board with a 98 KiB
    /// heap, an 11 KB message held twice matters.
    ///
    /// # Errors
    ///
    /// As [`Downlink::open`].
    pub fn open_vec(mut message: Vec<u8>, bridge: &[u8; 32]) -> Result<Self, LinkError> {
        if message.len() < 9 + 64 {
            return Err(LinkError::BadFrame);
        }
        let at = message.len() - 64;
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&message[at..]);
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(bridge).map_err(|_| LinkError::BadSignature)?;
        let mut signed = Vec::with_capacity(DOWN_DOMAIN.len() + at);
        signed.extend_from_slice(DOWN_DOMAIN);
        signed.extend_from_slice(&message[..at]);
        key.verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| LinkError::BadSignature)?;
        drop(signed);
        let kind = message[0];
        let now = u32::from_be_bytes([message[1], message[2], message[3], message[4]]);
        let request = u32::from_be_bytes([message[5], message[6], message[7], message[8]]);
        message.truncate(at);
        message.drain(..9);
        Ok(Self {
            kind,
            now,
            request,
            content: message,
        })
    }
}

/// An uplink message.
pub fn uplink(kind: u8, request: u32, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + content.len());
    out.push(kind);
    out.extend_from_slice(&request.to_be_bytes());
    out.extend_from_slice(content);
    out
}

/// The items of a [`DOWN_SYNC`] message: peer key, items `(kind,
/// data)`, and whether the pull completed.
///
/// # Errors
///
/// [`LinkError::BadFrame`] if the content does not parse.
pub fn sync_items(content: &[u8]) -> Result<SyncItems<'_>, LinkError> {
    if content.len() < 33 {
        return Err(LinkError::BadFrame);
    }
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&content[..32]);
    let complete = content[content.len() - 1] == 1;
    let mut rest = &content[32..content.len() - 1];
    let mut items = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(LinkError::BadFrame);
        }
        let kind = rest[0];
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let data = rest.get(3..3 + len).ok_or(LinkError::BadFrame)?;
        items.push((kind, data));
        rest = &rest[3 + len..];
    }
    Ok((peer, items, complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    const DEST: [u8; 16] = [0xd1; 16];

    #[test]
    fn a_message_crosses_the_air_in_frames_that_fit_a_lora_packet() {
        let message: Vec<u8> = (0..2_700u32).map(|i| i as u8).collect();
        let frames = frames(7, 0, &message).unwrap();
        assert_eq!(frames.len(), 13);
        let mut r = Reassembler::new(4);
        let mut got = None;
        for (i, frame) in frames.iter().enumerate().rev() {
            let on_air = air_frame((i as u8) << 4, &DEST, frame);
            assert!(on_air.len() <= 255);
            let heard = from_air(&on_air, &DEST).unwrap();
            if let Some(done) = r.feed(heard).unwrap() {
                got = Some(done);
            }
        }
        assert_eq!(got, Some((7, message.clone())));
        // A repeat of a completed message is not delivered twice.
        assert_eq!(r.feed(&frames[0]).unwrap(), None);
    }

    #[test]
    fn missing_frames_are_filled_in_by_a_later_attempt() {
        let message = alloc::vec![5u8; 600];
        let first = frames(9, 0, &message).unwrap();
        let second = frames(9, 1, &message).unwrap();
        assert_ne!(first[0], second[0], "an attempt is a different packet");
        let mut r = Reassembler::new(4);
        assert_eq!(r.feed(&first[0]).unwrap(), None);
        assert_eq!(r.feed(&first[2]).unwrap(), None);
        assert_eq!(r.feed(&second[1]).unwrap(), Some((9, message)));
    }

    #[test]
    fn other_packets_are_not_link_frames() {
        let frame = frames(1, 0, b"x").unwrap().remove(0);
        let on_air = air_frame(0x30, &DEST, &frame);
        assert_eq!(
            from_air(&on_air, &[0u8; 16]),
            Err(LinkError::OtherDestination)
        );
        let mut split = on_air.clone();
        split[0] |= RNODE_SPLIT;
        assert_eq!(from_air(&split, &DEST), Err(LinkError::Split));
        let mut linked = on_air.clone();
        linked[1] = 0x00;
        assert_eq!(from_air(&linked, &DEST), Err(LinkError::NotPlain));
        let mut r = Reassembler::new(1);
        assert_eq!(r.feed(&[0, 1, 0, 3, 3]), Err(LinkError::BadFrame));
        assert_eq!(r.feed(&[0, 1, 0, 0, 2]), Ok(None));
        assert_eq!(
            r.feed(&[0, 1, 0, 1, 3]),
            Err(LinkError::BadFrame),
            "count changed"
        );
    }

    #[test]
    fn only_the_commissioned_bridge_is_obeyed() {
        let bridge = SigningKey::from_bytes(&[9u8; 32]);
        let down = Downlink {
            kind: DOWN_CONFIRM,
            now: 1_800_000_000,
            request: 42,
            content: alloc::vec![1, 2, 3],
        };
        let message = down.sign(&bridge);
        let public = bridge.verifying_key().to_bytes();
        assert_eq!(Downlink::open(&message, &public), Ok(down.clone()));
        assert_eq!(Downlink::open_vec(message.clone(), &public), Ok(down));
        let mut tampered = message.clone();
        tampered[2] ^= 1;
        assert_eq!(
            Downlink::open(&tampered, &public),
            Err(LinkError::BadSignature)
        );
        let other = SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            Downlink::open(&message, &other),
            Err(LinkError::BadSignature)
        );
    }

    #[test]
    fn sync_items_parse() {
        let mut content = [7u8; 32].to_vec();
        content.extend_from_slice(&[1, 0, 2, 0xaa, 0xbb, 3, 0, 1, 0xcc, 1]);
        let (peer, items, complete) = sync_items(&content).unwrap();
        assert_eq!(peer, [7u8; 32]);
        assert_eq!(items, alloc::vec![(1, &[0xaa, 0xbb][..]), (3, &[0xcc][..])]);
        assert!(complete);
    }

    /// The vector the Python side of the link (`arxia_rns.mcu`) is tested
    /// against: its bytes must be the same in both languages.
    #[test]
    fn cross_language_vector() {
        let bridge = SigningKey::from_bytes(&[9u8; 32]);
        let message = Downlink {
            kind: DOWN_STATUS,
            now: 1_800_000_000,
            request: 3,
            content: alloc::vec![],
        }
        .sign(&bridge);
        let frame = frames(0x0102, 1, &message).unwrap().remove(0);
        let air = air_frame(0x50, &DEST, &frame);
        assert_eq!(
            hex::encode(&air),
            VECTOR.trim(),
            "update arxia-rns tests/test_mcu_link.py with the new vector"
        );
    }

    const VECTOR: &str = include_str!("../vector.txt");
}
