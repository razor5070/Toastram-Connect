//! Contract V2 frames (ToastRAM docs/SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md,
//! section 4.2): a 6-byte header (type, flags, big-endian u32 length) and
//! the payload. The decoder never sizes a buffer from a peer's value: a
//! length above the cap is an error before anything is allocated.

pub const META: u8 = 0x01;
pub const DATA: u8 = 0x02;
pub const MSG: u8 = 0x03;
pub const END: u8 = 0x04;
pub const STATUS: u8 = 0x05;
pub const CANCEL: u8 = 0x06;
pub const KEEPALIVE: u8 = 0x07;
pub const PROGRESS: u8 = 0x08;

pub const CONTINUES: u8 = 0x01;
pub const IGNORABLE: u8 = 0x02;

pub const HEADER: usize = 6;
/// The SDK's own frame cap (section 9.5), whatever a server advertises.
pub const MAX_FRAME: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn known(&self) -> bool {
        (META..=PROGRESS).contains(&self.kind)
    }
    pub fn ignorable(&self) -> bool {
        self.flags & IGNORABLE != 0
    }
    pub fn continues(&self) -> bool {
        self.flags & CONTINUES != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A declared length above the cap.
    TooLarge,
    /// An unknown frame type without IGNORABLE.
    Unknown,
}

/// One frame. `payload.len()` must fit the cap; callers split larger data.
pub fn encode(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() <= MAX_FRAME);
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse one whole frame (the WebSocket binding: one message, one frame).
pub fn decode_one(bytes: &[u8], cap: usize) -> Result<Frame, FrameError> {
    let mut decoder = Decoder::new(cap);
    decoder.push(bytes)?;
    match decoder.next_frame()? {
        Some(frame) if decoder.buffered() == 0 => Ok(frame),
        _ => Err(FrameError::TooLarge),
    }
}

/// Incremental decoder for a byte stream (the POST binding).
pub struct Decoder {
    buffer: Vec<u8>,
    start: usize,
    cap: usize,
}

impl Decoder {
    pub fn new(cap: usize) -> Self {
        Self {
            buffer: Vec::new(),
            start: 0,
            cap: cap.min(MAX_FRAME),
        }
    }

    pub fn buffered(&self) -> usize {
        self.buffer.len() - self.start
    }

    /// Add bytes. Refuses to hold more than one frame's worth unparsed.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if self.start > 0 && self.start * 2 >= self.buffer.len() {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        // Callers drain whole frames after every push, so what is left is at
        // most one partial frame.
        if self.buffered() > self.cap + HEADER {
            return Err(FrameError::TooLarge);
        }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }

    /// The next whole frame, or None until more bytes arrive. Unknown
    /// IGNORABLE frames are returned too; the caller skips them.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        let rest = &self.buffer[self.start..];
        if rest.len() < HEADER {
            return Ok(None);
        }
        let length = u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize;
        if length > self.cap {
            return Err(FrameError::TooLarge);
        }
        let end = HEADER.checked_add(length).ok_or(FrameError::TooLarge)?;
        if rest.len() < end {
            return Ok(None);
        }
        let frame = Frame {
            kind: rest[0],
            flags: rest[1],
            payload: rest[HEADER..end].to_vec(),
        };
        self.start += end;
        if !frame.known() && !frame.ignorable() {
            return Err(FrameError::Unknown);
        }
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_in_pieces() {
        let mut wire = encode(META, 0, br#"{"a":1}"#);
        wire.extend(encode(DATA, 0, &[7u8; 70_000]));
        wire.extend(encode(END, 0, b""));
        let mut decoder = Decoder::new(MAX_FRAME);
        let mut frames = Vec::new();
        for piece in wire.chunks(997) {
            decoder.push(piece).unwrap();
            while let Some(frame) = decoder.next_frame().unwrap() {
                frames.push(frame);
            }
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[1].payload.len(), 70_000);
        assert_eq!(frames[2].kind, END);
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn caps_and_unknown_types() {
        let mut decoder = Decoder::new(16);
        decoder.push(&encode(DATA, 0, &[0u8; 17])).unwrap();
        assert_eq!(decoder.next_frame(), Err(FrameError::TooLarge));

        let mut decoder = Decoder::new(MAX_FRAME);
        decoder.push(&encode(0x41, IGNORABLE, b"x")).unwrap();
        assert!(!decoder.next_frame().unwrap().unwrap().known());
        decoder.push(&encode(0x41, 0, b"x")).unwrap();
        assert_eq!(decoder.next_frame(), Err(FrameError::Unknown));
    }

    #[test]
    fn a_huge_declared_length_allocates_nothing() {
        let mut header = vec![DATA, 0];
        header.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_one(&header, MAX_FRAME), Err(FrameError::TooLarge));
    }

    #[test]
    fn flags() {
        let frame = decode_one(&encode(MSG, CONTINUES | 0x80, b"ab"), MAX_FRAME).unwrap();
        assert!(frame.continues() && !frame.ignorable());
    }
}
