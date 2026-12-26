//! Standard VNC (RFB 3.3 to 3.8, RFC 6143): the handshake with a VNC
//! password or none, screen updates and input messages. This is what Screen
//! Sharing calls "Standard", and the only mode for servers that aren't Macs.
//!
//! Everything the server sends is untrusted: sizes are checked before
//! anything is allocated or written.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use des::Des;
use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use flate2::{Decompress, FlushDecompress};

use super::auth::AuthError;
use super::wire::{Cursor, be16, be32, read_u32, read_vec};
use crate::errors::Failure;

const SEC_NONE: u8 = 1;
const SEC_VNC: u8 = 2;

const ENC_RAW: i32 = 0;
const ENC_COPY_RECT: i32 = 1;
const ENC_ZRLE: i32 = 16;
const ENC_DESKTOP_SIZE: i32 = -223;
const ENC_LAST_RECT: i32 = -224;
const ENC_CURSOR: i32 = -239;
/// Most wanted first.
const ENCODINGS: [i32; 6] = [ENC_ZRLE, ENC_COPY_RECT, ENC_RAW, ENC_CURSOR, ENC_DESKTOP_SIZE, ENC_LAST_RECT];

/// Largest desktop side accepted: fits 8K, and the textures of most GPUs.
const MAX_SIDE: u16 = 8192;
const MAX_CURSOR_SIDE: u16 = 1024;
/// Longer clipboard texts are skipped.
const MAX_CUT_TEXT: u32 = 8 << 20;
const TILE: usize = 64;

/// Apple's own security types, which all want a user name.
pub fn is_apple_auth(t: u8) -> bool {
    (30..=36).contains(&t)
}

/// The VNC password response: DES under the password's first 8 bytes, each
/// with its bits reversed.
fn respond(password: &str, challenge: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 8];
    for (k, b) in key.iter_mut().zip(password.bytes()) {
        *k = b.reverse_bits();
    }
    let des = Des::new(GenericArray::from_slice(&key));
    let mut out = challenge.to_vec();
    for block in out.as_chunks_mut::<8>().0 {
        des.encrypt_block(GenericArray::from_mut_slice(block));
    }
    out
}

fn read_reason(s: &mut impl Read) -> Result<String> {
    let len = read_u32(s)?.min(4096) as usize;
    Ok(String::from_utf8_lossy(&read_vec(s, len)?).into_owned())
}

fn choose_security(types: &[u8], password: &str) -> Result<u8, Failure> {
    let has = |t| types.contains(&t);
    if has(SEC_VNC) && !password.is_empty() {
        Ok(SEC_VNC)
    } else if has(SEC_NONE) {
        Ok(SEC_NONE)
    } else if has(SEC_VNC) {
        Err(Failure::PasswordNeeded)
    } else if types.iter().any(|&t| is_apple_auth(t)) {
        Err(Failure::UserNeeded)
    } else {
        Err(Failure::NoVncAuth(types.to_vec()))
    }
}

/// Exchanges versions and logs in. Returns whether the server is a Mac.
pub fn authenticate(s: &mut (impl Read + Write), password: &str) -> Result<bool> {
    let banner = read_vec(s, 12)?;
    let number = |r: std::ops::Range<usize>| std::str::from_utf8(&banner[r]).ok()?.parse::<u32>().ok();
    let (Some(major), Some(minor)) = (number(4..7), number(8..11)) else {
        bail!("not a VNC server (banner {:?})", String::from_utf8_lossy(&banner));
    };
    ensure!(banner.starts_with(b"RFB "), "not a VNC server (banner {:?})", String::from_utf8_lossy(&banner));
    let version = match (major, minor) {
        (3, ..=6) => 3,
        (3, 7) => 7,
        _ => 8,
    };
    s.write_all(format!("RFB 003.00{version}\n").as_bytes())?;

    // Up to 3.6 the server picks; later ones offer a list.
    let types = if version == 3 {
        vec![read_u32(s)? as u8]
    } else {
        let n = read_vec(s, 1)?[0] as usize;
        read_vec(s, n)?
    };
    if matches!(types[..], [] | [0]) {
        return Err(Failure::ServerRefused(read_reason(s)?).into());
    }
    let chosen = choose_security(&types, password)?;
    if version != 3 {
        s.write_all(&[chosen])?;
    }
    if chosen == SEC_VNC {
        let challenge = read_vec(s, 16)?;
        s.write_all(&respond(password, &challenge))?;
    } else if version < 8 {
        return Ok(minor == 889); // No result follows.
    }
    match read_u32(s)? {
        0 => Ok(minor == 889),
        1 if chosen == SEC_VNC => Err(AuthError::Rejected(1).into()),
        code => {
            let reason = if version == 8 { read_reason(s)? } else { format!("security result {code}") };
            Err(Failure::ServerRefused(reason).into())
        }
    }
}

/// Finishes the handshake, sharing the desktop with other viewers, and
/// returns a decoder for what follows.
pub fn init(s: &mut (impl Read + Write)) -> Result<Decoder> {
    s.write_all(&[1])?;
    let head = read_vec(s, 24)?;
    // The name isn't used; it can be long but not absurd.
    let name_len = be32(&head, 20);
    ensure!(name_len <= 1 << 16, "desktop name of {name_len} bytes");
    read_vec(s, name_len as usize)?;
    let decoder = Decoder::new(be16(&head, 0), be16(&head, 2))?;
    s.write_all(&set_pixel_format())?;
    s.write_all(&set_encodings())?;
    Ok(decoder)
}

/// 32-bit pixels whose bytes are R, G, B and one unused.
fn set_pixel_format() -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0, 32, 24, 0, 1];
    for max in [255u16; 3] {
        m.extend_from_slice(&max.to_be_bytes());
    }
    m.extend_from_slice(&[0, 8, 16, 0, 0, 0]);
    m
}

fn set_encodings() -> Vec<u8> {
    let mut m = vec![2, 0];
    m.extend_from_slice(&(ENCODINGS.len() as u16).to_be_bytes());
    for e in ENCODINGS {
        m.extend_from_slice(&e.to_be_bytes());
    }
    m
}

pub fn pointer_event(buttons: u8, x: u16, y: u16) -> Vec<u8> {
    let mut m = vec![5, buttons];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    m
}

/// Clipboard text. The protocol only has Latin-1; the rest becomes `?`.
pub fn cut_text(text: &str) -> Vec<u8> {
    let latin1: Vec<u8> = text.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect();
    let mut m = vec![6, 0, 0, 0];
    m.extend_from_slice(&(latin1.len() as u32).to_be_bytes());
    m.extend_from_slice(&latin1);
    m
}

pub struct CursorImage {
    pub size: (u16, u16),
    pub hotspot: (u16, u16),
    pub rgba: Vec<u8>,
}

/// What one screen update changed.
#[derive(Default)]
pub struct Update {
    pub painted: bool,
    /// The desktop has a new size and nothing on it yet.
    pub resized: bool,
    pub cursor: Option<CursorImage>,
}

pub enum Message {
    Update(Update),
    CutText(String),
    /// Nothing to act on.
    Ignored,
}

struct Area {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

/// Reads server messages and keeps the desktop's current picture.
pub struct Decoder {
    width: u16,
    height: u16,
    /// RGBX rows without padding. Shared with the renderer; copied before
    /// writing only while it still holds the last picture.
    pixels: Arc<Vec<u8>>,
    /// ZRLE is one zlib stream for the whole connection.
    zlib: Decompress,
}

impl Decoder {
    fn new(width: u16, height: u16) -> Result<Self> {
        let mut d = Self { width: 0, height: 0, pixels: Arc::default(), zlib: Decompress::new(true) };
        d.resize(width, height)?;
        Ok(d)
    }

    pub fn size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    pub fn pixels(&self) -> Arc<Vec<u8>> {
        self.pixels.clone()
    }

    fn resize(&mut self, width: u16, height: u16) -> Result<()> {
        ensure!(
            (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height),
            "unsupported desktop size {width}x{height}"
        );
        (self.width, self.height) = (width, height);
        self.pixels = Arc::new(vec![0; width as usize * height as usize * 4]);
        Ok(())
    }

    /// The next message, or `None` if the server closed the connection.
    pub fn read(&mut self, r: &mut impl Read) -> Result<Option<Message>> {
        let mut kind = [0u8];
        loop {
            match r.read(&mut kind) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(match kind[0] {
            0 => Message::Update(self.update(r)?),
            1 => {
                // Colour map entries; only used with palette pixel formats.
                let head = read_vec(r, 5)?;
                read_vec(r, be16(&head, 3) as usize * 6)?;
                Message::Ignored
            }
            2 => Message::Ignored, // Bell.
            3 => {
                read_vec(r, 3)?;
                let len = read_u32(r)?;
                if len > MAX_CUT_TEXT {
                    let skipped = std::io::copy(&mut r.take(len.into()), &mut std::io::sink())?;
                    ensure!(skipped == u64::from(len), std::io::Error::from(ErrorKind::UnexpectedEof));
                    Message::Ignored
                } else {
                    Message::CutText(read_vec(r, len as usize)?.into_iter().map(char::from).collect())
                }
            }
            other => bail!("unknown VNC message {other}"),
        }))
    }

    fn update(&mut self, r: &mut impl Read) -> Result<Update> {
        let head = read_vec(r, 3)?;
        let mut out = Update::default();
        for _ in 0..be16(&head, 1) {
            let rect = read_vec(r, 12)?;
            let [x, y, w, h] = [0, 2, 4, 6].map(|i| be16(&rect, i));
            match be32(&rect, 8) as i32 {
                ENC_LAST_RECT => break,
                ENC_DESKTOP_SIZE => {
                    self.resize(w, h)?;
                    out.resized = true;
                    out.painted = false;
                }
                ENC_CURSOR => out.cursor = Some(read_cursor(r, (w, h), (x, y))?),
                encoding => {
                    let a = self.area(x, y, w, h)?;
                    match encoding {
                        ENC_RAW => self.raw(r, &a)?,
                        ENC_COPY_RECT => self.copy_rect(r, &a)?,
                        ENC_ZRLE => self.zrle(r, &a)?,
                        other => bail!("unknown VNC encoding {other}"),
                    }
                    out.painted = true;
                }
            }
        }
        Ok(out)
    }

    fn area(&self, x: u16, y: u16, w: u16, h: u16) -> Result<Area> {
        ensure!(
            u32::from(x) + u32::from(w) <= self.width.into() && u32::from(y) + u32::from(h) <= self.height.into(),
            "VNC update outside the desktop"
        );
        let [x, y, w, h] = [x, y, w, h].map(usize::from);
        Ok(Area { x, y, w, h })
    }

    fn raw(&mut self, r: &mut impl Read, a: &Area) -> Result<()> {
        let stride = self.width as usize * 4;
        let pixels = Arc::make_mut(&mut self.pixels);
        for y in a.y..a.y + a.h {
            let start = y * stride + a.x * 4;
            r.read_exact(&mut pixels[start..start + a.w * 4])?;
        }
        Ok(())
    }

    fn copy_rect(&mut self, r: &mut impl Read, a: &Area) -> Result<()> {
        let from = read_vec(r, 4)?;
        let src = self.area(be16(&from, 0), be16(&from, 2), a.w as u16, a.h as u16)?;
        let stride = self.width as usize * 4;
        let pixels = Arc::make_mut(&mut self.pixels);
        for i in 0..a.h {
            // The areas may overlap: start at the end that isn't overwritten.
            let row = if a.y > src.y { a.h - 1 - i } else { i };
            let start = (src.y + row) * stride + src.x * 4;
            pixels.copy_within(start..start + a.w * 4, (a.y + row) * stride + a.x * 4);
        }
        Ok(())
    }

    fn zrle(&mut self, r: &mut impl Read, a: &Area) -> Result<()> {
        // No tile needs more than a palette plus 4 bytes per pixel.
        let limit = a.w * a.h * 4 + a.w.div_ceil(TILE) * a.h.div_ceil(TILE) * (1 + 127 * 3);
        let len = read_u32(r)? as usize;
        ensure!(len <= limit + limit / 100 + 1024, "oversized ZRLE data ({len} bytes)");
        let data = inflate(&mut self.zlib, &read_vec(r, len)?, limit)?;
        let stride = self.width as usize;
        let pixels = Arc::make_mut(&mut self.pixels).as_chunks_mut::<4>().0;
        let mut c = Cursor::new(&data);
        let mut tile = Vec::with_capacity(TILE * TILE);
        for ty in (0..a.h).step_by(TILE) {
            for tx in (0..a.w).step_by(TILE) {
                let (w, h) = (TILE.min(a.w - tx), TILE.min(a.h - ty));
                tile.clear();
                zrle_tile(&mut c, w, h, &mut tile).context("malformed ZRLE tile")?;
                for (row, line) in tile.chunks_exact(w).enumerate() {
                    let start = (a.y + ty + row) * stride + a.x + tx;
                    pixels[start..start + w].copy_from_slice(line);
                }
            }
        }
        Ok(())
    }
}

/// Inflates one rectangle's data, which ends at a sync flush.
fn inflate(z: &mut Decompress, input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let start = z.total_in();
    let mut used = 0;
    loop {
        if out.len() == out.capacity() {
            // One spare byte tells "exactly full" from "too much".
            let room = (limit + 1).saturating_sub(out.len());
            ensure!(room > 0, "ZRLE data inflates beyond its rectangle");
            out.reserve_exact(room.min(out.len().max(64 << 10)));
        }
        let before = (used, out.len());
        z.decompress_vec(&input[used..], &mut out, FlushDecompress::Sync).context("corrupt ZRLE data")?;
        used = (z.total_in() - start) as usize;
        if used == input.len() && out.len() < out.capacity() {
            return Ok(out);
        }
        ensure!(before != (used, out.len()), "corrupt ZRLE data");
    }
}

/// Appends the tile's `w * h` pixels to `out`; `None` if malformed.
fn zrle_tile(c: &mut Cursor, w: usize, h: usize, out: &mut Vec<[u8; 4]>) -> Option<()> {
    fn pixel(c: &mut Cursor) -> Option<[u8; 4]> {
        let p = c.take(3)?;
        Some([p[0], p[1], p[2], 0])
    }
    /// 1 plus the sum of bytes up to and including the first below 255.
    fn run(c: &mut Cursor, max: usize) -> Option<usize> {
        let mut n = 1;
        loop {
            let b = c.u8()?;
            n += b as usize;
            if n > max {
                return None;
            }
            if b != 255 {
                return Some(n);
            }
        }
    }
    let total = w * h;
    let kind = c.u8()?;
    let palette_len = match kind {
        2..=16 => kind as usize,
        130..=255 => kind as usize - 128,
        _ => 0,
    };
    let palette = (0..palette_len).map(|_| pixel(c)).collect::<Option<Vec<_>>>()?;
    match kind {
        0 => {
            for _ in 0..total {
                out.push(pixel(c)?);
            }
        }
        1 => {
            let p = pixel(c)?;
            out.resize(total, p);
        }
        2..=16 => {
            let bits = match kind {
                2 => 1,
                3..=4 => 2,
                _ => 4,
            };
            for _ in 0..h {
                let row = c.take((w * bits).div_ceil(8))?;
                for x in 0..w {
                    let shift = 8 - bits - x * bits % 8;
                    let i = row[x * bits / 8] >> shift & ((1 << bits) - 1);
                    out.push(*palette.get(i as usize)?);
                }
            }
        }
        128 => {
            while out.len() < total {
                let p = pixel(c)?;
                let n = run(c, total - out.len())?;
                out.resize(out.len() + n, p);
            }
        }
        130..=255 => {
            while out.len() < total {
                let i = c.u8()?;
                let p = *palette.get((i & 0x7f) as usize)?;
                let n = if i & 0x80 != 0 { run(c, total - out.len())? } else { 1 };
                out.resize(out.len() + n, p);
            }
        }
        _ => return None,
    }
    Some(())
}

/// A cursor: its pixels, then one bit per pixel for which of them show.
fn read_cursor(r: &mut impl Read, size: (u16, u16), hotspot: (u16, u16)) -> Result<CursorImage> {
    ensure!(size.0 <= MAX_CURSOR_SIDE && size.1 <= MAX_CURSOR_SIDE, "unsupported cursor size {}x{}", size.0, size.1);
    let (w, h) = (size.0 as usize, size.1 as usize);
    let mut rgba = read_vec(r, w * h * 4)?;
    let mask_stride = w.div_ceil(8);
    let mask = read_vec(r, mask_stride * h)?;
    for (i, p) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i % w, i / w);
        let shown = mask[y * mask_stride + x / 8] & (0x80 >> (x % 8)) != 0;
        *p = if shown { [p[0], p[1], p[2], 255] } else { [0; 4] };
    }
    Ok(CursorImage { size, hotspot, rgba })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    /// A server's side of the conversation, and what we sent it.
    struct Fake {
        input: std::io::Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Fake {
        fn new(parts: &[&[u8]]) -> Self {
            Self { input: std::io::Cursor::new(parts.concat()), sent: Vec::new() }
        }
    }

    impl Read for Fake {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }

    impl Write for Fake {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.sent.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const CHALLENGE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn password_response() {
        // From `openssl enc -des-ecb -nopad` with the bit-reversed key.
        assert_eq!(respond("password", &CHALLENGE), RESPONSE);
        assert_eq!(respond("password and more", &CHALLENGE), RESPONSE, "only 8 characters count");
        assert_ne!(respond("passwor", &CHALLENGE), RESPONSE);
    }

    const RESPONSE: [u8; 16] =
        [0xb8, 0x66, 0x92, 0x41, 0x25, 0xc8, 0xee, 0xbb, 0x9d, 0xeb, 0xc1, 0xdb, 0x61, 0xc5, 0x38, 0xe2];

    #[test]
    fn logs_in_with_each_version() {
        let ok = [0u8; 4];
        let mut s = Fake::new(&[b"RFB 003.008\n", &[2, 16, 2], &CHALLENGE, &ok]);
        assert!(!authenticate(&mut s, "password").unwrap());
        assert_eq!(s.sent, [&b"RFB 003.008\n"[..], &[2], &RESPONSE].concat());

        let mut s = Fake::new(&[b"RFB 003.889\n", &[2, 30, 2], &CHALLENGE, &ok]);
        assert!(authenticate(&mut s, "password").unwrap(), "a Mac");

        let mut s = Fake::new(&[b"RFB 003.003\n", &[0, 0, 0, 2], &CHALLENGE, &ok]);
        authenticate(&mut s, "password").unwrap();
        assert_eq!(s.sent, [&b"RFB 003.003\n"[..], &RESPONSE].concat());

        // Without a password; before 3.8 no result follows.
        let mut s = Fake::new(&[b"RFB 003.007\n", &[1, 1]]);
        authenticate(&mut s, "").unwrap();
        assert_eq!(s.sent, b"RFB 003.007\n\x01");
        let mut s = Fake::new(&[b"RFB 003.008\n", &[1, 1], &ok]);
        authenticate(&mut s, "unneeded").unwrap();
    }

    #[test]
    fn login_failures_are_told_apart() {
        let run = |types: &[u8], password: &str, rest: &[u8]| {
            let mut s = Fake::new(&[b"RFB 003.008\n", &[types.len() as u8], types, rest]);
            let e = authenticate(&mut s, password).unwrap_err();
            (e, s.sent)
        };
        let (e, _) = run(&[2], "wrong", &[&CHALLENGE[..], &[0, 0, 0, 1], &[0, 0, 0, 2], b"no"].concat());
        assert!(matches!(e.downcast_ref(), Some(AuthError::Rejected(1))));
        let (e, sent) = run(&[2], "", &[]);
        assert!(matches!(e.downcast_ref(), Some(Failure::PasswordNeeded)));
        assert_eq!(sent, b"RFB 003.008\n", "nothing chosen");
        assert!(matches!(run(&[30, 33], "pw", &[]).0.downcast_ref(), Some(Failure::UserNeeded)));
        assert!(matches!(run(&[19], "pw", &[]).0.downcast_ref(), Some(Failure::NoVncAuth(_))));
        let (e, _) = run(&[], "pw", b"\0\0\0\x04busy");
        assert!(matches!(e.downcast_ref(), Some(Failure::ServerRefused(r)) if r == "busy"));
        assert!(authenticate(&mut Fake::new(&[b"SSH-2.0-Open"]), "pw").is_err());
    }

    #[test]
    fn init_asks_for_our_pixels() {
        let head = [&[0, 4, 0, 3][..], &[0; 16], &[0, 0, 0, 2], b"vm"].concat();
        let mut s = Fake::new(&[&head]);
        assert_eq!(init(&mut s).unwrap().size(), (4, 3));
        assert_eq!(s.sent[..21], [1, 0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
        assert_eq!(s.sent[21..29], [2, 0, 0, 6, 0, 0, 0, 16]);
    }

    fn rect(x: u16, y: u16, w: u16, h: u16, encoding: i32, body: &[u8]) -> Vec<u8> {
        let mut m: Vec<u8> = [x, y, w, h].iter().flat_map(|v| v.to_be_bytes()).collect();
        m.extend_from_slice(&encoding.to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    fn fbu(rects: &[Vec<u8>]) -> Vec<u8> {
        let mut m = vec![0, 0];
        m.extend_from_slice(&(rects.len() as u16).to_be_bytes());
        m.extend(rects.concat());
        m
    }

    fn feed(d: &mut Decoder, msg: &[u8]) -> Result<Update> {
        let mut input = msg;
        match d.read(&mut input)? {
            Some(Message::Update(u)) => {
                assert!(input.is_empty(), "{} bytes left", input.len());
                Ok(u)
            }
            _ => panic!("not an update"),
        }
    }

    fn reds(d: &Decoder) -> Vec<u8> {
        d.pixels.iter().step_by(4).copied().collect()
    }

    #[test]
    fn raw_and_overlapping_copies() {
        let mut d = Decoder::new(3, 3).unwrap();
        let px: Vec<u8> = (1..=9).flat_map(|r| [r, 0, 0, 0]).collect();
        assert!(feed(&mut d, &fbu(&[rect(0, 0, 3, 3, ENC_RAW, &px)])).unwrap().painted);
        assert_eq!(reds(&d), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let held = d.pixels();
        // Down and right, then back up, each onto itself.
        feed(&mut d, &fbu(&[rect(1, 1, 2, 2, ENC_COPY_RECT, &[0, 0, 0, 0])])).unwrap();
        assert_eq!(reds(&d), [1, 2, 3, 4, 1, 2, 7, 4, 5]);
        feed(&mut d, &fbu(&[rect(0, 0, 3, 2, ENC_COPY_RECT, &[0, 0, 0, 1])])).unwrap();
        assert_eq!(reds(&d), [4, 1, 2, 7, 4, 5, 7, 4, 5]);
        assert_eq!(held[0], 1, "a picture handed out never changes");
    }

    fn zrle(z: &mut Compress, tiles: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(tiles.len() + 1024);
        z.compress_vec(tiles, &mut out, FlushCompress::Sync).unwrap();
        [&(out.len() as u32).to_be_bytes()[..], &out].concat()
    }

    #[test]
    fn zrle_tile_types() {
        let (a, b, c) = ([1, 0, 0], [2, 0, 0], [3, 0, 0]);
        let raw: Vec<u8> = (1..=6).flat_map(|r| [r, 0, 0]).collect();
        let cases: [(Vec<u8>, [u8; 6]); 7] = [
            ([&[0][..], &raw].concat(), [1, 2, 3, 4, 5, 6]),
            ([&[1][..], &b].concat(), [2; 6]),
            ([&[2][..], &a, &b, &[0b0100_0000, 0b1010_0000]].concat(), [1, 2, 1, 2, 1, 2]),
            ([&[3][..], &a, &b, &c, &[0b0001_1000, 0b1001_0000]].concat(), [1, 2, 3, 3, 2, 1]),
            ([&[5][..], &a, &b, &c, &a, &b, &[0x01, 0x20, 0x43, 0x20]].concat(), [1, 2, 3, 2, 1, 3]),
            ([&[128][..], &a, &[3], &b, &[1]].concat(), [1, 1, 1, 1, 2, 2]),
            ([&[130][..], &a, &b, &[0, 0x81, 3, 0]].concat(), [1, 2, 2, 2, 2, 1]),
        ];
        let mut d = Decoder::new(3, 2).unwrap();
        let mut z = Compress::new(Compression::default(), true);
        // One stream across updates, as servers send it.
        for (tile, want) in cases {
            feed(&mut d, &fbu(&[rect(0, 0, 3, 2, ENC_ZRLE, &zrle(&mut z, &tile))])).unwrap();
            assert_eq!(reds(&d), want, "tile type {}", tile[0]);
        }
    }

    #[test]
    fn zrle_spans_tiles_and_long_runs() {
        let mut d = Decoder::new(70, 65).unwrap();
        let mut z = Compress::new(Compression::default(), true);
        // 64x64 as one run (4096 = 1 + 16 * 255 + 15), then solid tiles.
        let run = [vec![128, 9, 0, 0], vec![255; 16], vec![15]].concat();
        let tiles = [&run[..], &[1, 2, 0, 0], &[1, 3, 0, 0], &[1, 4, 0, 0]].concat();
        feed(&mut d, &fbu(&[rect(0, 0, 70, 65, ENC_ZRLE, &zrle(&mut z, &tiles))])).unwrap();
        let px = reds(&d);
        assert_eq!([px[0], px[63], px[64], px[63 * 70 + 63], px[64 * 70], px[64 * 70 + 69]], [9, 9, 2, 9, 3, 4]);
    }

    #[test]
    fn large_zrle_updates_inflate_whole() {
        // Noise, so that it takes several rounds of output space.
        let (w, h) = (640usize, 512usize);
        let mut seed = 1u32;
        let mut tiles = Vec::new();
        for _ in 0..w / TILE * (h / TILE) {
            tiles.push(0);
            tiles.extend((0..TILE * TILE * 3).map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (seed >> 16) as u8
            }));
        }
        let mut d = Decoder::new(w as u16, h as u16).unwrap();
        let mut z = Compress::new(Compression::fast(), true);
        for _ in 0..2 {
            let mut body = Vec::with_capacity(tiles.len() * 2);
            z.compress_vec(&tiles, &mut body, FlushCompress::Sync).unwrap();
            let body = [&(body.len() as u32).to_be_bytes()[..], &body].concat();
            feed(&mut d, &fbu(&[rect(0, 0, w as u16, h as u16, ENC_ZRLE, &body)])).unwrap();
        }
        let last = &tiles[tiles.len() - 3..];
        assert_eq!(&d.pixels[w * h * 4 - 4..w * h * 4 - 1], last);
    }

    #[test]
    fn size_cursor_and_last_rect() {
        let mut d = Decoder::new(2, 2).unwrap();
        let cursor = [[7, 8, 9, 0].repeat(2), vec![0b0100_0000]].concat();
        let mut msg = fbu(&[
            rect(1, 0, 2, 1, ENC_CURSOR, &cursor),
            rect(0, 0, 5, 4, ENC_DESKTOP_SIZE, &[]),
            rect(0, 0, 0, 0, ENC_LAST_RECT, &[]),
        ]);
        msg[2..4].copy_from_slice(&[0xff, 0xff]);
        let u = feed(&mut d, &msg).unwrap();
        assert!(u.resized && !u.painted);
        assert_eq!((d.size(), d.pixels.len()), ((5, 4), 80));
        let c = u.cursor.unwrap();
        assert_eq!((c.size, c.hotspot), ((2, 1), (1, 0)));
        assert_eq!(c.rgba, [0, 0, 0, 0, 7, 8, 9, 255]);
        // An empty one hides the cursor.
        let u = feed(&mut d, &fbu(&[rect(0, 0, 0, 0, ENC_CURSOR, &[])])).unwrap();
        assert_eq!(u.cursor.unwrap().size, (0, 0));
    }

    #[test]
    fn hostile_updates_are_errors() {
        let z = |tiles: &[u8]| zrle(&mut Compress::new(Compression::default(), true), tiles);
        let bad = [
            rect(1, 0, 4, 1, ENC_RAW, &[0; 16]),
            rect(0, 0, 2, 2, ENC_COPY_RECT, &[0, 3, 0, 0]),
            rect(0xffff, 0, 0xffff, 1, ENC_RAW, &[]),
            rect(0, 0, 9000, 10, ENC_DESKTOP_SIZE, &[]),
            rect(0, 0, 0, 10, ENC_DESKTOP_SIZE, &[]),
            rect(0, 0, 2000, 2000, ENC_CURSOR, &[]),
            rect(0, 0, 4, 4, 77, &[]),
            rect(0, 0, 4, 4, ENC_ZRLE, &[0xff; 4]),
            rect(0, 0, 4, 4, ENC_ZRLE, &[0, 0, 0, 3, 1, 2, 3]),
            rect(0, 0, 4, 4, ENC_ZRLE, &z(&[0; 100_000])), // too much
            rect(0, 0, 4, 4, ENC_ZRLE, &z(&[0, 1, 2])),    // too little
            rect(0, 0, 4, 4, ENC_ZRLE, &z(&[50])),         // no such type
            rect(0, 0, 4, 4, ENC_ZRLE, &z(&[128, 1, 1, 1, 200])), // run too long
            rect(0, 0, 4, 4, ENC_ZRLE, &z(&[130, 1, 1, 1, 2, 2, 2, 5])), // no such colour
        ];
        for (i, r) in bad.into_iter().enumerate() {
            let mut d = Decoder::new(4, 4).unwrap();
            assert!(d.read(&mut &fbu(&[r])[..]).is_err(), "case {i}");
        }
    }

    #[test]
    fn other_messages() {
        let mut d = Decoder::new(1, 1).unwrap();
        let msgs = [&[2, 1, 0, 0, 0, 0, 1][..], &[9; 6], &[3, 0, 0, 0, 0, 0, 0, 2, b'a', 0xe9]].concat();
        let mut input = &msgs[..];
        for _ in 0..2 {
            assert!(matches!(d.read(&mut input).unwrap(), Some(Message::Ignored)));
        }
        assert!(matches!(d.read(&mut input).unwrap(), Some(Message::CutText(t)) if t == "aé"));
        assert!(d.read(&mut input).unwrap().is_none(), "closed between messages");
        assert!(d.read(&mut &[3, 0][..]).is_err(), "closed inside one");
        assert!(d.read(&mut &[99][..]).is_err());
    }

    #[test]
    fn client_messages() {
        assert_eq!(cut_text("aé€"), [6, 0, 0, 0, 0, 0, 0, 3, b'a', 0xe9, b'?']);
        assert_eq!(pointer_event(5, 0x102, 3), [5, 5, 1, 2, 0, 3]);
    }
}
