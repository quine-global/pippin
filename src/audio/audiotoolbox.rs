//! AAC-ELD with SBR decoding through Apple's AudioToolbox, on macOS.
//!
//! The same interface as the libfdk-aac decoder (`aac.rs`), which is used
//! elsewhere: one raw AAC-ELD access unit per RTP packet, 48 kHz stereo,
//! 480 frames (10 ms) each. AudioToolbox decodes AAC-ELD itself, so on
//! macOS sound needs nothing installed.

use std::ffi::c_void;
use std::ptr;

use anyhow::{Result, anyhow};

/// AudioSpecificConfig the host's encoder uses: AOT 39 (ELD), 48 kHz,
/// stereo, 480-sample frames, low-delay SBR.
const AUDIO_SPECIFIC_CONFIG: [u8; 6] = [0xf8, 0xe6, 0x51, 0x32, 0xe0, 0x00];

pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
const FRAMES: usize = 480;

type OSStatus = i32;
type AudioConverterRef = *mut c_void;

const fn fourcc(s: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*s)
}
const K_AUDIO_FORMAT_LINEAR_PCM: u32 = fourcc(b"lpcm");
const K_AUDIO_FORMAT_MPEG4_AAC_ELD_SBR: u32 = fourcc(b"aacf");
const K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER: u32 = 1 << 2;
const K_AUDIO_FORMAT_FLAG_IS_PACKED: u32 = 1 << 3;
const K_AUDIO_CONVERTER_DECOMPRESSION_MAGIC_COOKIE: u32 = fourcc(b"dmgc");
/// Returned by the input callback when it has no more data this call.
const NO_MORE_INPUT: OSStatus = fourcc(b"nmor") as OSStatus;

#[repr(C)]
#[derive(Default)]
struct AudioStreamBasicDescription {
    sample_rate: f64,
    format_id: u32,
    format_flags: u32,
    bytes_per_packet: u32,
    frames_per_packet: u32,
    bytes_per_frame: u32,
    channels_per_frame: u32,
    bits_per_channel: u32,
    reserved: u32,
}

#[repr(C)]
struct AudioStreamPacketDescription {
    start_offset: i64,
    variable_frames_in_packet: u32,
    data_byte_size: u32,
}

#[repr(C)]
struct AudioBuffer {
    number_channels: u32,
    data_byte_size: u32,
    data: *mut c_void,
}

#[repr(C)]
struct AudioBufferList {
    number_buffers: u32,
    buffers: [AudioBuffer; 1],
}

type InputProc = unsafe extern "C" fn(
    AudioConverterRef,
    *mut u32,
    *mut AudioBufferList,
    *mut *mut AudioStreamPacketDescription,
    *mut c_void,
) -> OSStatus;

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioConverterNew(
        source: *const AudioStreamBasicDescription,
        dest: *const AudioStreamBasicDescription,
        out: *mut AudioConverterRef,
    ) -> OSStatus;
    fn AudioConverterSetProperty(conv: AudioConverterRef, id: u32, size: u32, data: *const c_void) -> OSStatus;
    fn AudioConverterFillComplexBuffer(
        conv: AudioConverterRef,
        input: InputProc,
        user: *mut c_void,
        packets: *mut u32,
        out: *mut AudioBufferList,
        out_descriptions: *mut AudioStreamPacketDescription,
    ) -> OSStatus;
    fn AudioConverterDispose(conv: AudioConverterRef) -> OSStatus;
}

/// The decoder's magic cookie: an MPEG-4 ES_Descriptor (as in an `esds`
/// box) carrying the AudioSpecificConfig, the form AudioToolbox's own
/// AAC-ELD encoder gives. A bare AudioSpecificConfig is refused.
fn es_descriptor(asc: &[u8]) -> Vec<u8> {
    fn descriptor(tag: u8, body: &[u8]) -> Vec<u8> {
        // Sizes as four 7-bit groups, the form the encoder writes.
        let n = body.len() as u32;
        let mut d = vec![tag, 0x80 | (n >> 21) as u8 & 0x7f, 0x80 | (n >> 14) as u8 & 0x7f, 0x80 | (n >> 7) as u8 & 0x7f, n as u8 & 0x7f];
        d.extend_from_slice(body);
        d
    }
    // Object type 0x40 (MPEG-4 audio), stream type 0x14 (audio, upstream
    // flag clear); buffer size and bitrates are only hints, left zero.
    let mut config = vec![0x40, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    config.extend(descriptor(0x05, asc));
    // ES_ID 0, no flags; then the SLConfigDescriptor's predefined 2 (MP4).
    let mut es = vec![0, 0, 0];
    es.extend(descriptor(0x04, &config));
    es.extend(descriptor(0x06, &[0x02]));
    descriptor(0x03, &es)
}

/// AudioToolbox is part of macOS: always there.
pub fn available() -> Result<()> {
    Ok(())
}

/// The one access unit the input callback hands over per decode.
struct Input<'a> {
    au: Option<&'a [u8]>,
    description: AudioStreamPacketDescription,
}

unsafe extern "C" fn input_proc(
    _conv: AudioConverterRef,
    packets: *mut u32,
    data: *mut AudioBufferList,
    descriptions: *mut *mut AudioStreamPacketDescription,
    user: *mut c_void,
) -> OSStatus {
    // SAFETY: `user` is the `Input` decode() passed, alive for the call;
    // the converter passes valid out-pointers.
    unsafe {
        let input = &mut *(user as *mut Input);
        let Some(au) = input.au.take() else {
            *packets = 0;
            return NO_MORE_INPUT;
        };
        *packets = 1;
        let buf = &mut (*data).buffers[0];
        buf.number_channels = CHANNELS as u32;
        buf.data_byte_size = au.len() as u32;
        // The converter only reads it.
        buf.data = au.as_ptr().cast_mut().cast();
        input.description = AudioStreamPacketDescription {
            start_offset: 0,
            variable_frames_in_packet: 0,
            data_byte_size: au.len() as u32,
        };
        if !descriptions.is_null() {
            *descriptions = &mut input.description;
        }
        0
    }
}

/// One stream's decoder state.
pub struct Decoder {
    conv: AudioConverterRef,
    out: Vec<i16>,
}

// SAFETY: the converter is owned exclusively and only used through &mut self.
unsafe impl Send for Decoder {}

impl Decoder {
    pub fn new() -> Result<Self> {
        let source = AudioStreamBasicDescription {
            sample_rate: SAMPLE_RATE as f64,
            format_id: K_AUDIO_FORMAT_MPEG4_AAC_ELD_SBR,
            frames_per_packet: FRAMES as u32,
            channels_per_frame: CHANNELS as u32,
            ..Default::default()
        };
        let dest = AudioStreamBasicDescription {
            sample_rate: SAMPLE_RATE as f64,
            format_id: K_AUDIO_FORMAT_LINEAR_PCM,
            format_flags: K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER | K_AUDIO_FORMAT_FLAG_IS_PACKED,
            bytes_per_packet: (2 * CHANNELS) as u32,
            frames_per_packet: 1,
            bytes_per_frame: (2 * CHANNELS) as u32,
            channels_per_frame: CHANNELS as u32,
            bits_per_channel: 16,
            reserved: 0,
        };
        let mut conv = ptr::null_mut();
        // SAFETY: plain FFI calls with valid descriptions; the converter
        // copies the cookie.
        unsafe {
            let err = AudioConverterNew(&source, &dest, &mut conv);
            if err != 0 {
                return Err(anyhow!("AudioConverterNew: {err}"));
            }
            let cookie = es_descriptor(&AUDIO_SPECIFIC_CONFIG);
            let err = AudioConverterSetProperty(
                conv,
                K_AUDIO_CONVERTER_DECOMPRESSION_MAGIC_COOKIE,
                cookie.len() as u32,
                cookie.as_ptr().cast(),
            );
            if err != 0 {
                AudioConverterDispose(conv);
                return Err(anyhow!("setting the AudioSpecificConfig: {err}"));
            }
        }
        Ok(Self { conv, out: vec![0; FRAMES * CHANNELS] })
    }

    /// Decodes one access unit into interleaved 48 kHz stereo.
    pub fn decode(&mut self, au: &[u8]) -> Result<&[i16]> {
        let mut input = Input {
            au: Some(au),
            description: AudioStreamPacketDescription { start_offset: 0, variable_frames_in_packet: 0, data_byte_size: 0 },
        };
        let mut list = AudioBufferList {
            number_buffers: 1,
            buffers: [AudioBuffer {
                number_channels: CHANNELS as u32,
                data_byte_size: (self.out.len() * 2) as u32,
                data: self.out.as_mut_ptr().cast(),
            }],
        };
        let mut frames = FRAMES as u32;
        // SAFETY: the output buffer holds `frames` frames, as described;
        // `input` outlives the call, which is the only one using it.
        let err = unsafe {
            AudioConverterFillComplexBuffer(
                self.conv,
                input_proc,
                (&mut input as *mut Input).cast(),
                &mut frames,
                &mut list,
                ptr::null_mut(),
            )
        };
        if err != 0 && err != NO_MORE_INPUT {
            return Err(anyhow!("AudioConverterFillComplexBuffer: {err}"));
        }
        Ok(&self.out[..(frames as usize * CHANNELS).min(self.out.len())])
    }

    /// AudioToolbox has no concealment: a lost access unit is silence.
    pub fn conceal(&mut self) -> Result<&[i16]> {
        self.out.fill(0);
        Ok(&self.out)
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: the converter came from AudioConverterNew and is
        // disposed of once.
        unsafe { AudioConverterDispose(self.conv) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_has_the_encoders_layout() {
        // AudioToolbox's AAC-ELD encoder, 48 kHz stereo: its own config,
        // bitrates and buffer size aside.
        let encoder = [
            0x03, 0x80, 0x80, 0x80, 0x26, 0x00, 0x00, 0x00, 0x04, 0x80, 0x80, 0x80, 0x18, 0x40, 0x14, 0x00, 0x18,
            0x00, 0x00, 0x01, 0x77, 0x00, 0x00, 0x01, 0x77, 0x00, 0x05, 0x80, 0x80, 0x80, 0x06, 0xf8, 0xe6, 0x51,
            0x34, 0xe0, 0x00, 0x06, 0x80, 0x80, 0x80, 0x01, 0x02,
        ];
        let ours = es_descriptor(&[0xf8, 0xe6, 0x51, 0x34, 0xe0, 0x00]);
        assert_eq!(ours.len(), encoder.len());
        assert_eq!(ours[..15], encoder[..15]);
        assert_eq!(ours[26..], encoder[26..]);
    }

    #[test]
    fn decodes_silence_units() {
        let mut dec = Decoder::new().unwrap();
        for _ in 0..3 {
            let pcm = dec.decode(&[0; 4]).unwrap();
            assert!(pcm.len() <= FRAMES * CHANNELS);
            assert!(pcm.iter().all(|&s| s == 0));
        }
        assert_eq!(dec.conceal().unwrap().len(), FRAMES * CHANNELS);
    }
}

