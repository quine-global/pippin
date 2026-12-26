//! Apple Screen Sharing (RFB 3.889 "High Performance" mode) control protocol,
//! and standard VNC in [`vnc`].

pub mod auth;
pub mod clipboard;
pub mod handshake;
pub mod messages;
pub mod offers;
pub mod record;
pub mod vnc;
pub mod wire;
