//! A standard VNC session: one TCP connection for everything, so none of the
//! media threads, UDP ports or encryption of a High Performance one.

use std::io::{BufReader, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result};
use crossbeam_channel::Sender;
use parking_lot::Mutex;

use super::{Config, ConnectionStep, CursorShape, Event, Shared, drop_when_unacknowledged, spawn};
use crate::errors::Failure;
use crate::proto::auth::AuthError;
use crate::proto::clipboard::Content;
use crate::proto::messages;
use crate::proto::vnc::{self, Decoder, Message};
use crate::ui::keymap::{XK_META_L, XK_META_R};
use crate::video::decoder::Picture;

const IO_TIMEOUT: Duration = Duration::from_secs(15);
const XK_ALT_L: u32 = 0xffe9;
const XK_ALT_R: u32 = 0xffea;

/// The sending side of a standard VNC connection.
pub(super) struct Client {
    writer: Mutex<TcpStream>,
    /// The server is a Mac, which knows Option as Meta.
    mac: bool,
}

impl Client {
    fn send(&self, msg: &[u8]) {
        let mut w = self.writer.lock();
        if let Err(e) = w.write_all(msg) {
            tracing::debug!("VNC send failed: {e}");
            // Part of the message may be out, so nothing can follow it.
            let _ = w.shutdown(std::net::Shutdown::Both);
        }
    }

    pub fn key(&self, down: bool, keysym: u32) {
        self.send(&messages::key_event(down, if self.mac { keysym } else { plain_keysym(keysym) }));
    }

    pub fn pointer(&self, buttons: u8, x: u16, y: u16) {
        self.send(&vnc::pointer_event(buttons, x, y));
    }

    /// Closes the connection, which also ends the reader.
    pub fn close(&self) {
        let _ = self.writer.lock().shutdown(std::net::Shutdown::Both);
    }
}

impl crate::clipboard::Peer for Client {
    fn send_text(&self, text: &str) {
        self.send(&vnc::cut_text(text));
    }

    fn send_png(&self, _png: &[u8]) {
        tracing::debug!("standard VNC can't share images");
    }
}

/// The keymap sends Alt as Meta for the Mac's Option; others want Alt.
fn plain_keysym(keysym: u32) -> u32 {
    match keysym {
        XK_META_L => XK_ALT_L,
        XK_META_R => XK_ALT_R,
        k => k,
    }
}

pub(super) fn run(cfg: &Config, shared: &Arc<Shared>, threads: &Mutex<Vec<JoinHandle<()>>>) -> Result<()> {
    if cfg.control_fifo.is_some() || cfg.stats_json.is_some() {
        tracing::warn!("PIPPIN_CONTROL_FIFO and --stats-json have no effect on a standard VNC connection");
    }
    let addr = SocketAddrV4::new(cfg.host, cfg.port);
    let mut stream =
        TcpStream::connect_timeout(&addr.into(), IO_TIMEOUT).with_context(|| format!("connecting to {addr}"))?;
    *shared.connecting.lock() = stream.try_clone().ok();
    if shared.stopped() {
        return Ok(());
    }
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    shared.sink.emit(Event::Progress(ConnectionStep::SigningIn));
    let login = vnc::authenticate(&mut stream, &cfg.password);
    // A stopped session's verdict is stale: the caller has moved on.
    if let Some(hook) = cfg.on_auth.as_ref().filter(|_| !shared.stopped()) {
        match &login {
            Ok(_) => hook(true),
            Err(e) if matches!(e.downcast_ref(), Some(AuthError::Rejected(_))) => hook(false),
            Err(_) => {}
        }
    }
    let mac = login?;
    tracing::info!("authenticated (standard VNC)");
    shared.sink.emit(Event::Progress(ConnectionStep::SettingUpDisplay));
    let mut decoder = vnc::init(&mut stream)?;

    // A server with nothing to show is silent, so only probes can tell that
    // it's gone.
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    drop_when_unacknowledged(&stream);
    let reader = stream.try_clone()?;
    reader.set_read_timeout(None)?;
    let client = Arc::new(Client { writer: Mutex::new(stream), mac });
    let _ = shared.vnc.set(client.clone());
    *shared.connecting.lock() = None;
    // shutdown() may have run before it could see the client.
    if shared.stopped() {
        client.close();
        return Ok(());
    }
    shared.metrics.set_decoder("standard VNC");

    let (clip_tx, clip_rx) = crossbeam_channel::unbounded();
    // Not in tests: it's the user's own clipboard, and macOS's can't be used
    // from several sessions at once.
    if !cfg!(test) {
        let (shared, client) = (shared.clone(), client.clone());
        spawn(threads, "clipboard", move || crate::clipboard::run(shared, client, clip_rx));
    }
    let (w, h) = decoder.size();
    shared.set_canvas(w.into(), h.into());
    shared.sink.emit(Event::Connected);
    client.send(&messages::fbu_request(false, 0, 0, w, h));
    let result = read_loop(shared, &client, &mut decoder, BufReader::with_capacity(64 << 10, reader), &clip_tx);
    client.close();
    result.map_err(|e| {
        if e.downcast_ref::<std::io::Error>().is_some() { e.context(Failure::ConnectionLost) } else { e }
    })
}

fn read_loop(
    shared: &Shared,
    client: &Client,
    decoder: &mut Decoder,
    mut reader: BufReader<TcpStream>,
    clipboard: &Sender<Content>,
) -> Result<()> {
    while let Some(msg) = decoder.read(&mut reader)? {
        if shared.stopped() {
            break;
        }
        let update = match msg {
            Message::Update(u) => u,
            Message::CutText(t) => {
                let _ = clipboard.send(Content::Text(t));
                continue;
            }
            Message::Ignored => continue,
        };
        let (w, h) = decoder.size();
        // Ask first, so the server prepares the next one while this is shown.
        // A resized desktop starts out empty and is sent whole.
        client.send(&messages::fbu_request(!update.resized, 0, 0, w, h));
        if update.resized {
            shared.set_canvas(w.into(), h.into());
        }
        if let Some(c) = update.cursor {
            shared.sink.emit(Event::Cursor(CursorShape {
                cache_id: 0,
                width: c.size.0,
                height: c.size.1,
                hotspot: c.hotspot,
                rgba: Some(Arc::new(c.rgba)),
                fresh: true,
            }));
        }
        if update.painted {
            let pic = Picture::from_rgbx(w.into(), h.into(), decoder.pixels());
            if shared.frames.put_frame([(0, pic)]) {
                shared.sink.emit(Event::Frame);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::messages::DisplayRequest;
    use crate::session::{AfterLoss, EventSink, Fps, OperatingPoint, Session};
    use std::io::Read;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicU8, Ordering};

    struct Sink(Sender<Event>);

    impl EventSink for Sink {
        fn emit(&self, event: Event) {
            let _ = self.0.send(event);
        }
    }

    /// Whether on_auth was told of an accepted (1) or rejected (2) login.
    type Verdict = Arc<AtomicU8>;

    fn start(port: u16) -> (Session, crossbeam_channel::Receiver<Event>, Verdict) {
        let verdict = Verdict::default();
        let told = verdict.clone();
        let cfg = Config {
            startup: crate::Startup::begin(),
            host: Ipv4Addr::LOCALHOST,
            port,
            share_ports: false,
            user: String::new(),
            password: "password".into(),
            session_mode: crate::proto::handshake::SessionMode::Share,
            decoder: crate::video::decoder::DecoderKind::Software,
            vaapi_device: None,
            decode_threads: 1,
            sync_tiles: false,
            warmup: true,
            on_auth: Some(Arc::new(move |ok| told.store(if ok { 1 } else { 2 }, Ordering::SeqCst))),
            resumed: false,
            op: Arc::new(Mutex::new(OperatingPoint {
                render_scale: 1.0,
                fps: Fps::Sixty,
                recovery: crate::rtp::rtcp::Recovery::FirPli,
                hold: crate::rtp::assembler::HoldMode::Auto,
                ltr: true,
                after_loss: AfterLoss::Idr,
            })),
            stats_json: None,
            control_fifo: None,
            audio: None,
        };
        let (tx, rx) = crossbeam_channel::unbounded();
        (Session::start(cfg, DisplayRequest::for_pixels(800, 600, 1.0), Arc::new(Sink(tx))), rx, verdict)
    }

    fn expect<T>(rx: &crossbeam_channel::Receiver<Event>, mut f: impl FnMut(Event) -> Option<T>) -> T {
        loop {
            let event = rx.recv_timeout(Duration::from_secs(5)).expect("event");
            if let Event::Closed(Some(m)) | Event::Lost(m) = &event {
                let m = m.clone();
                return f(event).unwrap_or_else(|| panic!("session ended: {m}"));
            }
            if let Some(t) = f(event) {
                return t;
            }
        }
    }

    fn take<const N: usize>(s: &mut TcpStream) -> [u8; N] {
        let mut b = [0; N];
        s.read_exact(&mut b).unwrap();
        b
    }

    /// Accepts a viewer up to its password response.
    fn accept(l: &TcpListener) -> TcpStream {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"RFB 003.008\n").unwrap();
        assert_eq!(&take::<12>(&mut s), b"RFB 003.008\n");
        s.write_all(&[1, 2]).unwrap();
        assert_eq!(take(&mut s), [2]);
        s.write_all(&[7; 16]).unwrap();
        take::<16>(&mut s);
        s
    }

    fn raw_update(w: u8, h: u8, rgb: [u8; 3]) -> Vec<u8> {
        let mut m = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, w, 0, h, 0, 0, 0, 0];
        m.extend([rgb[0], rgb[1], rgb[2], 0].repeat(w as usize * h as usize));
        m
    }

    #[test]
    fn a_whole_session() {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (session, rx, verdict) = start(l.local_addr().unwrap().port());
        let mut s = accept(&l);
        s.write_all(&[0; 4]).unwrap();
        assert_eq!(take(&mut s), [1], "shared");
        let mut init = vec![0, 4, 0, 2];
        init.extend([0; 16]);
        init.extend([0, 0, 0, 2, b'v', b'm']);
        s.write_all(&init).unwrap();
        take::<{ 20 + 4 + 6 * 4 }>(&mut s);
        assert_eq!(take(&mut s), [3, 0, 0, 0, 0, 0, 0, 4, 0, 2], "asks for everything");

        s.write_all(&raw_update(4, 2, [10, 20, 30])).unwrap();
        assert_eq!(take(&mut s), [3, 1, 0, 0, 0, 0, 0, 4, 0, 2], "then for changes");
        expect(&rx, |e| matches!(e, Event::Canvas { width: 4, height: 2 }).then_some(()));
        expect(&rx, |e| matches!(e, Event::Connected).then_some(()));
        expect(&rx, |e| matches!(e, Event::Frame).then_some(()));
        assert_eq!(verdict.load(Ordering::SeqCst), 1);
        let frames = session.frames().take();
        let (0, pic) = &frames[0] else { panic!("one tile") };
        assert_eq!((pic.width, pic.height), (4, 2));
        assert_eq!(pic.plane(0).data[..4], [10, 20, 30, 0]);

        session.key(true, XK_META_L);
        assert_eq!(take(&mut s), [4, 1, 0, 0, 0, 0, 0xff, 0xe9], "Alt, not Meta");
        session.pointer(1, 3, 1);
        assert_eq!(take(&mut s), [5, 1, 0, 3, 0, 1]);
        assert!(session.resize(DisplayRequest::for_pixels(1000, 700, 1.0)), "nothing to retry");

        // A new size, and only then its picture.
        s.write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 3, 0xff, 0xff, 0xff, 0x21]).unwrap();
        assert_eq!(take(&mut s), [3, 0, 0, 0, 0, 0, 0, 3, 0, 3]);
        expect(&rx, |e| matches!(e, Event::Canvas { width: 3, height: 3 }).then_some(()));
        s.write_all(&raw_update(3, 3, [1, 2, 3])).unwrap();
        expect(&rx, |e| matches!(e, Event::Frame).then_some(()));
        assert_eq!(session.frames().take()[0].1.height, 3);

        let started = std::time::Instant::now();
        session.shutdown();
        assert!(started.elapsed() < Duration::from_secs(3));
        take::<10>(&mut s);
        assert_eq!(s.read(&mut [0]).unwrap(), 0, "closed");
    }

    #[test]
    fn a_wrong_password_ends_it() {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (session, rx, verdict) = start(l.local_addr().unwrap().port());
        let mut s = accept(&l);
        s.write_all(&[0, 0, 0, 1, 0, 0, 0, 2, b'n', b'o']).unwrap();
        let msg = expect(&rx, |e| if let Event::Closed(m) = e { m } else { None });
        assert_eq!(msg, "Wrong password");
        assert_eq!(verdict.load(Ordering::SeqCst), 2);
        session.shutdown();
    }

    #[test]
    fn a_drop_is_retried_but_a_goodbye_is_not() {
        for goodbye in [true, false] {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let (session, rx, _) = start(l.local_addr().unwrap().port());
            let mut s = accept(&l);
            s.write_all(&[0; 4]).unwrap();
            let mut init = vec![0, 4, 0, 2];
            init.extend([0; 20]);
            s.write_all(&init).unwrap();
            take::<{ 1 + 20 + 4 + 6 * 4 + 10 }>(&mut s);
            if !goodbye {
                s.write_all(&[0, 0, 0]).unwrap(); // Cut off inside a message.
            }
            drop(s);
            let lost = expect(&rx, |e| match e {
                Event::Lost(_) => Some(true),
                Event::Closed(_) => Some(false),
                _ => None,
            });
            assert_eq!(lost, !goodbye);
            session.shutdown();
        }
    }
}
