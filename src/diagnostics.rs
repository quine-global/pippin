// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 pippin contributors.

//! Evidence for freezes: a log file for launches whose output goes nowhere,
//! and a watchdog that reports when the main thread stops answering events.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Busy for this long without a break is a freeze to the user.
const STUCK_AFTER: Duration = Duration::from_secs(2);
const CHECK_EVERY: Duration = Duration::from_millis(500);

/// What the main thread is doing and since when; `None` while it waits for
/// events, which is not a freeze however long it lasts.
static DOING: Mutex<Option<(&'static str, Instant)>> = Mutex::new(None);

/// Call when the main thread starts on something that could block.
pub fn busy(what: &'static str) {
    *DOING.lock() = Some((what, Instant::now()));
}

/// Call when the main thread goes back to waiting for events.
pub fn idle() {
    *DOING.lock() = None;
}

/// The log file, on macOS when stderr is `/dev/null`, as it is for an app
/// opened from Finder. On Linux the desktop's journal has the output.
pub fn log_path() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") || !stderr_is_null() {
        return None;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute())?;
    Some(home.join("Library/Logs/pippin/pippin.log"))
}

fn stderr_is_null() -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat fills `st` when it returns 0, and it is only read then.
    let rdev = unsafe {
        if libc::fstat(libc::STDERR_FILENO, st.as_mut_ptr()) != 0 {
            return false;
        }
        st.assume_init().st_rdev
    };
    std::fs::metadata("/dev/null").is_ok_and(|m| m.rdev() == rdev as u64)
}

/// Starts a new log readable only by the user, keeping the previous run's as
/// `pippin.previous.log`: a frozen app is usually reopened before anyone looks.
pub fn create_log(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::rename(path, path.with_extension("previous.log")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

/// Sends panics to the log too; their usual message goes to stderr.
pub fn log_panics() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!("{info}\n{}", std::backtrace::Backtrace::force_capture());
        default(info);
    }));
}

/// Watches the main thread from another one. With `stacks`, the first freeze
/// also has macOS's `sample` write every thread's stack to that file.
pub fn watch(stacks: Option<PathBuf>) {
    let spawned = std::thread::Builder::new().name("watchdog".into()).spawn(move || {
        let mut stacks = stacks;
        let mut reported = None;
        loop {
            std::thread::sleep(CHECK_EVERY);
            let doing = *DOING.lock();
            match check(doing, &mut reported, Instant::now()) {
                Some(Change::Stuck(what, t)) => {
                    tracing::warn!("main thread stuck for {:.1} s: {what}", t.as_secs_f32());
                    if let Some(file) = stacks.take() {
                        write_stacks(&file);
                    }
                }
                Some(Change::Recovered(what)) => tracing::warn!("main thread moving again after: {what}"),
                None => {}
            }
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("no freeze watchdog: {e}");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Stuck(&'static str, Duration),
    Recovered(&'static str),
}

/// Reports each freeze once when it starts and once when it ends.
fn check(
    doing: Option<(&'static str, Instant)>,
    reported: &mut Option<(&'static str, Instant)>,
    now: Instant,
) -> Option<Change> {
    if let Some((what, _)) = reported.take_if(|r| Some(*r) != doing) {
        return Some(Change::Recovered(what));
    }
    let (what, since) = doing?;
    let stuck = now.saturating_duration_since(since);
    if reported.is_some() || stuck < STUCK_AFTER {
        return None;
    }
    *reported = doing;
    Some(Change::Stuck(what, stuck))
}

fn write_stacks(file: &Path) {
    let status = std::process::Command::new("/usr/bin/sample")
        .args([&std::process::id().to_string(), "1", "-file"])
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => tracing::warn!("wrote thread stacks to {}", file.display()),
        Ok(s) => tracing::warn!("sample failed: {s}"),
        Err(e) => tracing::warn!("can't run sample: {e}"),
    }
}

/// Logs frames a window couldn't draw, once per run of them.
#[derive(Default)]
pub struct SkippedFrames(u64);

impl SkippedFrames {
    pub fn skipped(&mut self, window: &str, why: &dyn std::fmt::Debug) {
        if self.0 == 0 {
            tracing::warn!("{window}: frame not drawn: {why:?}");
        }
        self.0 += 1;
    }

    pub fn drawn(&mut self, window: &str) {
        if self.0 > 0 {
            tracing::warn!("{window}: drawing again after {} skipped frames", self.0);
            self.0 = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_a_freeze_once_and_its_end() {
        let t = Instant::now();
        let after = |s| t + Duration::from_secs(s);
        let mut reported = None;
        assert_eq!(check(None, &mut reported, after(60)), None);
        assert_eq!(check(Some(("a", t)), &mut reported, after(1)), None);
        assert_eq!(check(Some(("a", t)), &mut reported, after(3)), Some(Change::Stuck("a", Duration::from_secs(3))));
        assert_eq!(check(Some(("a", t)), &mut reported, after(9)), None);
        assert_eq!(check(None, &mut reported, after(10)), Some(Change::Recovered("a")));
        assert_eq!(check(None, &mut reported, after(11)), None);
    }

    #[test]
    fn a_new_log_keeps_the_previous_one() {
        let dir = std::env::temp_dir().join(format!("pippin-log-{}", uuid::Uuid::new_v4()));
        let path = dir.join("pippin.log");
        for text in ["one", "two", "three"] {
            io::Write::write_all(&mut create_log(&path).unwrap(), text.as_bytes()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "three");
        assert_eq!(std::fs::read_to_string(dir.join("pippin.previous.log")).unwrap(), "two");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
