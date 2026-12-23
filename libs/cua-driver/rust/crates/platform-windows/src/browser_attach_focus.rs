// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Keeps the person's window in front while the driver connects to their
//! browser. The browser's "Allow remote debugging?" prompt is a window of its
//! own, and Windows lets it take the foreground when nobody has typed for a
//! while, such as during a film or a game played with a controller.

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use crate::browser_platform::{current_foreground_window, restore_foreground_window_assisted};
use cua_driver_core::browser::BrowserForegroundWatch;

/// How long after the connection is made a closing prompt can still pass the
/// foreground on to the browser window.
const SETTLE: Duration = Duration::from_millis(400);
const POLL: Duration = Duration::from_millis(3);

static BROWSER_ALLOWED: AtomicUsize = AtomicUsize::new(0);

/// The one step that needs the browser in front (its address field takes keys
/// only there). It puts the person's window back itself.
pub(crate) struct Allowed(());

pub(crate) fn allow_browser_in_front() -> Allowed {
    BROWSER_ALLOWED.fetch_add(1, Ordering::SeqCst);
    Allowed(())
}

impl Drop for Allowed {
    fn drop(&mut self) {
        BROWSER_ALLOWED.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct ForegroundKeeper {
    stop: Arc<AtomicBool>,
    came_forward: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ForegroundKeeper {
    pub fn start(browser_pid: u32) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let came_forward = Arc::new(AtomicBool::new(false));
        let (stopped, seen) = (stop.clone(), came_forward.clone());
        let mut theirs = current_foreground_window().filter(|w| w.pid != browser_pid);
        let thread = std::thread::spawn(move || {
            let mut until = None;
            loop {
                if stopped.load(Ordering::SeqCst) {
                    let end = *until.get_or_insert_with(|| Instant::now() + SETTLE);
                    if Instant::now() > end {
                        return;
                    }
                }
                if let Some(now) = current_foreground_window() {
                    if now.pid != browser_pid {
                        // The person may go elsewhere meanwhile.
                        theirs = Some(now);
                    } else if BROWSER_ALLOWED.load(Ordering::SeqCst) == 0 {
                        seen.store(true, Ordering::SeqCst);
                        if let Some(window) = theirs {
                            restore_foreground_window_assisted(window, |pid| pid == browser_pid);
                        }
                    }
                }
                std::thread::sleep(POLL);
            }
        });
        Self {
            stop,
            came_forward,
            thread: Some(thread),
        }
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl BrowserForegroundWatch for ForegroundKeeper {
    fn finish(mut self: Box<Self>) -> bool {
        self.end();
        self.came_forward.load(Ordering::SeqCst)
    }
}

impl Drop for ForegroundKeeper {
    fn drop(&mut self) {
        self.end();
    }
}
