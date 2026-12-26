// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Programs macOS pauses when the Mac runs out of memory.
//!
//! macOS then stops whole apps and shows its "Your system has run out of
//! application memory" window, where the person can let one go on with Resume.
//! A paused browser still owns its windows and its debugging port, so without
//! this check it only looks as if it never answered. The kernel lets no other
//! program undo the pause, so [`resume`] presses that same button. It works on
//! the window where it is and brings nothing to the front.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use core_foundation::{
    base::{CFRelease, CFType, CFTypeRef, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFDictionary,
    propertylist::{self, kCFPropertyListImmutable},
    string::CFString,
};

use crate::ax::bindings::{
    copy_ax_windows, copy_bool_attr, copy_children, copy_string_attr, kAXErrorSuccess,
    perform_action, AXUIElementCreateApplication, AXUIElementRef, AXUIElementSetAttributeValue,
    AXUIElementSetMessagingTimeout,
};

/// `PROC_FLAG_PA_SUSP`: suspended because the system ran out of memory.
const PAUSED: u32 = 0x1000;
/// The window's texts in every language, by the ids of its interface file.
const LABELS: &str =
    "/System/Library/CoreServices/loginwindow.app/Contents/Resources/LowMemoryPanel.loctable";
const RESUME: (&str, &str) = ("uev-Kj-VfA.title", "Resume");
const FORCE_QUIT: (&str, &str) = ("yjN-5A-nwb.title", "Force Quit");
/// A program that was paused for long comes back from disk first.
const ANSWERS_WITHIN: Duration = Duration::from_secs(20);

/// Whether macOS has paused this process for lack of memory.
pub fn is_paused(pid: i32) -> bool {
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    unsafe {
        let mut info: libc::proc_bsdinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        ) == size
            && info.pbi_flags & PAUSED != 0
    }
}

/// Let a paused program go on and wait until it answers. `false` if it is
/// still paused, for example because the window was closed.
pub fn resume(pid: i32) -> bool {
    let Some(name) = crate::apps::get_app_name_for_pid(pid) else {
        return false;
    };
    press_resume(&name, || !is_paused(pid));
    let deadline = Instant::now() + ANSWERS_WITHIN;
    let app = Element(unsafe { AXUIElementCreateApplication(pid) });
    app.patience(1.0);
    while !is_paused(pid) {
        if app.text("AXRole").is_some() || Instant::now() >= deadline {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// An owned reference to an accessibility element.
struct Element(AXUIElementRef);

impl Drop for Element {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0 as CFTypeRef) };
        }
    }
}

impl Element {
    fn patience(&self, seconds: f32) {
        unsafe { AXUIElementSetMessagingTimeout(self.0, seconds) };
    }

    fn text(&self, attribute: &str) -> Option<String> {
        unsafe { copy_string_attr(self.0, attribute) }
    }

    fn is(&self, attribute: &str) -> bool {
        unsafe { copy_bool_attr(self.0, attribute) == Some(true) }
    }

    fn children(&self) -> Vec<Element> {
        let children = unsafe { copy_children(self.0) };
        children.into_iter().map(Element).collect()
    }

    fn select(&self, on: bool) -> bool {
        let key = CFString::from_static_string("AXSelected");
        let value = CFBoolean::from(on);
        unsafe {
            AXUIElementSetAttributeValue(self.0, key.as_concrete_TypeRef(), value.as_CFTypeRef())
                == kAXErrorSuccess
        }
    }

    /// Everything below this element, itself included.
    fn all(self, depth: usize, out: &mut Vec<Element>) {
        if depth > 0 {
            for child in self.children() {
                child.all(depth - 1, out);
            }
        }
        out.push(self);
    }
}

fn press_resume(name: &str, done: impl Fn() -> bool) {
    let owners = crate::apps::nsworkspace::running_pids_for_bundle("com.apple.loginwindow");
    let Some(owner) = owners.into_iter().next() else {
        return;
    };
    let app = Element(unsafe { AXUIElementCreateApplication(owner) });
    app.patience(3.0);
    let mut parts = Vec::new();
    for window in unsafe { copy_ax_windows(app.0) } {
        Element(window).all(5, &mut parts);
    }
    let role = |e: &Element, role: &str| e.text("AXRole").as_deref() == Some(role);
    let (resume, quit) = labels();
    let Some(button) = parts.iter().find(|e| {
        role(e, "AXButton")
            && e.text("AXTitle")
                .is_some_and(|t| is_resume(&t, &resume, &quit))
    }) else {
        return;
    };
    let rows: Vec<_> = parts.iter().filter(|e| role(e, "AXRow")).collect();
    // The person may be choosing an app in this window: leave their choice.
    let chosen = rows.iter().find(|row| row.is("AXSelected"));
    for row in rows.iter().filter(|row| names(row, name)) {
        if !row.select(true) {
            continue;
        }
        let ready = Instant::now() + Duration::from_secs(1);
        while !button.is("AXEnabled") && Instant::now() < ready {
            std::thread::sleep(Duration::from_millis(20));
        }
        if button.is("AXEnabled") {
            unsafe { perform_action(button.0, "AXPress") };
            let until = Instant::now() + Duration::from_secs(2);
            while !done() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        match chosen {
            Some(row) => row.select(true),
            None => row.select(false),
        };
        if done() {
            return;
        }
    }
}

/// Whether this row of the window is the app's.
fn names(row: &Element, name: &str) -> bool {
    let cells = row.children();
    let texts = cells.iter().flat_map(Element::children);
    texts
        .into_iter()
        .any(|e| e.text("AXValue").as_deref() == Some(name))
}

/// Never the button next to it, which ends the app.
fn is_resume(title: &str, resume: &HashSet<String>, quit: &HashSet<String>) -> bool {
    resume.contains(title) && !quit.contains(title)
}

/// What the two buttons are called, in every language.
fn labels() -> (HashSet<String>, HashSet<String>) {
    let mut resume = HashSet::from([RESUME.1.to_owned()]);
    let mut quit = HashSet::from([FORCE_QUIT.1.to_owned()]);
    let table = std::fs::read(LABELS).ok().and_then(|bytes| {
        let data = CFData::from_buffer(&bytes);
        let (list, _) = propertylist::create_with_data(data, kCFPropertyListImmutable).ok()?;
        let list = unsafe { CFType::wrap_under_create_rule(list) };
        list.downcast::<CFDictionary>()
    });
    let Some(table) = table else {
        return (resume, quit);
    };
    let (_, languages) = table.get_keys_and_values();
    for language in languages {
        if language.is_null() {
            continue;
        }
        let words = unsafe { CFType::wrap_under_get_rule(language as CFTypeRef) };
        let Some(words) = words.downcast::<CFDictionary>() else {
            continue;
        };
        for ((key, _), into) in [(RESUME, &mut resume), (FORCE_QUIT, &mut quit)] {
            let key = CFString::from_static_string(key);
            if let Some(word) = words.find(key.as_CFTypeRef()) {
                let word = unsafe { CFType::wrap_under_get_rule(*word as CFTypeRef) };
                into.extend(word.downcast::<CFString>().map(|word| word.to_string()));
            }
        }
    }
    (resume, quit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_process_is_not_paused() {
        assert!(!is_paused(std::process::id() as i32));
        assert!(!is_paused(-1));
    }

    #[test]
    fn resume_is_told_from_force_quit_in_every_language() {
        let (resume, quit) = labels();
        assert!(resume.is_disjoint(&quit));
        assert!(is_resume("Resume", &resume, &quit));
        assert!(!is_resume("Force Quit", &resume, &quit));
        if std::path::Path::new(LABELS).exists() {
            assert!(is_resume("Fortsetzen", &resume, &quit));
            assert!(!is_resume("Sofort beenden", &resume, &quit));
        }
    }

    /// Needs a paused program and the macOS window: `CUA_TEST_PAUSED_PID`.
    #[test]
    #[ignore]
    fn resumes_a_paused_program() {
        let pid = std::env::var("CUA_TEST_PAUSED_PID")
            .unwrap()
            .parse()
            .unwrap();
        assert!(is_paused(pid));
        assert!(resume(pid));
        assert!(!is_paused(pid));
    }
}
