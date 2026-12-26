// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! What the live layer needs to know about the operating system. The rules
//! that use these facts are platform-neutral, so every platform builds and
//! tests them. Input, capture and accessibility stay in the native SDK;
//! capture backends are in `source` and process identity in `target`.

use std::time::Duration;

/// The modifier of application shortcuts.
pub const PRIMARY: &str = if cfg!(target_os = "macos") {
    "cmd"
} else {
    "ctrl"
};

/// AppKit shows hover feedback only in the active app. There a hover needs
/// foreground delivery, and it activates the view's window first.
pub const HOVER_ACTIVATES: bool = cfg!(target_os = "macos");

/// Check the native receipt for this exact window. On X11, bring_to_front
/// reports the requested ID and the old active window, so independently
/// read the keyboard focus (including focused descendants) after the call.
pub async fn activation_verified(data: &serde_json::Value, pid: u32, id: u64) -> bool {
    if data["activated"] == true
        && data["pid"] == pid
        && data["window_id"] == id
        && data["exact_window_effect"]["verified"] == true
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        use platform_linux::{wayland, x11};
        if wayland::is_wayland() {
            return tokio::task::spawn_blocking(move || {
                wayland::hyprland::is_session()
                    && wayland::hyprland::target_is_active(id, Some(pid)).unwrap_or(false)
            })
            .await
            .unwrap_or(false);
        }
        data["window_id"] == id
            && tokio::task::spawn_blocking(move || x11::focused_window_among(&[id]) == Some(id))
                .await
                .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        let expected = format!("0x{id:x}");
        data["landed_on_target"] == true
            && data["target_hwnd"] == expected
            && data["now_fg_hwnd"] == expected
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    false
}

/// The accessibility role of a native tooltip that is its own window. Its
/// image is shown read only and never becomes the actor's window.
pub const TOOLTIP_ROLE: Option<&str> = if cfg!(target_os = "macos") {
    Some("AXHelpTag")
} else {
    None
};

/// macOS window bounds are in points. Windows reports physical pixels and
/// the Wayland desktop frame uses logical pixels.
pub const BOUNDS_IN_POINTS: bool = cfg!(target_os = "macos");

/// How long an app needs to register a pointer move as a hover where the
/// native move returns first. The X11 SDK dwells inside its own move
/// (`move_dwell_ms`).
pub fn hover_dwell() -> Option<Duration> {
    #[cfg(target_os = "windows")]
    {
        Some(platform_windows::input::mouse::hover_dwell())
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// The dwell a desktop pointer move asks of the SDK. On X11 a desktop move
/// observes hover effects only with one, so use the SDK default.
pub fn move_dwell_ms() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        (!platform_linux::wayland::is_wayland())
            .then(|| platform_linux::input::clamp_hover_dwell(None))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// On X11 a field can read back immediately and still post a validation
/// dialog on a later event-loop turn. Respect a shorter host observation
/// budget, including zero.
pub fn edit_window_wait() -> Duration {
    #[cfg(target_os = "linux")]
    if !platform_linux::wayland::is_wayland() {
        return cua_driver_core::window_observation::window_change_timeout()
            .min(Duration::from_millis(300));
    }
    Duration::ZERO
}

/// The budget of the single read-only retry after a cold accessibility
/// provider returned no control within the default walk. The first Windows
/// UIA call can still be loading COM or connecting to the provider.
pub const COLD_TREE_RETRY_MS: Option<u64> = if cfg!(target_os = "windows") {
    Some(5_000)
} else {
    None
};

/// Whether native menus fit the session's delivery. The X11 menu tool binds
/// the window and honors background delivery. Other native menu routes may
/// activate a window, so they need foreground delivery.
pub fn menus(foreground: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = foreground;
        platform_linux::desktop::desktop() == platform_linux::desktop::Desktop::X11
    }
    #[cfg(not(target_os = "linux"))]
    {
        foreground
    }
}

/// Report only the selected window. AX focus is scoped to this process.
/// An unknown fact (including Wayland without a focus source) is None.
pub fn focus(_pid: u32, window: u64) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        (!platform_linux::wayland::is_wayland())
            .then(|| platform_linux::x11::focused_window_among(&[window]))
            .flatten()
    }
    #[cfg(target_os = "windows")]
    {
        platform_windows::input::mouse::foreground_window()
            .ok()
            .filter(|id| *id == window)
    }
    #[cfg(target_os = "macos")]
    {
        platform_macos::ax::bindings::focused_window_id_of_pid(_pid as i32)
            .map(|id| u64::from(id.own))
            .filter(|id| *id == window)
    }
}

/// The Windows SDK's owned_windows list can include another process's dialog.
pub fn owned_by(_pid: u32, _window: u64) -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::{Foundation::HWND, UI::WindowsAndMessaging::GetWindowThreadProcessId};
        let mut actual = 0;
        // SAFETY: GetWindowThreadProcessId checks the handle. The out pointer
        // is writable and lives until this synchronous query returns.
        unsafe {
            GetWindowThreadProcessId(HWND(_window as *mut _), Some(&mut actual)) != 0
                && actual == _pid
        }
    }
    #[cfg(not(target_os = "windows"))]
    false
}

/// Only classify a visible process. Listing windows must never connect to
/// a debugger, enumerate private tabs or initiate browser approval.
pub async fn browser(pid: u32) -> Option<cua_driver_core::browser::BrowserClassification> {
    use cua_driver_core::browser::BrowserPlatform;
    #[cfg(target_os = "linux")]
    use platform_linux::browser_platform::LinuxBrowserPlatform as Platform;
    #[cfg(target_os = "macos")]
    use platform_macos::browser::MacOsBrowserPlatform as Platform;
    #[cfg(target_os = "windows")]
    use platform_windows::browser_platform::WindowsBrowserPlatform as Platform;
    Platform
        .classify_browser(i64::from(pid))
        .await
        .ok()
        .filter(|c| c.is_browser)
}

/// Whether this is the browser the person opens web pages with. Linux is not
/// asked, and there the front one counts.
pub fn default_browser(pid: u32) -> bool {
    #[cfg(target_os = "macos")]
    return i32::try_from(pid).is_ok_and(platform_macos::apps::nsworkspace::is_default_browser);
    #[cfg(target_os = "windows")]
    return platform_windows::browser_platform::is_default_browser(pid);
    #[cfg(target_os = "linux")]
    {
        let _ = pid;
        false
    }
}

/// Let a browser go on that macOS has paused because the Mac ran out of
/// memory. Reports whether it had to, and fails if it could not.
pub async fn wake(pid: u32) -> anyhow::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        use platform_macos::low_memory::{is_paused, resume};
        let pid = i32::try_from(pid)?;
        if !is_paused(pid) {
            return Ok(false);
        }
        anyhow::ensure!(
            tokio::task::spawn_blocking(move || resume(pid)).await?,
            "The Mac ran out of memory and macOS paused the browser, so it cannot answer. It could \
             not be resumed from here. Tell the user: in the Force Quit window, choose the browser \
             and Resume, and close what uses the most memory."
        );
        Ok(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        Ok(false)
    }
}

/// The windows that can show web pages first, in the given order. What a
/// browser says in a small window of its own, such as "Restore pages?" after a
/// crash, comes last.
pub async fn page_windows_first(pid: u32, ids: Vec<u64>) -> Vec<u64> {
    #[cfg(target_os = "macos")]
    if ids.len() > 1 {
        let known = tokio::task::spawn_blocking(move || {
            platform_macos::ax::bindings::standard_windows_of_pid(pid as i32)
        });
        if let Ok(Some(pages)) = known.await {
            let is_page = |id: &u64| u32::try_from(*id).is_ok_and(|id| pages.contains(&id));
            let (mut first, rest): (Vec<_>, Vec<_>) = ids.into_iter().partition(is_page);
            first.extend(rest);
            return first;
        }
    }
    let _ = pid;
    ids
}
