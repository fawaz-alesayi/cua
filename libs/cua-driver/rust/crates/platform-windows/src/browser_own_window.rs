// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Windows of the browser that belong to an agent. Chromium does not draw a
//! page on Windows unless it is in a window, so an agent's tab gets one that
//! nobody sees: beyond every screen, transparent, not in the taskbar or
//! Alt+Tab, and never activated.

use std::collections::HashSet;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, COLORREF, HANDLE, HWND, LPARAM, RECT, WAIT_TIMEOUT, WPARAM,
};
use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetPropW, GetSystemMetrics, GetWindow, GetWindowLongPtrW,
    GetWindowRect, GetWindowThreadProcessId, IsWindow, IsWindowVisible, RemovePropW,
    SendMessageTimeoutW, SetLayeredWindowAttributes, SetPropW, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, GWL_EXSTYLE, GWL_STYLE, GW_OWNER, HWND_BOTTOM, HWND_TOP, LWA_ALPHA,
    SMTO_ABORTIFHUNG, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOSIZE, SW_HIDE,
    SW_SHOWNOACTIVATE, WM_APPCOMMAND, WS_EX_APPWINDOW, WS_EX_LAYERED, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT, WS_THICKFRAME,
};

/// The "close" key of a keyboard, which closes one tab in a browser.
const APPCOMMAND_CLOSE: isize = 31;

const CONCEALED: isize =
    (WS_EX_LAYERED.0 | WS_EX_TOOLWINDOW.0 | WS_EX_NOACTIVATE.0 | WS_EX_TRANSPARENT.0) as isize;

fn handle(window: u64) -> HWND {
    HWND(window as usize as *mut _)
}

/// A place no screen shows, a different one each time.
pub(crate) fn place() -> (i32, i32) {
    let (x, y, width, height) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.subsec_nanos());
    let spread = (nanos / 100 ^ std::process::id()) % 4000;
    let beyond = |start: i32, size: i32| (start + size).clamp(0, 12_000) + 4_000;
    (beyond(x, width) + spread as i32, beyond(y, height))
}

/// The browser's own top-level windows, not its menus and bubbles.
pub(crate) fn list(pid: u32) -> HashSet<u64> {
    struct Search {
        pid: u32,
        found: HashSet<u64>,
    }
    unsafe extern "system" fn each(window: HWND, search: LPARAM) -> windows::core::BOOL {
        let search = unsafe { &mut *(search.0 as *mut Search) };
        let mut owner = 0u32;
        unsafe { GetWindowThreadProcessId(window, Some(&mut owner)) };
        if owner == search.pid && unsafe { IsWindowVisible(window) }.as_bool() {
            let mut class = [0u16; 32];
            let length = unsafe { GetClassNameW(window, &mut class) }.max(0) as usize;
            // A frame that can be resized and no owner: menus, bubbles and
            // prompts have the same class.
            let frame = unsafe { GetWindowLongPtrW(window, GWL_STYLE) } & WS_THICKFRAME.0 as isize;
            let owned =
                unsafe { GetWindow(window, GW_OWNER) }.is_ok_and(|owner| !owner.0.is_null());
            let class = String::from_utf16_lossy(&class[..length]);
            if class == "Chrome_WidgetWin_1" && frame != 0 && !owned {
                search.found.insert(window.0 as usize as u64);
            }
        }
        true.into()
    }
    let mut search = Search {
        pid,
        found: HashSet::new(),
    };
    let _ = unsafe { EnumWindows(Some(each), LPARAM(&mut search as *mut Search as isize)) };
    search.found
}

/// On every concealed window: the process that is to close it.
const KEEPER: PCWSTR = w!("CuaDriverKeeper");

fn runs(pid: u32) -> bool {
    let Ok(process) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
        return false;
    };
    let running = unsafe { WaitForSingleObject(process, 0) } == WAIT_TIMEOUT;
    let _ = unsafe { CloseHandle(process) };
    running
}

/// Close the windows of drivers that ended without doing it, by a crash for
/// one. Nobody else can: nobody sees them.
pub(crate) fn sweep(pid: u32) {
    for id in list(pid) {
        let window = handle(id);
        let keeper = unsafe { GetPropW(window, KEEPER) }.0 as usize as u32;
        if keeper != 0 && !runs(keeper) {
            // Tab by tab: closing a window with several makes some browsers ask
            // the person whether they mean it.
            for _ in 0..30 {
                let close_tab = LPARAM(APPCOMMAND_CLOSE << 16);
                unsafe {
                    SendMessageTimeoutW(
                        window,
                        WM_APPCOMMAND,
                        WPARAM(window.0 as usize),
                        close_tab,
                        SMTO_ABORTIFHUNG,
                        500,
                        None,
                    )
                };
                std::thread::sleep(std::time::Duration::from_millis(50));
                if !unsafe { IsWindow(Some(window)) }.as_bool() {
                    break;
                }
            }
        }
    }
}

pub(crate) fn conceal(window: u64) {
    let window = handle(window);
    let (x, y) = place();
    unsafe {
        let keeper = HANDLE(std::process::id() as usize as *mut _);
        let _ = SetPropW(window, KEEPER, Some(keeper));
        // The taskbar and Alt+Tab only read these when a window appears.
        let _ = ShowWindow(window, SW_HIDE);
        let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        SetWindowLongPtrW(
            window,
            GWL_EXSTYLE,
            (style | CONCEALED) & !(WS_EX_APPWINDOW.0 as isize),
        );
        let _ = SetLayeredWindowAttributes(window, COLORREF(0), 0, LWA_ALPHA);
        let _ = SetWindowPos(
            window,
            Some(HWND_BOTTOM),
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
        let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
    }
}

/// Make it an ordinary window in the middle of the main screen, in front.
pub(crate) fn reveal(window: u64) -> bool {
    let window = handle(window);
    unsafe {
        let mut area = RECT::default();
        if GetWindowRect(window, &mut area).is_err() {
            return false;
        }
        let middle = |screen: i32, size: i32| ((screen - size) / 2).max(0);
        // From now on it is the person's to close as well.
        let _ = RemovePropW(window, KEEPER);
        let _ = ShowWindow(window, SW_HIDE);
        let style = GetWindowLongPtrW(window, GWL_EXSTYLE);
        SetWindowLongPtrW(window, GWL_EXSTYLE, style & !CONCEALED);
        let _ = SetWindowPos(
            window,
            Some(HWND_TOP),
            middle(GetSystemMetrics(SM_CXSCREEN), area.right - area.left),
            middle(GetSystemMetrics(SM_CYSCREEN), area.bottom - area.top),
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
        let _ = ShowWindow(window, SW_SHOWNOACTIVATE);
        crate::input::force_foreground_assisted(window).0
    }
}
