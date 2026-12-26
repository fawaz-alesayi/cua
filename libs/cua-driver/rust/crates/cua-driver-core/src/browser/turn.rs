// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! One driver at a time connects to a browser.
//!
//! The browser asks for each new connection separately, and its prompts do
//! not say which connection they belong to. Two drivers that connect at the
//! same moment would press, wait for and close each other's prompt.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::time::Instant;

/// How long to wait for the others. After that this driver goes ahead: one of
/// them may be waiting for a person.
const TURN_BOUND: Duration = Duration::from_secs(45);

/// This driver's turn. It ends when this is dropped, or with the process.
pub(super) struct AttachTurn {
    _lock: Option<File>,
}

/// Wait for this driver's turn to connect to the browser `pid`.
pub(super) async fn attach_turn(pid: i64) -> AttachTurn {
    if cfg!(test) {
        // The tests' browsers are not real, and share their process ids.
        return AttachTurn { _lock: None };
    }
    // Private to the user where the system has such a folder.
    let folder = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|folder| !folder.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    turn_in(&folder, pid, TURN_BOUND).await
}

async fn turn_in(folder: &Path, pid: i64, bound: Duration) -> AttachTurn {
    let path = folder.join(format!("cua-driver-attach-{pid}.lock"));
    // Without the file there is no turn to wait for; connecting still works.
    let Ok(file) = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
    else {
        return AttachTurn { _lock: None };
    };
    let deadline = Instant::now() + bound;
    loop {
        match file.try_lock() {
            Ok(()) => return AttachTurn { _lock: Some(file) },
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return AttachTurn { _lock: None },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drivers_take_turns_per_browser_and_nobody_waits_forever() {
        let folder = tempfile::tempdir().unwrap();
        let short = Duration::from_millis(120);
        let first = turn_in(folder.path(), 7, short).await;
        assert!(first._lock.is_some());
        assert!(turn_in(folder.path(), 8, short).await._lock.is_some());
        assert!(turn_in(folder.path(), 7, short).await._lock.is_none());
        let waiting = turn_in(folder.path(), 7, Duration::from_secs(20));
        let ending = async {
            tokio::time::sleep(short).await;
            drop(first);
        };
        let (second, ()) = tokio::join!(waiting, ending);
        assert!(second._lock.is_some());
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_used_does_not_stop_anyone() {
        let turn = turn_in(Path::new("/nowhere/at/all"), 7, TURN_BOUND).await;
        assert!(turn._lock.is_none());
    }
}
