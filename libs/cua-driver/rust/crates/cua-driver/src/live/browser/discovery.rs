// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Select from the same visible, ranked windows as apps. Classification
//! uses process metadata only and never probes a debugging endpoint.

use super::Live;
use crate::live::{invoke, os, structured};
use anyhow::{ensure, Context, Result};
use cua_driver_core::browser::{types::BrowserProcessRole, BrowserClassification};
use serde_json::{json, Value};

fn supported(class: &BrowserClassification) -> bool {
    class.supports_cdp
        && matches!(
            class.process_role,
            BrowserProcessRole::StandaloneConsumer | BrowserProcessRole::EmbeddedApplication
        )
}

/// Without a selection only a real browser will do. An app that is built with
/// one, such as an editor or a chat client, has to be selected by name.
fn suits(class: &BrowserClassification, selected: bool) -> bool {
    supported(class) && (selected || class.process_role == BrowserProcessRole::StandaloneConsumer)
}

impl Live {
    pub(in crate::live) fn browser_hint(
        &self,
        class: &BrowserClassification,
        pid: u32,
        window: Option<u64>,
        title: &str,
    ) -> Value {
        let attached = self.browser.attached().filter(|b| {
            b.driver.target.pid == pid
                && Some(b.window_id) == window
                && b.driver.target.verify().is_ok()
        });
        let cdp = if attached.is_some() {
            "attached"
        } else if supported(class) {
            "available"
        } else {
            "unavailable"
        };
        let mut hint = json!({"engine":class.engine,"product":class.product_kind,"cdp":cdp,
            "activeTabHint":title.chars().take(120).collect::<String>()});
        if let Some(id) = attached.map(|b| &b.tab_id) {
            hint["tab"] = json!(id);
        }
        hint
    }

    /// The browser's windows to work from, the best one first.
    pub(super) async fn browser_windows(&self) -> Result<Vec<Window>> {
        // Use exactly the selection apps reports. Once a selected process
        // exits, only a newly verified, unambiguous browser may be used.
        let selected = self.selected();
        let mut windows = Vec::new();
        for (pid, app) in self.visible().await? {
            if os::browser(pid)
                .await
                .as_ref()
                .is_some_and(|class| suits(class, selected == Some(pid)))
            {
                windows.extend(app.windows.into_iter().map(|(rank, id, _)| Window {
                    pid,
                    id,
                    rank,
                }));
            }
        }
        // The person's own browser first, wherever it is. A test browser some
        // other program has in front is not it.
        let usual = |w: &Window| Some(w.pid) == selected || os::default_browser(w.pid);
        if !windows.iter().any(usual) {
            windows.extend(self.windows_elsewhere().await?);
        }
        if windows.iter().any(usual) {
            windows.retain(usual);
        }
        in_order(windows, selected)
    }

    /// Browser windows on another Space or desktop than the person's. Work in
    /// the background does not depend on where they are looking. A minimized
    /// or hidden window does not count: the browser would bring it back.
    async fn windows_elsewhere(&self) -> Result<Vec<Window>> {
        let reply = invoke(&self.driver, "list_windows", json!({})).await?;
        ensure!(!reply.is_error, "window discovery failed: {}", reply.text);
        let mut found = Vec::new();
        for (pid, window) in elsewhere(&structured(&reply)?) {
            if os::browser(pid)
                .await
                .as_ref()
                .is_some_and(|class| suits(class, false))
            {
                found.push(window);
            }
        }
        Ok(found)
    }
}

fn elsewhere(data: &Value) -> Vec<(u32, Window)> {
    let windows = data["windows"].as_array().map_or(&[][..], Vec::as_slice);
    windows
        .iter()
        .filter(|w| {
            w["on_current_space"] == false
                && w["layer"] == 0
                && w["title"].as_str().is_some_and(|title| !title.is_empty())
        })
        .filter_map(|w| {
            let pid = u32::try_from(w["pid"].as_u64()?).ok()?;
            Some((
                pid,
                Window {
                    pid,
                    id: w["window_id"].as_u64()?,
                    rank: w["z_index"].as_i64(),
                },
            ))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Window {
    pub pid: u32,
    pub id: u64,
    rank: Option<i64>,
}

fn choose(mut windows: Vec<Window>, selected: Option<u32>) -> Result<Window> {
    if let Some(pid) = selected.filter(|&p| windows.iter().any(|w| w.pid == p)) {
        windows.retain(|w| w.pid == pid);
    }
    let front = windows.iter().max_by_key(|w| w.rank).context(
        "No browser window to work in. If the browser is not running, start it with apps \
             (launch), which leaves it behind the other windows. If its windows are all \
             minimized or hidden, ask the user to show one.",
    )?;
    ensure!(
        windows.len() == 1 || windows.iter().all(|w| w.rank.is_some()
            && (w.id == front.id && w.pid == front.pid || w.rank < front.rank)),
        "Ambiguous browser windows. Select a PID with apps and bring the intended window to the front."
    );
    Ok(*front)
}

/// The chosen window, then the others of the same browser. Any of them leads
/// to it, should the first be gone or show no page.
fn in_order(windows: Vec<Window>, selected: Option<u32>) -> Result<Vec<Window>> {
    let first = choose(windows.clone(), selected)?;
    let mut order = windows;
    order.retain(|w| w.pid == first.pid);
    order.sort_by_key(|w| (w.id != first.id, std::cmp::Reverse(w.rank)));
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_other_windows_of_the_same_browser_follow_the_chosen_one() {
        let window = |pid, id, rank| Window {
            pid,
            id,
            rank: Some(rank),
        };
        let windows = vec![
            window(7, 1, 1),
            window(8, 4, 9),
            window(7, 2, 5),
            window(7, 3, 3),
        ];
        let ids = |selected| -> Vec<u64> {
            let order = in_order(windows.clone(), selected).unwrap();
            order.iter().map(|w| w.id).collect()
        };
        assert_eq!(ids(Some(7)), [2, 3, 1]);
        assert_eq!(ids(None), [4]);
    }

    #[test]
    fn windows_on_another_space_are_found_but_hidden_ones_are_not() {
        let data = json!({"windows":[
            {"pid":7,"window_id":1,"layer":0,"title":"Mail","on_current_space":false,"z_index":3},
            {"pid":7,"window_id":2,"layer":0,"title":"Minimized","on_current_space":true,"z_index":2},
            {"pid":7,"window_id":3,"layer":0,"title":"Hidden","on_current_space":null,"z_index":1},
            {"pid":7,"window_id":4,"layer":0,"title":"","on_current_space":false,"z_index":0},
            {"pid":7,"window_id":5,"layer":3,"title":"Panel","on_current_space":false,"z_index":9}
        ]});
        let found = elsewhere(&data);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.id, 1);
    }

    #[test]
    fn prefer_selected_browser_then_unambiguous_front_never_enumeration_order() {
        let a = Window {
            pid: 11,
            id: 1,
            rank: Some(2),
        };
        let b = Window {
            pid: 22,
            id: 2,
            rank: Some(3),
        };
        assert_eq!(choose(vec![b, a], Some(11)).unwrap(), a);
        assert_eq!(choose(vec![a, b], None).unwrap(), b);
        assert_eq!(choose(vec![a, b], Some(77)).unwrap(), b);
        let alone = Window { rank: None, ..a };
        assert_eq!(choose(vec![alone], None).unwrap(), alone);
        assert!(choose(vec![alone, b], None).is_err());
        assert!(choose(vec![a, Window { rank: a.rank, ..b }], None).is_err());
        assert!(choose(vec![], None).is_err());
    }
}
