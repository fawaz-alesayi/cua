// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! One attachment per live actor. Only a verified capability can be sent to
//! the registry. The short tab ids in observations are local aliases.

use super::*;
use crate::live::{os, target::Target};
use serde::Deserialize;
use std::{collections::HashSet, sync::Arc};

#[derive(Default)]
pub(super) enum Attachment {
    #[default]
    Detached,
    Attached(Box<Binding>),
}

pub(super) struct Binding {
    pub driver: Driver,
    pub window_id: u64,
    target_id: String,
    pub tabs: Vec<Tab>,
    pub tab_id: String,
    pinned: bool,
    /// The tabs that were there before the agent had one.
    pub theirs: HashSet<String>,
    pub last_view: Option<page::LastView>,
}

#[derive(Deserialize)]
pub(super) struct Tab {
    #[serde(skip)]
    pub id: String,
    tab_id: String,
    pub title: String,
    pub url: String,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    pub hidden: bool,
}

impl Session {
    pub(super) fn attached(&self) -> Option<&Binding> {
        match &self.state {
            Attachment::Detached => None,
            Attachment::Attached(binding) => Some(binding),
        }
    }

    pub(super) fn attached_mut(&mut self) -> Result<&mut Binding> {
        match &mut self.state {
            Attachment::Detached => bail!("Browser detached. Check apps."),
            Attachment::Attached(binding) => Ok(binding),
        }
    }

    pub(super) fn detach(&mut self) {
        self.state = Attachment::Detached;
    }

    pub(in crate::live) fn app_selected(&mut self, pid: u32) {
        if self.attached().is_some_and(|b| b.driver.target.pid != pid) {
            self.detach();
        }
    }
}

// Give new ids only to new capabilities. A title change, tab reorder or
// navigation must never retarget a step that names an existing tab.
fn update_tabs(
    tabs: &mut [Tab],
    previous: &[Tab],
    next_id: &mut u64,
    selected: &str,
    pinned: bool,
) -> Result<(String, bool)> {
    for tab in tabs.iter_mut() {
        tab.id = previous
            .iter()
            .find(|old| old.tab_id == tab.tab_id)
            .map(|old| old.id.clone())
            .unwrap_or_else(|| {
                *next_id += 1;
                format!("t{next_id}")
            });
    }
    let prior = tabs.iter().find(|t| t.id == selected);
    let active = tabs.iter().find(|t| t.active == Some(true));
    let selection = if pinned {
        prior.or(active)
    } else {
        active.or(prior)
    }
    .or_else(|| tabs.first())
    .context("No page tabs remain in this browser window. Check apps.")?;
    Ok((selection.id.clone(), pinned && prior.is_some()))
}

impl Binding {
    pub(super) fn tab(&self) -> Result<&Tab> {
        self.tabs
            .iter()
            .find(|t| t.id == self.tab_id)
            .context("Selected tab is no longer open")
    }

    pub(super) fn args(&self) -> Result<Value> {
        Ok(json!({"target_id":self.target_id,"tab_id":self.tab()?.tab_id}))
    }

    pub(super) fn pinned(&self) -> bool {
        self.pinned
    }

    /// Working in a tab that no window shows. Nothing about the windows then
    /// matters, not even whether there is one.
    fn on_hidden(&self) -> bool {
        self.pinned && self.tab().is_ok_and(|tab| tab.hidden)
    }

    fn list(&self) -> String {
        let tabs: Vec<_> = self.tabs.iter().map(|t| page::tab_line(t)).collect();
        tabs.join(" | ")
    }

    fn select(&mut self, id: &str) -> Result<()> {
        ensure!(
            self.tabs.iter().any(|t| t.id == id),
            "Unknown tab {id:?}. The tabs are: {}",
            self.list()
        );
        self.tab_id = id.to_owned();
        self.pinned = true;
        self.last_view = None;
        Ok(())
    }
}

#[derive(Debug)]
struct Refusal {
    code: String,
    message: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

pub(super) fn error_code(error: &anyhow::Error) -> Option<&str> {
    error.downcast_ref::<Refusal>().map(|e| e.code.as_str())
}

/// The window asked about is gone, is not the approved one or shows no page.
fn window_moved(error: &anyhow::Error) -> bool {
    matches!(
        error_code(error),
        Some("browser_binding_stale" | "browser_wrong_target_refused")
    )
}

/// The connection to the browser ended, and every tab id with it.
pub(super) fn connection_lost(error: &anyhow::Error) -> bool {
    matches!(
        error_code(error),
        Some(
            "browser_binding_stale"
                | "browser_consent_required"
                | "browser_consent_revoked"
                | "browser_requires_setup"
                | "browser_reconnect_exhausted"
        )
    )
}

fn accepted(reply: &ToolResult, data: &Value) -> Result<()> {
    if reply.is_error
        || matches!(data["status"].as_str(), Some("refused" | "partial"))
        || !data["refusal"].is_null()
    {
        let reason = data["refusal"]["message"].as_str().unwrap_or(&reply.text);
        let code = data["refusal"]["code"]
            .as_str()
            .or_else(|| data["code"].as_str())
            .unwrap_or("command_failed");
        return Err(Refusal {
            code: code.into(),
            message: reason.chars().take(600).collect(),
        }
        .into());
    }
    ensure!(data.is_object(), "Missing browser receipt");
    Ok(())
}

impl Host<'_> {
    pub(super) fn binding(&self) -> Result<&Binding> {
        self.live
            .browser
            .attached()
            .context("Browser detached. Check apps.")
    }

    pub(super) fn delivery(&self) -> &'static str {
        if self.live.driver.foreground {
            "foreground"
        } else {
            "background"
        }
    }

    async fn send(
        &self,
        driver: &Driver,
        tool: &str,
        mut args: Value,
    ) -> Result<(Value, ToolResult)> {
        ensure!(
            self.desktop.lists(tool),
            "Browser operation disabled by the host"
        );
        args["session"] = json!(self.desktop.transport());
        let reply = call(driver, tool, args).await?;
        Ok((structured(&reply).unwrap_or_default(), reply))
    }

    pub(super) async fn page_call(&self, tool: &str, args: Value) -> Result<(Value, ToolResult)> {
        let (data, reply) = self.send(&self.binding()?.driver, tool, args).await?;
        accepted(&reply, &data)?;
        Ok((data, reply))
    }

    // The only automatic retries are here. They run before any step is
    // dispatched, never in response to failure or uncertain delivery of an
    // input command.
    pub(super) async fn attach(&mut self) -> Result<()> {
        if let Some(pid) = self.live.browser.attached().map(|b| b.driver.target.pid) {
            self.wake(pid).await?;
        }
        let mut lost = None;
        // An agent that has a tab stays with it, whichever window or browser
        // the person looks at meanwhile.
        if self
            .live
            .browser
            .attached()
            .is_some_and(|b| b.pinned && b.driver.target.verify().is_ok())
        {
            if self.binding()?.on_hidden() {
                if !self.lost().await {
                    return Ok(());
                }
                lost = self.forget();
            } else if self.refresh_binding().await.is_ok() {
                return Ok(());
            }
        }
        // A window can close, or turn out to be a prompt, while the browser is
        // being reached. Another one leads to the same browser.
        let mut left = 3;
        loop {
            let moved = match self.attach_to_a_window().await {
                Err(error) if left > 1 && window_moved(&error) => error,
                result => {
                    if let (Ok(()), Some(tabs)) = (&result, lost) {
                        self.log.push(format!(
                            "The connection to the browser was lost, and your tabs with it: {tabs}. It is back. Open the address again."
                        ));
                    }
                    return result;
                }
            };
            left -= 1;
            tracing::debug!("reattaching: {moved}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    async fn attach_to_a_window(&mut self) -> Result<()> {
        let windows = match self.live.browser_windows().await {
            Ok(windows) => windows,
            Err(error) => {
                self.live.browser.detach();
                return Err(error);
            }
        };
        let pid = windows[0].pid;
        self.wake(pid).await?;
        let ids = windows.iter().map(|w| w.id).collect();
        let ids = os::page_windows_first(pid, ids).await;
        if self.live.browser.attached().is_some_and(|b| {
            b.driver.target.pid == pid
                && Some(&b.window_id) == ids.first()
                && b.driver.target.verify().is_ok()
        }) {
            match self.refresh_tabs().await {
                Ok(()) => return Ok(()),
                Err(e) if window_moved(&e) || error_code(&e) == Some("browser_tab_not_found") => {
                    self.log
                        .push("Previous binding expired. Reattaching before any steps.");
                }
                Err(e) => return Err(e),
            }
        }
        self.live.browser.detach();
        let mut result = Ok(());
        for id in ids {
            result = self.attach_window(pid, id).await;
            if !result.as_ref().is_err_and(window_moved) {
                break;
            }
        }
        result
    }

    /// Tell the agent when macOS had stopped the browser.
    async fn wake(&mut self, pid: u32) -> Result<()> {
        if os::wake(pid).await? {
            self.log.push(
                "The Mac had run out of memory and macOS had paused the browser. It is running again.",
            );
        }
        Ok(())
    }

    /// Whether the connection the agent's hidden tab lived in has ended. A
    /// page that is merely busy does not count.
    async fn lost(&self) -> bool {
        let ask = self.cdp_receipt(
            "Runtime.evaluate",
            json!({"expression":"1", "returnByValue":true, "timeout":500}),
        );
        match tokio::time::timeout(Duration::from_secs(1), ask).await {
            Ok(Err(error)) => connection_lost(&error),
            _ => false,
        }
    }

    /// Hidden tabs end with their connection. Returns which ones those were.
    fn forget(&mut self) -> Option<String> {
        let binding = self.live.browser.attached()?;
        let own = binding.tabs.iter().filter(|t| t.hidden);
        let own: Vec<_> = own.map(|t| format!("{} {}", t.id, t.url)).collect();
        self.live.browser.detach();
        Some(own.join(" | "))
    }

    async fn attach_window(&mut self, pid: u32, window_id: u64) -> Result<()> {
        let mut driver = self.live.driver.clone();
        if self.live.selected() != Some(pid) {
            driver.target = Arc::new(Target::select(pid)?);
        }
        let anchor = json!({"pid":pid,"window_id":window_id});
        let (mut data, mut reply) = self
            .send(&driver, "get_browser_state", anchor.clone())
            .await?;
        // The approval names one window. For another window of the same browser
        // it is made again, on the connection that is there: nothing is asked.
        if matches!(
            data["refusal"]["code"].as_str(),
            Some("browser_requires_setup" | "browser_consent_required" | "browser_binding_stale")
        ) {
            let mut setup = anchor.clone();
            setup["strategy"] = json!({"kind":"existing_profile"});
            setup["delivery_mode"] = json!(self.delivery());
            let (prep, receipt) = self.send(&driver, "browser_prepare", setup).await?;
            accepted(&receipt, &prep)?;
            ensure!(
                prep["prepared"] == true,
                "Browser setup unavailable: {}",
                prep["message"]
            );
            ensure!(
                prep["prepared_pid"].is_null() || prep["prepared_pid"] == pid,
                "Browser process changed during setup. Check apps."
            );
            (data, reply) = self.send(&driver, "get_browser_state", anchor).await?;
        }
        accepted(&reply, &data)?;
        ensure!(
            data["binding_quality"] == "exact",
            "Cannot prove the browser window. Check apps."
        );
        let mut tabs: Vec<Tab> = serde_json::from_value(data["tabs"].take())?;
        let (tab_id, pinned) =
            update_tabs(&mut tabs, &[], &mut self.live.browser.next_id, "", false)?;
        self.live.browser.state = Attachment::Attached(Box::new(Binding {
            driver,
            window_id,
            target_id: string(&data["target_id"])?.into(),
            theirs: tabs.iter().map(|t| t.id.clone()).collect(),
            tabs,
            tab_id,
            pinned,
            last_view: None,
        }));
        Ok(())
    }

    pub(super) async fn refresh_tabs(&mut self) -> Result<()> {
        let result = self.refresh_binding().await;
        if result.is_err() {
            self.live.browser.detach();
        }
        result
    }

    async fn refresh_binding(&mut self) -> Result<()> {
        let binding = self.binding()?;
        let params = json!({"pid":binding.driver.target.pid,"window_id":binding.window_id,
            "refresh_target_id":binding.target_id});
        let (mut data, reply) = self
            .send(&binding.driver, "get_browser_state", params)
            .await?;
        accepted(&reply, &data)?;
        ensure!(
            data["target_id"] == binding.target_id && data["binding_quality"] == "exact",
            "Browser binding changed. Check apps."
        );
        let mut tabs: Vec<Tab> = serde_json::from_value(data["tabs"].take())?;
        let mut next = self.live.browser.next_id;
        let (selected, pinned) = update_tabs(
            &mut tabs,
            &binding.tabs,
            &mut next,
            &binding.tab_id,
            binding.pinned,
        )?;
        self.live.browser.next_id = next;
        let binding = self.live.browser.attached_mut()?;
        if selected != binding.tab_id {
            let reason = if tabs.iter().any(|t| t.id == binding.tab_id) {
                "Active tab changed"
            } else {
                "Selected tab closed"
            };
            self.log.push(format!("{reason}. Switched to {selected}."));
            binding.last_view = None;
        }
        binding.tab_id = selected;
        binding.tabs = tabs;
        binding.pinned = pinned;
        self.dirty_tabs = false;
        Ok(())
    }

    /// List a hidden tab the driver opened. Returns its short id.
    fn add_hidden(&mut self, tab_id: &str, url: &str) -> Result<String> {
        self.live.browser.next_id += 1;
        let id = format!("t{}", self.live.browser.next_id);
        self.live.browser.attached_mut()?.tabs.push(Tab {
            id: id.clone(),
            tab_id: tab_id.to_owned(),
            title: String::new(),
            url: url.to_owned(),
            active: None,
            hidden: true,
        });
        Ok(id)
    }

    /// Hidden tabs for what the page wanted to open.
    pub(super) fn adopt_popups(&mut self) -> Result<()> {
        let opened = std::mem::take(&mut *self.popups.lock().unwrap());
        for (tab_id, url) in opened {
            let id = self.add_hidden(&tab_id, &url)?;
            self.log
                .push(format!("The page opened {id}: {url}. Go there with tab."));
        }
        Ok(())
    }

    /// Work in the tab the driver just opened. Returns its short id.
    pub(super) async fn adopt_tab(&mut self, receipt: &Value, url: &str) -> Result<String> {
        let tab_id = string(&receipt["tab_id"])?;
        if receipt["hidden"] == true {
            let id = self.add_hidden(tab_id, url)?;
            self.live.browser.attached_mut()?.select(&id)?;
            return Ok(id);
        }
        self.refresh_tabs().await?;
        let binding = self.live.browser.attached_mut()?;
        let id = binding
            .tabs
            .iter()
            .find(|t| t.tab_id == tab_id)
            .map(|t| t.id.clone())
            .context("The new tab is not in this window. Check the tabs.")?;
        binding.select(&id)?;
        Ok(id)
    }

    /// The tab in use is closed. Go back to the agent's latest other one, such
    /// as the page a closed pop-up came from.
    pub(super) fn drop_tab(&mut self) -> Result<Option<String>> {
        let binding = self.live.browser.attached_mut()?;
        let gone = std::mem::take(&mut binding.tab_id);
        binding.tabs.retain(|t| t.id != gone);
        let back = binding.tabs.iter().rev().find(|t| t.hidden);
        let back = back.map(|t| t.id.clone());
        binding.pinned = back.is_some();
        binding.tab_id = back
            .clone()
            .or_else(|| binding.tabs.first().map(|t| t.id.clone()))
            .unwrap_or_default();
        binding.last_view = None;
        Ok(back)
    }

    /// Whether the list of tabs has to be read again after the steps.
    pub(super) fn tabs_may_differ(&self) -> bool {
        self.dirty_tabs && self.binding().is_ok_and(|b| b.pinned && !b.on_hidden())
    }

    pub(super) async fn select_tab(&mut self, id: &str) -> Result<()> {
        let hidden = self.binding()?.tabs.iter().any(|t| t.id == id && t.hidden);
        if !hidden && (self.dirty_tabs || self.binding()?.on_hidden()) {
            self.refresh_tabs().await?;
        }
        self.live.browser.attached_mut()?.select(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(id: &str, active: bool) -> Tab {
        Tab {
            id: String::new(),
            tab_id: id.into(),
            title: String::new(),
            url: String::new(),
            active: Some(active),
            hidden: false,
        }
    }

    #[test]
    fn tabs_follow_active_until_pinned_and_never_recycle_closed_aliases() {
        let mut counter = 0;
        let mut first = [tab("x", false), tab("y", true)];
        assert_eq!(
            update_tabs(&mut first, &[], &mut counter, "", false).unwrap(),
            ("t2".into(), false)
        );
        let mut reordered = [tab("y", false), tab("x", true)];
        assert_eq!(
            update_tabs(&mut reordered, &first, &mut counter, "t2", true).unwrap(),
            ("t2".into(), true)
        );
        assert_eq!(
            update_tabs(&mut reordered, &first, &mut counter, "t2", false).unwrap(),
            ("t1".into(), false)
        );
        let mut remaining = [tab("z", false), tab("x", true)];
        assert_eq!(
            update_tabs(&mut remaining, &reordered, &mut counter, "t2", true).unwrap(),
            ("t1".into(), false)
        );
        assert_eq!(remaining[0].id, "t3");
        assert!(update_tabs(&mut [], &remaining, &mut counter, "t1", true).is_err());
    }
}
