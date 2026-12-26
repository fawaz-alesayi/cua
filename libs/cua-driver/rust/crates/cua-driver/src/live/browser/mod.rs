// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Browser batches share the live actor, target checks, journal and camera.
//! Page code runs in the selected renderer. No caller can supply the transport,
//! connection, process, profile grant or DevTools session.

mod binding;
mod discovery;
mod page;
mod request;

use super::{call, camera::Capture, structured, transport::Desktop, Driver, Journal, Live, State};
use anyhow::{bail, ensure, Context, Result};
use binding::{connection_lost, error_code, Attachment};
use cua_driver_sdk::ToolResult;
use request::Step;
pub(super) use request::{tool, Request};
use serde_json::{json, Value};
use std::{sync::Mutex, time::Duration};
use tokio::time::timeout;

#[derive(Default)]
pub(super) struct Session {
    state: Attachment,
    next_id: u64,
}

fn string(value: &Value) -> Result<&str> {
    value.as_str().context("expected a string")
}

struct Host<'a> {
    live: &'a mut Live,
    desktop: &'a Desktop,
    log: &'a mut Journal,
    dirty_tabs: bool,
    // What pages opened during this call: (tab id, address).
    popups: Mutex<Vec<(String, String)>>,
}

pub(super) async fn run(live: &mut Live, desktop: &Desktop, request: Request, log: &mut Journal) {
    let mut host = Host {
        live,
        desktop,
        log,
        dirty_tabs: false,
        popups: Mutex::default(),
    };
    if let Err(error) = host.attach().await {
        host.fail("attach", None, error);
        return;
    }
    if let Err(error) = host.execute(request.tab, request.steps).await {
        host.fail("tab", None, error);
    }
    // Preserve receipts and show partial effects even after a failed step.
    if let Err(error) = host
        .observe_turn(request.query.as_deref(), request.capture)
        .await
    {
        // The tab or the browser is gone. Start afresh with the next call.
        if connection_lost(&error) || error_code(&error) == Some("browser_tab_not_found") {
            host.live.browser.detach();
        }
        host.fail("observe", None, error);
    }
}

impl Host<'_> {
    fn fail(&mut self, phase: &str, index: Option<usize>, error: anyhow::Error) {
        let code = error_code(&error).unwrap_or(phase);
        let label = index.map_or_else(|| phase.to_owned(), |i| format!("Step {i} ({phase})"));
        let text = if phase != "attach" && connection_lost(&error) {
            "the connection to the browser was lost, and your tabs with it. Call again and open \
             the address again: that reconnects. There is nothing for the user to approve."
                .to_owned()
        } else {
            error.to_string()
        };
        self.log
            .browser_failure(code, index, format!("{label}: {text}"));
    }

    async fn execute(&mut self, tab: Option<String>, steps: Vec<Step>) -> Result<()> {
        if let Some(id) = tab {
            self.select_tab(&id).await?;
        }
        let mut remaining = 8000;
        for (i, step) in steps.into_iter().enumerate() {
            let name = step.name();
            self.log.begin_step(name);
            let result = self.dispatch(step).await;
            self.log.receipt(result.is_ok());
            match result {
                Ok(value) => {
                    let value = page::render_value(&value, remaining.min(4000));
                    remaining = remaining.saturating_sub(value.chars().count());
                    self.log.push(format!("{}. {name}: {value}", i + 1));
                }
                Err(error) => {
                    self.fail(name, Some(i + 1), error);
                    break;
                }
            }
        }
        Ok(())
    }

    async fn observe_turn(&mut self, query: Option<&str>, capture: Option<Capture>) -> Result<()> {
        if self.tabs_may_differ() {
            self.refresh_tabs().await?;
        }
        if !self.binding()?.pinned() {
            let header = self.tab_header()?;
            self.log.push(format!(
                "{header}\nYou have no tab yet: these are the user's. Open one of your own with an open step."
            ));
            return Ok(());
        }
        let view = self.observe(query).await?;
        self.log.push(view);
        if let Some(capture) = capture {
            let image = self.capture_image(capture).await?;
            self.log.content.push(image);
        }
        Ok(())
    }

    async fn dispatch(&mut self, step: Step) -> Result<Value> {
        // Even page JavaScript can change the screen. Invalidate a native
        // input anchor on this PID before dispatch, including on cancellation.
        if matches!(step, Step::Eval { .. } | Step::Cdp { .. })
            && self.binding()?.driver.target.pid == self.live.driver.target.pid
            && self.live.ready().is_some()
        {
            self.live.clear_native().await;
            self.live.state = State::Idle;
        }
        // Until the agent has a tab, the shown one is simply the one the
        // person has in front of them.
        ensure!(
            self.binding()?.pinned() || !matches!(step, Step::Eval { .. } | Step::Cdp { .. }),
            "This tab is the user's. Open one of your own first with {{open: address}}, or name this one with tab if the user asked you to work in it."
        );
        self.dirty_tabs |= !matches!(step, Step::Tab { .. });
        match step {
            Step::Open { open, in_window } => {
                let receipt = self
                    .cdp_receipt(
                        "Target.createTarget",
                        json!({"url":open, "in_window":in_window}),
                    )
                    .await?;
                let id = self.adopt_tab(&receipt, &open).await?;
                self.settle().await;
                Ok(Value::String(id))
            }
            Step::Show { show } => {
                self.select_tab(&show).await?;
                let id = self.show().await?;
                Ok(json!(format!("{id} is in front of the user")))
            }
            Step::Close { close } => {
                self.select_tab(&close).await?;
                self.cdp_receipt("Target.closeTarget", json!({})).await?;
                Ok(match self.drop_tab()? {
                    Some(id) => json!(format!("closed. Back in {id}")),
                    None => json!("closed"),
                })
            }
            Step::Tab { tab } => {
                self.select_tab(&tab).await?;
                Ok(Value::String(tab))
            }
            Step::Eval { eval } => self.eval(&eval).await,
            Step::Cdp { cdp, params } => {
                // Keep images out of the text log and apply the requested size limit.
                ensure!(cdp != "Page.captureScreenshot", "Use image:true with optional format, quality and max_width for a scaled screenshot.");
                let mut receipt = self.cdp_receipt(&cdp, Value::Object(params)).await?;
                if receipt["interrupted_by_navigation"] == true {
                    return Ok(json!("navigated"));
                }
                let result = receipt["result"].take();
                if result.as_object().is_some_and(|object| object.is_empty()) {
                    Ok(json!("ok"))
                } else {
                    Ok(result)
                }
            }
        }
    }

    /// The one deliberate way to the front, for when the person asked to see
    /// the page or takes over a step in it.
    async fn show(&mut self) -> Result<String> {
        if self.binding()?.tab()?.hidden {
            let mut args = self.binding()?.args()?;
            args["method"] = json!("Target.activateTarget");
            args["delivery_mode"] = json!("foreground");
            if let Ok((data, _)) = self.page_call("browser_cdp", args).await {
                if data["shown"] == true {
                    return Ok(self.binding()?.tab_id.clone());
                }
            }
            // It has no window. Load its page in a tab that does.
            let url = self.eval("location.href").await?;
            let hidden = self.binding()?.tab_id.clone();
            self.refresh_tabs().await?;
            let receipt = self
                .cdp_receipt("Target.createTarget", json!({"url":url, "in_window":true}))
                .await?;
            let shown = self.adopt_tab(&receipt, string(&url)?).await?;
            self.select_tab(&hidden).await?;
            self.cdp_receipt("Target.closeTarget", json!({})).await?;
            self.drop_tab()?;
            self.select_tab(&shown).await?;
        }
        let binding = self.binding()?;
        let mut args = binding.args()?;
        args["method"] = json!("Page.bringToFront");
        args["delivery_mode"] = json!("foreground");
        self.page_call("browser_cdp", args).await?;
        let window = json!({"pid":binding.driver.target.pid,"window_id":binding.window_id});
        self.page_call("bring_to_front", window).await?;
        Ok(self.binding()?.tab_id.clone())
    }

    /// A new tab starts out empty. Give its page a moment, so that the view
    /// after the step shows the page and not a blank tab.
    async fn settle(&self) {
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let ready = self.eval("location.href + ' ' + document.readyState").await;
            if ready.is_ok_and(|v| {
                v.as_str()
                    .is_some_and(|s| !s.starts_with("about:blank") && !s.ends_with(" loading"))
            }) {
                return;
            }
        }
    }

    async fn eval(&self, code: &str) -> Result<Value> {
        let evaluate = |expression: &str, repl: bool| {
            self.cdp_receipt(
                "Runtime.evaluate",
                json!({
                    "expression":expression, "returnByValue":true, "awaitPromise":true,
                    "userGesture":true, "replMode":repl, "timeout":4000
                }),
            )
        };
        let call = async {
            // REPL mode supports top-level await, but changes how Chrome
            // unwraps an ordinary promise. Use it only after a parse refusal.
            let result = match evaluate(code, false).await {
                Err(e) if error_code(&e) == Some("top_level_await") => evaluate(code, true).await,
                result => result,
            };
            match result {
                Err(e) if error_code(&e) == Some("illegal_return") => {
                    evaluate(&format!("(async () => {{\n{code}\n}})()"), false).await
                }
                result => result,
            }
        };
        let mut receipt = timeout(Duration::from_secs(5), call)
            .await
            .context("eval timed out. Check the page for effects or an open dialog.")??;
        if receipt["interrupted_by_navigation"] == true {
            return Ok(json!("navigated"));
        }
        let mut value = receipt["result"]["result"].take();
        Ok(if let Some(raw) = value.get_mut("value") {
            raw.take()
        } else {
            value["unserializableValue"]
                .as_str()
                .or_else(|| value["description"].as_str())
                .unwrap_or("undefined")
                .into()
        })
    }
}
