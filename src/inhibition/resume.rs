//! Resume guard: recognise a freeze/outage of Klaxond itself and contain the
//! replay burst that follows.
//!
//! When the host running Klaxond (and, in this homelab, Grafana, Alertmanager
//! and Healthchecks) is suspended or frozen, every producer resumes at the
//! same instant: Alertmanager expires alerts whose `EndsAt` passed during the
//! freeze and sends false recoveries, Healthchecks reports every missed ping
//! as DOWN, probes flap. Klaxond detects the gap from its own heartbeat (a
//! wall-clock jump between two beats), sends ONE summary, holds the flapping
//! sources for a bounded window and closes the window with ONE digest.
//! Recoveries held in the window are remembered for a while: a non-critical
//! re-fire of the same identity is a continuation of a state the operator
//! already knew, not a new incident. Never-suppress alerts (power, UPS/NUT,
//! Blackstart, storage) always pass.

use crate::config::ResumeConfig;
use std::collections::{BTreeMap, HashMap, HashSet};

mod digest;
mod runtime;

pub use self::runtime::{
    ACTIVE_GAUGE, GAPS_COUNTER, HELD_COUNTER, METRIC_HELP, ResumeDecision, announce_if_opened,
    hold_decision_for, observe, record_held, restore_heartbeat, tick,
};

/// `suppressed_by` of a re-fire treated as a continuation.
pub const CONTINUATION_SUPPRESSOR: &str = "resume-continuation";
/// Distinct identities tracked per window and in the continuation map.
const MAX_TRACKED: usize = 2_000;

/// A detected gap and the hold window it opened.
#[derive(Clone, Debug, PartialEq)]
pub struct Opened {
    pub id: String,
    pub gap_start: f64,
    pub gap_end: f64,
    pub hold_until: f64,
}

#[derive(Clone, Debug)]
pub struct HeldItem {
    pub identity: String,
    pub title: String,
    pub severity: String,
    /// A held critical, re-delivered as a normal alert (with its emergency
    /// receipt) when it is still firing at the end of the hold.
    pub replay: Option<Replay>,
}

#[derive(Clone, Debug)]
pub struct Replay {
    pub source: String,
    pub parts: crate::parsers::Parts,
    pub labels: HashMap<String, String>,
    pub with_cascade: bool,
}

#[derive(Clone, Debug)]
pub struct ResumeWindow {
    pub opened: Opened,
    pub held_total: u64,
    pub held_by_source: BTreeMap<String, u64>,
    /// Held items whose latest status is firing, in first-held order.
    pub firing: Vec<HeldItem>,
    /// Held recoveries that did not cancel a firing held in the same window.
    pub recovered: Vec<HeldItem>,
    pub untracked: u64,
    /// Identities of criticals delivered during the window.
    delivered_critical: HashSet<String>,
}

impl ResumeWindow {
    fn new(opened: Opened) -> Self {
        Self {
            opened,
            held_total: 0,
            held_by_source: BTreeMap::new(),
            firing: Vec::new(),
            recovered: Vec::new(),
            untracked: 0,
            delivered_critical: HashSet::new(),
        }
    }

    /// Criticals pass immediately with their normal ACK/retry, except the
    /// deadman/probe DOWNs that a freeze makes flap (replayed at the end).
    /// The recovery of a critical delivered in the window passes too.
    fn decide(&mut self, cfg: &ResumeConfig, input: &HoldInput<'_>) -> Option<String> {
        let passes = match input.severity {
            "critical" => !cfg.holds_critical_from(input.source),
            "resolved" => self.delivered_critical.remove(input.identity),
            _ => false,
        };
        if !passes {
            return Some(self.suppressor());
        }
        if input.severity == "critical" && self.delivered_critical.len() < MAX_TRACKED {
            self.delivered_critical.insert(input.identity.to_string());
        }
        None
    }

    pub fn suppressor(&self) -> String {
        format!("resume-{}", self.opened.id)
    }

    pub fn record(&mut self, source: &str, item: HeldItem, resolved: bool) {
        self.held_total += 1;
        *self.held_by_source.entry(source.to_string()).or_insert(0) += 1;
        let known = self.firing.iter().position(|f| f.identity == item.identity);
        match (resolved, known) {
            // A flap inside the window: DOWN then UP cancels out.
            (true, Some(idx)) => {
                self.firing.remove(idx);
            }
            (true, None) => {
                if !self.recovered.iter().any(|r| r.identity == item.identity) {
                    push_bounded(&mut self.recovered, item, &mut self.untracked);
                }
            }
            (false, Some(idx)) => self.firing[idx] = item,
            (false, None) => {
                self.recovered.retain(|r| r.identity != item.identity);
                push_bounded(&mut self.firing, item, &mut self.untracked);
            }
        }
    }
}

fn push_bounded(list: &mut Vec<HeldItem>, item: HeldItem, untracked: &mut u64) {
    if list.len() < MAX_TRACKED {
        list.push(item);
    } else {
        *untracked += 1;
    }
}

/// Heartbeat, the single hold window and the continuation identities.
#[derive(Debug, Default)]
pub struct ResumeState {
    pub last_beat: f64,
    pub window: Option<ResumeWindow>,
    /// identity -> expiry of the continuation grace.
    pub continuations: HashMap<String, f64>,
    pub last_persist: f64,
}

impl ResumeState {
    /// Records "now" as a heartbeat. When the previous beat is older than the
    /// configured gap, a window opens (unless one is already active) and the
    /// gap is returned.
    pub fn observe(&mut self, cfg: &ResumeConfig, now: f64) -> Option<Opened> {
        let previous = self.last_beat;
        if now > previous {
            self.last_beat = now;
        }
        if !cfg.enabled || previous <= 0.0 || now - previous < cfg.gap_seconds as f64 {
            return None;
        }
        if self
            .window
            .as_ref()
            .is_some_and(|w| now < w.opened.hold_until)
        {
            return None;
        }
        let opened = Opened {
            id: format!("{}", now as i64),
            gap_start: previous,
            gap_end: now,
            hold_until: now + cfg.hold_seconds as f64,
        };
        self.window = Some(ResumeWindow::new(opened.clone()));
        Some(opened)
    }

    /// The active window's suppressor when it must hold this event.
    pub fn hold_suppressor(
        &mut self,
        cfg: &ResumeConfig,
        input: &HoldInput<'_>,
        now: f64,
    ) -> Option<String> {
        if !cfg.enabled || !cfg.is_hold_source(input.source) {
            return None;
        }
        if cfg.never_suppress_matches(input.labels) {
            return None;
        }
        if let Some(window) = self.window.as_mut().filter(|w| now < w.opened.hold_until) {
            return window.decide(cfg, input);
        }
        self.continuations.retain(|_, expiry| *expiry > now);
        let non_critical = matches!(input.severity, "warning" | "info");
        (non_critical && self.continuations.remove(input.identity).is_some())
            .then(|| CONTINUATION_SUPPRESSOR.to_string())
    }

    /// Takes a window whose hold has ended and remembers its unconfirmed
    /// recoveries as continuation identities.
    pub fn take_expired(&mut self, cfg: &ResumeConfig, now: f64) -> Option<ResumeWindow> {
        let window = self.window.take_if(|w| now >= w.opened.hold_until)?;
        let expiry = now + cfg.continuation_seconds as f64;
        for item in &window.recovered {
            if self.continuations.len() < MAX_TRACKED {
                self.continuations.insert(item.identity.clone(), expiry);
            }
        }
        Some(window)
    }
}

/// What the hold rule needs to know about one ingest event.
pub struct HoldInput<'a> {
    pub source: &'a str,
    pub severity: &'a str,
    pub identity: &'a str,
    pub labels: &'a HashMap<String, String>,
}

#[cfg(test)]
mod tests;
