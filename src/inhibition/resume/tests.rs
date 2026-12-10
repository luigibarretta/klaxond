use super::{CONTINUATION_SUPPRESSOR, HeldItem, HoldInput, ResumeState};
use crate::config::ResumeConfig;
use std::collections::HashMap;

const T0: f64 = 1_765_252_000.0;

fn item(identity: &str, severity: &str) -> HeldItem {
    HeldItem {
        identity: identity.into(),
        title: format!("title {identity}"),
        severity: severity.into(),
        replay: None,
    }
}

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn decide(
    state: &mut ResumeState,
    cfg: &ResumeConfig,
    (source, severity, identity): (&str, &str, &str),
    labels: &HashMap<String, String>,
    now: f64,
) -> Option<String> {
    let input = HoldInput {
        source,
        severity,
        identity,
        labels,
    };
    state.hold_suppressor(cfg, &input, now)
}

#[test]
fn regular_beats_never_open_a_window() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    for step in 0..100 {
        assert_eq!(state.observe(&cfg, T0 + step as f64 * 15.0), None);
    }
    assert!(state.window.is_none());
}

#[test]
fn first_beat_and_backward_clock_steps_are_not_gaps() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    assert_eq!(state.observe(&cfg, T0), None);
    assert_eq!(state.observe(&cfg, T0 - 3_600.0), None);
    assert_eq!(state.last_beat, T0);
}

#[test]
fn a_freeze_opens_one_window_with_the_exact_gap() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    state.observe(&cfg, T0);
    let resume = T0 + 12_669.0;
    let opened = state.observe(&cfg, resume).expect("gap detected");
    assert_eq!((opened.gap_start, opened.gap_end), (T0, resume));
    assert_eq!(opened.hold_until, resume + 600.0);
    // The next beats (ingest and the periodic tick) do not reopen it.
    assert_eq!(state.observe(&cfg, resume + 1.0), None);
    assert_eq!(state.observe(&cfg, resume + 15.0), None);
}

#[test]
fn disabled_guard_detects_nothing() {
    let cfg = ResumeConfig {
        enabled: false,
        ..ResumeConfig::default()
    };
    let mut state = ResumeState::default();
    state.observe(&cfg, T0);
    assert_eq!(state.observe(&cfg, T0 + 99_999.0), None);
}

/// True when a critical event from `source` is held at `now`.
fn held_at(
    state: &mut ResumeState,
    cfg: &ResumeConfig,
    source: &str,
    labels: &HashMap<String, String>,
    now: f64,
) -> bool {
    decide(state, cfg, (source, "critical", source), labels, now).is_some()
}

#[test]
fn window_holds_flapping_sources_but_never_protected_alerts() {
    let cfg = ResumeConfig::default();
    let mut s = ResumeState::default();
    s.observe(&cfg, T0);
    let r = T0 + 10_000.0;
    let id = s.observe(&cfg, r).unwrap().id;
    let plain = labels(&[("alertname", "semaphore-backup-stats-textfile")]);
    let held = decide(
        &mut s,
        &cfg,
        ("healthchecks", "critical", "a"),
        &plain,
        r + 5.0,
    );
    assert_eq!(held, Some(format!("resume-{id}")));
    let title = "Blackstart local UPS evidence is stale or unknown";
    let ups = labels(&[("component", "blackstart"), ("alertname", title)]);
    let ups_warning = decide(&mut s, &cfg, ("grafana", "warning", "ups"), &ups, r + 5.0);
    assert_eq!(ups_warning, None, "never-suppress passes at any severity");
    // Sources outside hold_sources (Blackstart itself, PVE, WUD) pass.
    assert!(!held_at(&mut s, &cfg, "blackstart", &plain, r + 5.0));
    assert!(!held_at(&mut s, &cfg, "pve", &plain, r + 5.0));
    // After the window everything flows again.
    assert!(!held_at(&mut s, &cfg, "healthchecks", &plain, r + 601.0));
}

#[test]
fn flaps_cancel_and_unconfirmed_recoveries_become_continuations() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    state.observe(&cfg, T0);
    let resume = T0 + 10_000.0;
    state.observe(&cfg, resume);
    let window = state.window.as_mut().unwrap();
    window.record("healthchecks", item("hc", "critical"), false);
    window.record("healthchecks", item("hc", "resolved"), true);
    window.record("grafana", item("renovate", "resolved"), true);
    window.record("grafana", item("vector", "critical"), false);
    assert_eq!(window.held_total, 4);
    assert_eq!(window.firing.len(), 1);
    assert_eq!(window.recovered.len(), 1);
    assert!(state.take_expired(&cfg, resume + 599.0).is_none());
    let closed = state.take_expired(&cfg, resume + 600.0).expect("expired");
    assert_eq!(closed.firing[0].identity, "vector");
    let none = labels(&[]);
    // The non-critical re-fire of the recovered identity is a continuation,
    // exactly once; a critical re-fire is always delivered.
    let refire = decide(
        &mut state,
        &cfg,
        ("grafana", "info", "renovate"),
        &none,
        resume + 1_800.0,
    );
    assert_eq!(refire.as_deref(), Some(CONTINUATION_SUPPRESSOR));
    assert_eq!(
        decide(
            &mut state,
            &cfg,
            ("grafana", "info", "renovate"),
            &none,
            resume + 1_900.0
        ),
        None
    );
    state.continuations.insert("x".into(), resume + 10_000.0);
    assert_eq!(
        decide(
            &mut state,
            &cfg,
            ("grafana", "critical", "x"),
            &none,
            resume + 1_900.0
        ),
        None
    );
}

#[test]
fn continuations_expire() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    state.continuations.insert("old".into(), T0 + 100.0);
    let none = labels(&[]);
    assert_eq!(
        decide(
            &mut state,
            &cfg,
            ("grafana", "warning", "old"),
            &none,
            T0 + 101.0
        ),
        None
    );
    assert!(state.continuations.is_empty());
}

#[test]
fn messages_name_the_gap_and_the_still_firing_items() {
    let cfg = ResumeConfig::default();
    let mut state = ResumeState::default();
    state.observe(&cfg, T0);
    let opened = state.observe(&cfg, T0 + 12_669.0).unwrap();
    let (severity, summary) = super::digest::summary(&opened, &cfg.hold_sources, |s| s.to_string());
    assert_eq!(severity, "critical");
    assert_eq!(summary.title, "Homelab silent for 3h 31m");
    assert!(summary.body.contains("grafana, healthchecks, uptime-kuma"));
    let window = state.window.as_mut().unwrap();
    window.record("healthchecks", item("hc", "critical"), false);
    window.record("grafana", item("renovate", "resolved"), true);
    let closed = state.take_expired(&cfg, T0 + 99_999.0).unwrap();
    let (severity, digest) = super::digest::closing(&closed, 7_200, |s| s.to_string());
    assert_eq!(severity, "warning");
    assert_eq!(digest.title, "Resume hold ended: 2 held, 1 still firing");
    assert!(digest.body.contains("• title hc"));
    assert!(digest.body.contains("unconfirmed (1)"));
    assert_eq!(super::digest::duration(65.0), "1m 5s");
}

#[test]
fn criticals_pass_during_the_hold_except_deadman_downs() {
    let cfg = ResumeConfig::default();
    let mut s = ResumeState::default();
    s.observe(&cfg, T0);
    let r = T0 + 10_000.0;
    s.observe(&cfg, r);
    let plain = labels(&[("alertname", "Vector log collector down")]);
    let vector = ("grafana", "critical", "vector");
    assert_eq!(decide(&mut s, &cfg, vector, &plain, r + 5.0), None);
    // Its recovery inside the window passes too, exactly once.
    let recovered = ("grafana", "resolved", "vector");
    assert_eq!(decide(&mut s, &cfg, recovered, &plain, r + 60.0), None);
    assert!(decide(&mut s, &cfg, recovered, &plain, r + 61.0).is_some());
    // A recovery of something the operator never saw in the window is held.
    assert!(
        decide(
            &mut s,
            &cfg,
            ("grafana", "resolved", "renovate"),
            &plain,
            r + 5.0
        )
        .is_some()
    );
    for source in ["healthchecks", "uptime-kuma"] {
        assert!(held_at(&mut s, &cfg, source, &plain, r + 5.0), "{source}");
    }
    assert!(decide(&mut s, &cfg, ("grafana", "warning", "w"), &plain, r + 5.0).is_some());
}
