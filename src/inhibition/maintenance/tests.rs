use super::*;
use crate::config::MaintenanceConfig;

const NOW: f64 = 1_800_000_000.0;

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn open_labels(id: &str, expires_at: i64) -> HashMap<String, String> {
    labels(&[
        (LABEL_VERB, "open"),
        (LABEL_ID, id),
        (LABEL_EXPIRES_AT, &expires_at.to_string()),
        (LABEL_SILENT, "true"),
    ])
}

fn valid(parse: ControlParse) -> Control {
    match parse {
        ControlParse::Valid(control) => control,
        other => panic!("expected a valid control, got {other:?}"),
    }
}

fn open_window(id: &str) -> Option<MaintenanceWindow> {
    Some(MaintenanceWindow::new(id, NOW, NOW + 3_600.0))
}

#[test]
fn hold_applies_to_hold_sources_within_the_window() {
    let cfg = MaintenanceConfig::default();
    let window = open_window("pm-1");
    let alert = labels(&[("alertname", "ServiceDown"), ("component", "jellyfin")]);
    for source in ["grafana", "uptime-kuma", "healthchecks", "blackstart"] {
        assert_eq!(
            hold_decision(&cfg, window.as_ref(), source, &alert, NOW + 10.0).as_deref(),
            Some("maintenance-pm-1"),
            "{source} must be held"
        );
    }
}

#[test]
fn no_hold_after_expiry_or_without_window() {
    let cfg = MaintenanceConfig::default();
    let window = open_window("pm-1");
    let alert = labels(&[("alertname", "ServiceDown")]);
    assert_eq!(
        hold_decision(&cfg, window.as_ref(), "grafana", &alert, NOW + 3_600.0),
        None
    );
    assert_eq!(hold_decision(&cfg, None, "grafana", &alert, NOW), None);
    let disabled = MaintenanceConfig {
        enabled: false,
        ..MaintenanceConfig::default()
    };
    assert_eq!(
        hold_decision(&disabled, window.as_ref(), "grafana", &alert, NOW),
        None
    );
}

#[test]
fn bypass_always_deliver_and_other_sources_are_never_held() {
    let cfg = MaintenanceConfig::default();
    let window = open_window("pm-1");
    let bypass = labels(&[("alertname", "UpsBatteryLow"), (LABEL_BYPASS, "true")]);
    let security = labels(&[("alertname", "CrowdsecBan"), ("component", "security")]);
    let monitoring = labels(&[("component", "security-monitoring")]);
    let plain = labels(&[("alertname", "Login")]);
    let held = |source: &str, l: &HashMap<String, String>| {
        hold_decision(&cfg, window.as_ref(), source, l, NOW + 1.0)
    };
    assert_eq!(held("grafana", &bypass), None);
    assert_eq!(held("blackstart", &bypass), None);
    assert_eq!(held("grafana", &security), None);
    assert_eq!(held("grafana", &monitoring), None);
    for source in ["authentik", "github", "revaulter", "pve", "wud", "prowlarr"] {
        assert_eq!(held(source, &plain), None, "{source} must pass");
    }
}

#[test]
fn control_events_are_never_held() {
    let cfg = MaintenanceConfig::default();
    let window = open_window("pm-1");
    let close = labels(&[(LABEL_VERB, "close"), (LABEL_ID, "pm-1")]);
    assert_eq!(
        hold_decision(&cfg, window.as_ref(), "blackstart", &close, NOW + 1.0),
        None
    );
}

#[test]
fn control_from_a_non_control_source_is_ignored() {
    let cfg = MaintenanceConfig::default();
    let l = open_labels("pm-1", NOW as i64 + 600);
    assert_eq!(
        parse_control(&cfg, "grafana", &l, NOW),
        ControlParse::NotControl
    );
    // ...and such an event is an ordinary alert for the hold rule.
    let window = open_window("pm-1");
    assert!(hold_decision(&cfg, window.as_ref(), "grafana", &l, NOW).is_some());
}

#[test]
fn invalid_open_controls_are_rejected() {
    let cfg = MaintenanceConfig::default();
    let past = open_labels("pm-1", NOW as i64 - 1);
    let mut garbage = open_labels("pm-1", 0);
    garbage.insert(LABEL_EXPIRES_AT.into(), "soon".into());
    let mut missing = open_labels("pm-1", 0);
    missing.remove(LABEL_EXPIRES_AT);
    let no_id = open_labels("", NOW as i64 + 600);
    let bad_id = open_labels("pm 1/../x", NOW as i64 + 600);
    let mut verb = open_labels("pm-1", NOW as i64 + 600);
    verb.insert(LABEL_VERB.into(), "pause".into());
    for l in [past, garbage, missing, no_id, bad_id, verb] {
        assert!(
            matches!(
                parse_control(&cfg, "blackstart", &l, NOW),
                ControlParse::Invalid(_)
            ),
            "{l:?}"
        );
    }
}

#[test]
fn open_expiry_is_clamped_to_max_plus_grace() {
    let cfg = MaintenanceConfig::default();
    let far = open_labels("pm-1", NOW as i64 + 86_400);
    let control = valid(parse_control(&cfg, "blackstart", &far, NOW));
    assert_eq!(
        control.verb,
        ControlVerb::Open {
            expires_at: NOW + 21_600.0 + 300.0
        }
    );
    assert!(control.silent);
    let near = open_labels("pm-1", NOW as i64 + 900);
    let control = valid(parse_control(&cfg, "blackstart", &near, NOW));
    assert_eq!(
        control.verb,
        ControlVerb::Open {
            expires_at: NOW + 900.0
        }
    );
}

#[test]
fn reopen_same_id_refreshes_and_keeps_the_digest() {
    let cfg = MaintenanceConfig::default();
    let mut window = None;
    let first = valid(parse_control(
        &cfg,
        "blackstart",
        &open_labels("pm-1", NOW as i64 + 600),
        NOW,
    ));
    assert_eq!(
        apply_control(&mut window, &first, NOW),
        ControlEffect::Opened
    );
    window
        .as_mut()
        .unwrap()
        .record_held("grafana", "fp-a", "A down", false);
    let again = valid(parse_control(
        &cfg,
        "blackstart",
        &open_labels("pm-1", NOW as i64 + 1_200),
        NOW + 300.0,
    ));
    assert_eq!(
        apply_control(&mut window, &again, NOW + 300.0),
        ControlEffect::Refreshed
    );
    let current = window.as_ref().unwrap();
    assert_eq!(current.expires_at, NOW + 1_200.0);
    assert_eq!(current.held_total(), 1);
}

#[test]
fn open_with_a_different_id_replaces_the_window() {
    let cfg = MaintenanceConfig::default();
    let mut window = open_window("pm-1");
    window
        .as_mut()
        .unwrap()
        .record_held("grafana", "fp-a", "A down", false);
    let other = valid(parse_control(
        &cfg,
        "blackstart",
        &open_labels("pm-2", NOW as i64 + 600),
        NOW,
    ));
    assert_eq!(
        apply_control(&mut window, &other, NOW),
        ControlEffect::Replaced {
            previous: "pm-1".into()
        }
    );
    let current = window.as_ref().unwrap();
    assert_eq!(current.id, "pm-2");
    assert_eq!(current.held_total(), 0);
}

#[test]
fn close_returns_the_digest_and_ignores_other_ids() {
    let cfg = MaintenanceConfig::default();
    let mut window = open_window("pm-1");
    let w = window.as_mut().unwrap();
    for _ in 0..3 {
        w.record_held("grafana", "fp-a", "Jellyfin down", false);
    }
    w.record_held("grafana", "fp-b", "Immich down", false);
    w.record_held("grafana", "fp-b", "Immich down", true);
    w.record_held("uptime-kuma", "fp-c", "Kuma: nas", false);
    let close_other = labels(&[(LABEL_VERB, "close"), (LABEL_ID, "pm-9")]);
    let control = valid(parse_control(&cfg, "blackstart", &close_other, NOW));
    assert_eq!(
        apply_control(&mut window, &control, NOW),
        ControlEffect::CloseIgnored
    );
    assert!(window.is_some());
    let close = labels(&[(LABEL_VERB, "close"), (LABEL_ID, "pm-1")]);
    let control = valid(parse_control(&cfg, "blackstart", &close, NOW));
    assert_eq!(
        apply_control(&mut window, &control, NOW),
        ControlEffect::Closed {
            digest: "Held during maintenance: 6 notification(s) (grafana 5, uptime-kuma 1).\n\
                     Still firing: Jellyfin down; Kuma: nas."
                .into()
        }
    );
    assert!(window.is_none());
}

#[test]
fn digest_lists_at_most_twenty_titles() {
    let mut window = MaintenanceWindow::new("pm-1", NOW, NOW + 60.0);
    assert_eq!(
        window.digest(),
        "Held during maintenance: 0 notification(s).\nStill firing: none."
    );
    for i in 0..23 {
        window.record_held("grafana", &format!("fp-{i}"), &format!("T{i}"), false);
    }
    let digest = window.digest();
    assert!(digest.contains("T19 (+3 more)."), "{digest}");
    assert!(!digest.contains("T20;"), "{digest}");
}

#[test]
fn expired_window_is_taken_exactly_once() {
    let mut window = open_window("pm-1");
    assert!(take_expired(&mut window, NOW + 10.0).is_none());
    let expired = take_expired(&mut window, NOW + 3_600.0).expect("expired window");
    assert_eq!(expired.id, "pm-1");
    assert!(take_expired(&mut window, NOW + 3_700.0).is_none());
}
