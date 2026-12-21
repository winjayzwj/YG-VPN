use std::time::Duration;
use yg_vpn::engine::Totals;
use yg_vpn::state::{Event, Link, Meter};
#[test]
fn cancellation_beats_late_ready_and_late_stats() {
    let mut link = Link::default();
    let gen1 = link.begin().unwrap();
    assert!(link.begin().is_none());
    link.cancel();
    assert!(!link.accept(gen1, Event::Connected));
    assert!(!link.online());
    assert!(link.accept(gen1, Event::Stopped));
    let gen2 = link.begin().unwrap();
    assert!(!link.accept(gen1, Event::Connected));
    assert!(link.accept(gen2, Event::Connected));
    assert!(link.online());
    assert!(!link.accept(gen1, Event::Stopped));
    assert!(link.online());
}
#[test]
fn rate_accounts_for_delayed_samples_and_resets() {
    let mut meter = Meter::default();
    meter.record(
        Duration::from_secs(2),
        Totals {
            upload: 200,
            download: 100,
        },
    );
    assert_eq!(meter.rate.upload, 100);
    meter.record(
        Duration::from_secs(4),
        Totals {
            upload: 300,
            download: 50,
        },
    );
    assert_eq!(meter.rate.upload, 50);
    assert_eq!(meter.rate.download, 0);
    for i in 5..120 {
        meter.record(Duration::from_secs(i), Totals::default())
    }
    assert_eq!(meter.history.len(), 60);
}
#[test]
fn failed_pin_stays_blocked_until_user_stops() {
    let mut link = Link::default();
    let generation = link.begin().unwrap();
    assert!(link.accept(generation, Event::Blocked));
    assert!(!link.online() && link.begin().is_none());
    assert!(!link.accept(generation, Event::Connected));
    assert!(!link.accept(generation, Event::Recovering));
    link.cancel();
    assert!(link.accept(generation, Event::Stopped));
    assert!(link.begin().is_some());
}
