use std::time::Duration;
use yg_vpn::engine::Egress;

#[test]
fn fixed_ip_requires_two_recent_matches_and_global_mode() {
    let a = "8.8.4.4".parse().unwrap();
    let b = "1.1.1.1".parse().unwrap();
    let both = Egress::check([Some(a), Some(a)], Some(a)).unwrap();
    assert!(both.consistent(Some(a), true, Duration::from_secs(30)));
    assert!(!both.consistent(Some(a), false, Duration::ZERO));
    assert!(!both.consistent(None, true, Duration::ZERO));
    assert!(!both.consistent(Some(a), true, Duration::from_secs(91)));
    for observation in [
        [None, None],
        [Some(a), Some(b)],
        [Some(b), None],
        [Some(b), Some(b)],
    ] {
        assert!(Egress::check(observation, Some(a)).is_err());
    }
    for observation in [[None, Some(a)], [Some(a), None]] {
        let partial = Egress::check(observation, Some(a)).unwrap();
        assert!(!partial.consistent(Some(a), true, Duration::ZERO));
        assert_eq!(partial.ip, a);
    }
    assert!(Egress::check([Some(a), Some(b)], None).is_err());
}

#[test]
fn global_exit_must_agree_with_the_preflight_proxy_even_without_a_pin() {
    let a = "8.8.8.8".parse().unwrap();
    let b = "1.1.1.1".parse().unwrap();
    let report = Egress::check([Some(a), Some(a)], None).unwrap();
    assert!(report.confirm_path(a).is_ok());
    assert!(report.confirm_path(b).is_err());
}
