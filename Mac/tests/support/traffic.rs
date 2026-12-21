use super::*;
use crate::native::{self, billing::totals};

fn fixture() -> Library {
    native::reset();
    native::setting("billing", "{}");
    let mut lib = Library::default();
    login(&mut lib, "alice", "fixture").unwrap();
    sync(&mut lib).unwrap();
    lib
}
fn add(lib: &mut Library, download: u64, upload: u64) {
    Target::active(lib)
        .unwrap()
        .add(&mut lib.pending_traffic, Totals { download, upload });
}

#[test]
fn ambiguous_writes_are_not_replayed_after_reopen_or_new_samples() {
    for fault in ["lost-after-write", "failed-after-write"] {
        let mut lib = fixture();
        add(&mut lib, 30, 50);
        native::setting("network", fault);
        let mut saved = Vec::new();
        assert!(
            flush(&mut lib, |l| {
                saved = serde_json::to_vec(l)?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(totals("alice", "jp-1"), (30, 50));
        let mut lib: Library = serde_json::from_slice(&saved).unwrap();
        assert!(!has_pending(&lib));
        native::setting("network", "");
        sync(&mut lib).unwrap();
        assert_eq!(lib.account.as_ref().unwrap().traffic, 80);
        add(&mut lib, 7, 2);
        flush(&mut lib, |_| Ok(())).unwrap();
        assert_eq!(totals("alice", "jp-1"), (37, 52));
        assert_eq!(lib.account.unwrap().traffic, 89);
    }
}

#[test]
fn unsent_bytes_merge_and_recover_with_per_direction_chunk_limits() {
    let mut lib = fixture();
    add(&mut lib, 0, 0);
    assert!(!has_pending(&lib));
    add(&mut lib, 500_000_000_000, 6);
    native::setting("network", "url-1009");
    assert!(flush(&mut lib, |_| Ok(())).is_err());
    add(&mut lib, 12, 50);
    assert_eq!(lib.pending_traffic.len(), 1);
    native::setting("network", "");
    flush(&mut lib, |_| Ok(())).unwrap();
    assert_eq!(totals("alice", "jp-1"), (500_000_000_012, 56));
    assert!(lib.pending_traffic.is_empty());
}

#[test]
fn mismatched_refresh_and_wrong_device_cannot_bill_the_pending_delta() {
    let mut lib = fixture();
    add(&mut lib, 200, 100);
    native::setting("network", "wrong-owner");
    assert!(flush(&mut lib, |_| Ok(())).is_err());
    let a = lib.account.as_mut().unwrap();
    assert!(a.access == "alice" && a.refresh == "alice");
    a.owner.as_mut().unwrap().device = "another-device".into();
    assert!(!has_pending(&lib));
    assert_eq!(totals("alice", "jp-1"), (0, 0));
    assert_eq!(totals("bob", "jp-1"), (0, 0));
}

#[test]
fn failed_checkpoint_never_sends_or_requeues_already_applied_bytes() {
    let mut lib = fixture();
    add(&mut lib, 120, 0);
    assert!(flush(&mut lib, |_| bail!("disk full")).is_err());
    assert!(has_pending(&lib));
    assert_eq!(totals("alice", "jp-1"), (0, 0));
    let mut saved = None;
    assert!(
        flush(&mut lib, |l| {
            ensure!(saved.is_none(), "disk full");
            saved = Some(l.clone());
            Ok(())
        })
        .is_err()
    );
    assert_eq!(totals("alice", "jp-1"), (120, 0));
    assert!(!has_pending(&lib) && !has_pending(&saved.unwrap()));
}

#[test]
fn receipt_month_is_authoritative_even_when_the_total_decreases() {
    let mut lib = fixture();
    add(&mut lib, 1100, 5);
    flush(&mut lib, |_| Ok(())).unwrap();
    assert_eq!(lib.account.as_ref().unwrap().traffic, 1105);
    add(&mut lib, 2, 3);
    native::setting("network", "url-1009");
    assert!(flush(&mut lib, |_| Ok(())).is_err());
    native::setting("month", "2027-01");
    native::setting("network", "");
    flush(&mut lib, |_| Ok(())).unwrap();
    assert_eq!(lib.account.as_ref().unwrap().traffic, 5);
    assert_eq!(totals("alice", "jp-1"), (2, 3));
    native::setting("month", "2026-12");
    assert_eq!(totals("alice", "jp-1"), (1100, 5));
}
