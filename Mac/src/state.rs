use crate::engine::Totals;
use std::{collections::VecDeque, time::Duration};

#[derive(Default, Clone, Copy, PartialEq)]
pub enum Phase {
    #[default]
    Idle,
    Starting,
    Online,
    Blocked,
    Stopping,
}
#[derive(Clone, Copy, Debug)]
pub enum Event {
    Connected,
    Stopped,
    Recovering,
    Progress,
    Telemetry,
    Blocked,
}
#[derive(Default)]
pub struct Link {
    generation: u64,
    pub phase: Phase,
}
impl Link {
    pub fn begin(&mut self) -> Option<u64> {
        if self.phase != Phase::Idle {
            return None;
        }
        self.generation = self.generation.checked_add(1)?;
        self.phase = Phase::Starting;
        Some(self.generation)
    }
    pub fn cancel(&mut self) {
        if self.phase != Phase::Idle {
            self.phase = Phase::Stopping
        }
    }
    pub fn online(&self) -> bool {
        self.phase == Phase::Online
    }
    pub fn current(&self, generation: u64) -> bool {
        self.generation == generation && self.phase != Phase::Idle
    }
    pub fn accept(&mut self, generation: u64, event: Event) -> bool {
        if !self.current(generation) {
            return false;
        }
        self.phase = match event {
            Event::Progress if self.phase == Phase::Starting => Phase::Starting,
            Event::Telemetry if self.phase == Phase::Online => Phase::Online,
            Event::Stopped => Phase::Idle,
            Event::Blocked if matches!(self.phase, Phase::Starting | Phase::Online) => {
                Phase::Blocked
            }
            Event::Connected if self.phase == Phase::Starting => Phase::Online,
            Event::Recovering if self.phase == Phase::Online => Phase::Starting,
            _ => return false,
        };
        true
    }
}
#[derive(Default)]
pub struct Meter {
    pub elapsed: Duration,
    // The rate filter and byte accounting have independent sample clocks.
    pub totals: Totals,
    pub accumulated: Totals,
    previous: Totals,
    last_sample: Duration,
    pub rate: Totals,
    pub stalled: bool,
    pub history: VecDeque<Totals>,
}
impl Meter {
    pub fn record(&mut self, elapsed: Duration, totals: Totals) {
        self.capture(elapsed, totals);
    }
    pub(crate) fn capture(&mut self, elapsed: Duration, totals: Totals) -> Totals {
        if elapsed < self.last_sample {
            return Totals::default();
        }
        // A counter can reset in just one direction. A short final sample
        // still contributes bytes even when it cannot yield a useful rate.
        let step = |n: u64, old: u64| n.checked_sub(old).unwrap_or(n);
        let delta = Totals {
            download: step(totals.download, self.previous.download),
            upload: step(totals.upload, self.previous.upload),
        };
        self.previous = totals;
        self.last_sample = elapsed;
        self.accumulated.download = self.accumulated.download.saturating_add(delta.download);
        self.accumulated.upload = self.accumulated.upload.saturating_add(delta.upload);
        let nanos = elapsed.saturating_sub(self.elapsed).as_nanos();
        if nanos < 50_000_000 {
            return delta;
        }
        let per_sec = |value: u64, prior: u64| {
            let scaled = u128::from(value.saturating_sub(prior)) * 1_000_000_000;
            u64::try_from((scaled + nanos / 2) / nanos).unwrap_or(u64::MAX)
        };
        self.rate = Totals {
            download: per_sec(totals.download, self.totals.download),
            upload: per_sec(totals.upload, self.totals.upload),
        };
        self.stalled = false;
        self.elapsed = elapsed;
        self.totals = totals;
        if self.history.len() == 60 {
            self.history.pop_front();
        }
        self.history.push_back(self.rate);
        delta
    }
    pub(crate) fn restart_core(&mut self) {
        *self = Self {
            accumulated: self.accumulated,
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    impl Link {
        pub(crate) fn exhausted() -> Self {
            Self {
                generation: u64::MAX,
                phase: Phase::Idle,
            }
        }
    }
    #[test]
    fn session_number_never_recycles() {
        let mut link = Link::exhausted();
        assert!(link.begin().is_none());
        assert!(link.phase == Phase::Idle)
    }
    #[test]
    fn fractional_rounding_does_not_lose_a_byte() {
        for k in (5..10000u64).step_by(2) {
            let mut m = Meter::default();
            m.record(
                Duration::from_millis(k * 16),
                Totals {
                    download: k,
                    upload: u64::MAX,
                },
            );
            assert_eq!(m.rate.download, 63, "{k} bytes in {} ms", k * 16);
        }
    }
}
