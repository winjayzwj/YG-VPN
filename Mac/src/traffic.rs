//! Only control-plane nodes have a billing identity. A local proxy UUID,
//! subscription ID or display name must never be sent as a node ID.
use super::*;
use crate::engine::Totals;
use std::time::{Duration, Instant};

pub(crate) const DEFERRED: &str = "流量暂未上报，稍后自动重试";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Owner {
    user: String,
    device: String,
}

impl Owner {
    pub(super) fn from_response(data: &Value) -> Option<Self> {
        let id = |key: &str| {
            data[key]["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        Some(Self {
            user: id("user")?,
            device: id("device")?,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Target {
    pub(super) owner: Option<Owner>,
    node: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Delta {
    pub(super) target: Target,
    rx: u64,
    tx: u64,
}

impl Target {
    pub(crate) fn active(lib: &Library) -> Option<Self> {
        let account = lib.account.as_ref()?;
        let id = lib.active()?.source?;
        let source = lib.sources.iter().find(|s| s.id == id)?;
        let node = source.cloud.as_deref()?.strip_prefix("node/")?;
        if account.access.is_empty() || node.is_empty() || node.contains('/') {
            return None;
        }
        Some(Self {
            owner: account.owner.clone(),
            node: node.into(),
        })
    }

    fn matches(&self, lib: &Library) -> bool {
        lib.account
            .as_ref()
            .is_some_and(|a| a.owner == self.owner && !a.access.is_empty())
            && lib.sources.iter().any(|s| {
                s.cloud.as_deref().and_then(|id| id.strip_prefix("node/")) == Some(&self.node)
            })
    }

    pub(crate) fn add(&self, pending: &mut Vec<Delta>, t: Totals) {
        if t.download == 0 && t.upload == 0 {
            return;
        }
        if let Some(d) = pending.iter_mut().find(|d| d.target == *self) {
            d.rx = d.rx.saturating_add(t.download);
            d.tx = d.tx.saturating_add(t.upload);
        } else {
            pending.push(Delta {
                target: self.clone(),
                rx: t.download,
                tx: t.upload,
            });
        }
    }
}

impl Delta {
    pub(crate) fn enqueue(self, lib: &mut Library) {
        self.target.add(
            &mut lib.pending_traffic,
            Totals {
                download: self.rx,
                upload: self.tx,
            },
        );
    }

    fn report(&self, account: &mut Account, until: Instant) -> Delivery {
        let post = |account: &Account| {
            api_until(
                "client/traffic",
                Some(&account.access),
                Some(json!({"nodeId":self.target.node,"rxDelta":self.rx,"txDelta":self.tx})),
                Some(until),
            )
        };
        let mut result = post(account);
        if matches!(result, Ok((401, _))) {
            // The original POST was rejected before any write. A failed refresh
            // (even if its own response is lost) cannot have billed these bytes.
            if !matches!(
                account.refresh_with(|p, t, b| api_until(p, t, b, Some(until))),
                Ok(true)
            ) {
                return Delivery::Deferred;
            }
            result = post(account);
        }
        match result {
            Err(e) if e.downcast_ref::<Failure>().is_some_and(|f| !f.uploaded) => {
                Delivery::Deferred
            }
            Ok((401 | 429, _)) => Delivery::Deferred,
            Ok((400 | 403, _)) => Delivery::Rejected,
            Ok((200, v)) if v["ok"] == true => {
                let Some(total) = v["userMonthly"]["totalBytes"].as_u64() else {
                    return Delivery::Unconfirmed;
                };
                account.traffic = total;
                Delivery::Confirmed(v["nodeMonthly"]["totalBytes"].as_u64())
            }
            // The worker may already have committed its additive write before
            // a 500, malformed response, or timeout. There is no idempotency key.
            _ => Delivery::Unconfirmed,
        }
    }
}

enum Delivery {
    Confirmed(Option<u64>),
    Deferred,
    Rejected,
    Unconfirmed,
}

pub(crate) fn has_pending(lib: &Library) -> bool {
    lib.pending_traffic.iter().any(|d| d.target.matches(lib))
}

pub(crate) fn flush(lib: &mut Library, mut save: impl FnMut(&Library) -> Result<()>) -> Result<()> {
    const MAX: u64 = 500_000_000_000;
    let until = Instant::now() + Duration::from_secs(4);
    let mut warning = None;
    while let Some(index) = lib
        .pending_traffic
        .iter()
        .position(|d| d.target.matches(lib))
    {
        if Instant::now() >= until {
            break;
        }
        let mut part = lib.pending_traffic[index].clone();
        part.rx = part.rx.min(MAX);
        part.tx = part.tx.min(MAX);
        let rest = &mut lib.pending_traffic[index];
        rest.rx -= part.rx;
        rest.tx -= part.tx;
        if rest.rx == 0 && rest.tx == 0 {
            lib.pending_traffic.remove(index);
        }
        // Retire the exact chunk on disk before sending. Even if the client
        // exits after the write, a reopened vault cannot submit it a second time.
        if let Err(e) = save(lib) {
            part.enqueue(lib);
            return Err(e);
        }
        match part.report(lib.account.as_mut().context("请先登录")?, until) {
            Delivery::Confirmed(total) => {
                if let Some(source) = lib.sources.iter_mut().find(|s| {
                    s.cloud.as_deref().and_then(|id| id.strip_prefix("node/"))
                        == Some(&part.target.node)
                }) {
                    source.monthly_traffic = total;
                }
            }
            Delivery::Deferred => {
                part.enqueue(lib);
                warning.get_or_insert(DEFERRED);
                break;
            }
            Delivery::Rejected => {
                warning = Some("服务器拒绝了节点流量上报，请同步账号");
            }
            Delivery::Unconfirmed => {
                warning = Some("流量上报结果未确认，为避免重复累计，请同步查看本月用量");
            }
        }
    }
    save(lib)?;
    if let Some(message) = warning {
        bail!(message);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/support/traffic.rs"]
mod tests;
