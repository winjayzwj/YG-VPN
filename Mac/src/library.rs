use crate::{
    config::Settings,
    profile::{self, Draft, MAX_NODES, Proxy},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    ops::{Deref, DerefMut},
    sync::Arc,
};
use uuid::Uuid;

// A UI snapshot shares the immutable catalogue until a worker actually edits it.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Nodes(Arc<Vec<Proxy>>);
impl Deref for Nodes {
    type Target = Vec<Proxy>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl DerefMut for Nodes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}
impl Nodes {
    pub fn retain_tests<T>(&self, old: &Self, probes: &mut HashMap<Uuid, T>) {
        if probes.is_empty() || Arc::ptr_eq(&self.0, &old.0) {
            return;
        }
        let mut prior: HashMap<_, _> = old
            .iter()
            .filter_map(|p| Some((p.id, (p.identity(), probes.remove(&p.id)?))))
            .collect();
        probes.clear();
        for p in self.iter() {
            if let Some((before, result)) = prior.remove(&p.id)
                && before == p.identity()
            {
                probes.insert(p.id, result);
            }
        }
    }
}

// Keep indices only. A write through Arc::make_mut invalidates the Weak
// even when no other snapshot exists, so an edit cannot reuse stale rows.
#[derive(Default)]
pub struct NodeSearch {
    catalog: std::sync::Weak<Vec<Proxy>>,
    query: String,
    favorites: bool,
    hits: Vec<usize>,
}
impl NodeSearch {
    pub fn indices(&mut self, nodes: &Nodes, query: &str, favorites: bool) -> &[usize] {
        let query = query.trim();
        let catalog = Arc::downgrade(&nodes.0);
        if self.catalog.ptr_eq(&catalog) && self.query == query && self.favorites == favorites {
            return &self.hits;
        }
        self.catalog = catalog;
        self.favorites = favorites;
        query.clone_into(&mut self.query);
        let q = query.to_lowercase();
        self.hits.clear();
        self.hits
            .extend(nodes.iter().enumerate().filter_map(|(i, n)| {
                let matches = (!favorites || n.favorite)
                    && (q.is_empty()
                        || n.name.to_lowercase().contains(&q)
                        || n.host().to_lowercase().contains(&q)
                        || n.kind().contains(&q));
                matches.then_some(i)
            }));
        &self.hits
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Library {
    pub sources: Vec<crate::sources::Source>,
    pub account: Option<crate::sources::Account>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_traffic: Vec<crate::sources::traffic::Delta>,
    pub device: Option<Uuid>,
    // Keep the original device UUID readable by earlier GPUI builds.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mac_device: bool,
    pub nodes: Nodes,
    pub selected: Option<Uuid>,
    // An empty sync after losing a fixed exit is not a first launch.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_selection: bool,
    pub settings: Settings,
}
impl Library {
    pub fn same_active(&self, old: &Self) -> bool {
        self.selected == old.selected
            && (Arc::ptr_eq(&self.nodes.0, &old.nodes.0)
                || self.active().map(Proxy::identity) == old.active().map(Proxy::identity))
    }
    pub fn quick_nodes(&self) -> impl Iterator<Item = &Proxy> {
        let other = |favorite| {
            self.nodes
                .iter()
                .filter(move |p| p.favorite == favorite && Some(p.id) != self.selected)
        };
        self.active()
            .into_iter()
            .chain(other(true))
            .chain(other(false))
            .take(4)
    }
    pub fn active(&self) -> Option<&Proxy> {
        self.node(self.selected?)
    }
    pub fn node(&self, id: Uuid) -> Option<&Proxy> {
        self.nodes.iter().find(|n| n.id == id)
    }
    pub fn select(&mut self, id: Uuid) -> Result<()> {
        ensure!(self.node(id).is_some(), "节点已不存在");
        self.selected = Some(id);
        self.needs_selection = false;
        Ok(())
    }
    pub fn get_mut(&mut self, id: Uuid) -> Result<&mut Proxy> {
        self.nodes
            .iter_mut()
            .find(|n| n.id == id)
            .context("节点已不存在")
    }
    pub fn edit(&mut self, id: Uuid, d: &Draft) -> Result<()> {
        let old = self.get_mut(id)?;
        if !old.editable() {
            let expected = profile::expected_ip(&d.expected)?;
            if old.source.is_none() {
                old.name = profile::clean_name(&d.name)?
            }
            old.expected = expected;
        } else {
            let mut new = d.build()?;
            if old.kind() == new.kind() && old.data["tls"] == true {
                new.data["tls"] = true.into();
            }
            new.id = old.id;
            new.favorite = old.favorite;
            *old = new;
        }
        Ok(())
    }
    pub fn import(&mut self, mut nodes: Vec<Proxy>) -> Result<usize> {
        let mut existing = self.nodes.iter().map(Proxy::identity);
        if let [p] = nodes.as_slice() {
            // A single pasted node needs no hash index and can stop at the first match.
            if existing.any(|v| v == p.identity()) {
                return Ok(0);
            }
        } else {
            let incoming = nodes.iter().map(Proxy::identity);
            if existing.clone().eq(incoming.clone()) {
                return Ok(0);
            }
            let mut seen = HashSet::with_capacity(existing.len() + incoming.len());
            seen.extend(existing);
            let flags: Vec<_> = incoming.map(|id| seen.insert(id)).collect();
            let mut keep = flags.into_iter();
            nodes.retain(|_| keep.next().expect("one flag per node"));
        }
        let count = nodes.len();
        ensure!(
            self.nodes.len() + count <= MAX_NODES,
            "最多保存 1000 个节点"
        );
        if let Some(first) = nodes.first() {
            self.selected = Some(first.id);
            self.needs_selection = false;
            if self.nodes.is_empty() {
                self.nodes = Nodes(Arc::new(nodes));
            } else {
                self.nodes.extend(nodes);
            }
        }
        Ok(count)
    }
    pub fn remove(&mut self, id: Uuid) -> Result<()> {
        ensure!(self.get_mut(id)?.source.is_none(), "请在订阅页管理此节点");
        let auto = self.can_autoselect();
        self.nodes.retain(|n| n.id != id);
        self.reselect(auto);
        Ok(())
    }
    pub(crate) fn can_autoselect(&self) -> bool {
        self.active()
            .map_or(self.nodes.is_empty() && !self.needs_selection, |n| {
                n.expected.is_none()
            })
    }
    pub(crate) fn reselect(&mut self, auto: bool) {
        if self.active().is_none() {
            self.needs_selection = !auto;
            self.selected = self.nodes.first().filter(|_| auto).map(|n| n.id)
        }
    }
}
