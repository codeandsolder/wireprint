//! Canonical CNAME ancestry shared by live capture and passive routing replay.

use std::collections::{HashMap, HashSet};

use crate::model::DnsCnameLink;

pub fn normalize_dns_name(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug)]
pub struct CnameGraph {
    aliases: HashMap<String, Vec<String>>,
}

impl CnameGraph {
    pub fn new(links: &[DnsCnameLink]) -> Self {
        let mut aliases = HashMap::<String, Vec<String>>::new();
        for link in links {
            let targets = aliases.entry(normalize_dns_name(&link.owner)).or_default();
            let target = normalize_dns_name(&link.target);
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        Self { aliases }
    }

    /// The observed linear ancestry and whether it reaches a unique terminal.
    /// Retain the proven prefix on ambiguity, but never bind its addresses.
    pub fn linear_chain(&self, host: &str) -> (Vec<String>, bool) {
        let root = normalize_dns_name(host);
        let mut current = root.as_str();
        let mut seen = HashSet::from([current]);
        let mut chain = Vec::new();
        while let Some(targets) = self.aliases.get(current) {
            let [next] = targets.as_slice() else {
                return (chain, false);
            };
            if next.is_empty() || chain.len() >= 64 || !seen.insert(next) {
                return (chain, false);
            }
            chain.push(next.clone());
            current = next;
        }
        (chain, !current.is_empty())
    }

    /// Breadth-first traversal of all reachable aliases; cycles and duplicates
    /// cannot cause repeated classification. Disconnected records stay raw.
    pub fn reachable(&self, host: &str) -> Vec<String> {
        let root = normalize_dns_name(host);
        let mut seen = HashSet::from([root.as_str()]);
        let mut frontier = vec![root.as_str()];
        let mut index = 0;
        while let Some(owner) = frontier.get(index).copied() {
            if let Some(targets) = self.aliases.get(owner) {
                for target in targets {
                    if !target.is_empty() && seen.insert(target) {
                        frontier.push(target);
                    }
                }
            }
            index += 1;
        }
        frontier.into_iter().skip(1).map(str::to_owned).collect()
    }
}
