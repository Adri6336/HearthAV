// SPDX-License-Identifier: GPL-2.0-only
//! Finite, exact Sigma selections and EQL sequences over normalized events.
//! Unknown fields/operators are errors. Rule files cannot embed code, regex,
//! paths, responses, severity overrides or arbitrary user-visible strings.
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::{graph::Lineage, Pipeline};
use hearth_abi::{Class, Event, Kind, SECOND};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_RULES: usize = 16;
const MAX_STAGES: usize = 4;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Config {
    sigma: Vec<Sigma>,
    eql: Vec<Eql>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sigma {
    id: String,
    detection: Detection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Detection {
    selection: Fields,
    condition: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Eql {
    id: String,
    query: String,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Fields {
    #[serde(rename = "event.action", deserialize_with = "required")]
    action: Option<String>,
    #[serde(rename = "target.class", deserialize_with = "required")]
    class: Option<String>,
    #[serde(rename = "process.name", deserialize_with = "required")]
    name: Option<String>,
    #[serde(rename = "destination.port", deserialize_with = "required")]
    port: Option<u16>,
    #[serde(rename = "agent.zone", deserialize_with = "required")]
    zone: Option<bool>,
}

// Explicit null must not silently broaden a selection.
fn required<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

struct Predicate {
    action: Kind,
    class: Option<Class>,
    name: Option<String>,
    port: Option<u16>,
    zone: Option<bool>,
}

impl Fields {
    fn compile(self) -> Result<Predicate> {
        use Kind::*;
        let action = match self.action.as_deref() {
            Some("fork") => Fork,
            Some("exec") => Exec,
            Some("open") => Open,
            Some("write") => Write,
            Some("connect") => Connect,
            Some("sendmsg") => Sendmsg,
            Some("memfd") => Memfd,
            Some("execveat") => Execveat,
            Some("rwx") => Rwx,
            Some("mprotect") => Mprotect,
            Some("anon_exec") => AnonExec,
            Some("ptrace") => Ptrace,
            Some("vm_writev") => VmWritev,
            Some("io_uring") => IoUring,
            Some("userns") => Userns,
            Some("module") => Module,
            Some("rename") => Rename,
            Some("unlink") => Unlink,
            Some("truncate") => Truncate,
            _ => return Err("missing or unsupported event.action"),
        };
        let class = match self.class.as_deref() {
            None => None,
            Some(text) => Some(match text {
                "other" => Class::Other,
                "credential" => Class::Credential,
                "document" => Class::Document,
                "persistence" => Class::Persistence,
                "download" => Class::Download,
                "tcp" => Class::Tcp,
                "udp" => Class::Udp,
                "dns" => Class::Dns,
                "local_dns" => Class::LocalDns,
                "memfd_exec" => Class::MemfdExec,
                "user_exec" => Class::UserExec,
                "interpreter" => Class::Interpreter,
                "sensitive_persistence" => Class::SensitivePersistence,
                _ => return Err("unsupported target.class"),
            }),
        };
        if self.name.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 15
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(&b))
        }) {
            return Err("invalid process.name");
        }
        if self.port.is_some() && (self.port == Some(0) || !matches!(action, Connect | Sendmsg)) {
            return Err("port requires a network event");
        }
        Ok(Predicate {
            action,
            class,
            name: self.name,
            port: self.port,
            zone: self.zone,
        })
    }
}

impl Predicate {
    fn matches(&self, event: &Event) -> bool {
        self.action == event.kind
            && self.class.is_none_or(|c| c == event.class)
            && self.port.is_none_or(|p| p == event.port)
            && self.zone.is_none_or(|z| z == (event.zone_id != 0))
            && self.name.as_deref().is_none_or(|name| name == event.name())
    }
}

// The ledger does synchronous work. Retain the first eight distinct
// families in each account/rule window without creating a PID-sized cache.
const MAX_LINEAGES: usize = 8;

#[derive(Default)]
struct ReportWindow {
    started: u64,
    lineages: Vec<u64>,
}

impl ReportWindow {
    // Some(false) starts the group, Some(true) records one additional family.
    fn record(&mut self, ts: u64, lineage: u64) -> Option<bool> {
        if self.lineages.is_empty() || ts.saturating_sub(self.started) >= 60 * SECOND {
            self.started = ts;
            self.lineages.clear();
        }
        if ts < self.started
            || self.lineages.len() >= MAX_LINEAGES
            || self.lineages.contains(&lineage)
        {
            return None;
        }
        let grouped = !self.lineages.is_empty();
        self.lineages.push(lineage);
        Some(grouped)
    }
}

struct Rule {
    id: String,
    stages: Vec<Predicate>,
    span: u64,
    reported: HashMap<u32, ReportWindow>,
}

fn sequence(eql: Eql) -> Result<Rule> {
    let (seconds, mut tail) = eql
        .query
        .trim()
        .strip_prefix("sequence by process.entity_id with maxspan=")
        .and_then(|s| s.split_once('s'))
        .ok_or("unsupported EQL header")?;
    let seconds = seconds.parse::<u64>().map_err(|_| "invalid maxspan")?;
    if !(1..=300).contains(&seconds) {
        return Err("maxspan outside 1..300s");
    }
    let mut stages = Vec::new();
    while !tail.trim().is_empty() {
        if stages.len() >= MAX_STAGES {
            return Err("too many sequence stages");
        }
        let (body, rest) = tail
            .trim_start()
            .strip_prefix("[any where ")
            .and_then(|s| s.split_once(']'))
            .ok_or("invalid sequence stage")?;
        let mut fields = serde_json::Map::new();
        for part in body.split(" and ") {
            let (field, value) = part.trim().split_once(" == ").ok_or("expected equality")?;
            let value: serde_json::Value =
                serde_json::from_str(value).map_err(|_| "invalid EQL scalar")?;
            if fields.insert(field.into(), value).is_some() {
                return Err("duplicate EQL field");
            }
        }
        let typed: Fields = serde_json::from_value(serde_json::Value::Object(fields))
            .map_err(|_| "unsupported EQL field")?;
        stages.push(typed.compile()?);
        tail = rest;
    }
    if stages.len() < 2 {
        return Err("sequence needs two or more stages");
    }
    Ok(Rule {
        id: eql.id,
        stages,
        span: seconds * SECOND,
        reported: HashMap::new(),
    })
}

#[derive(Clone, Default)]
pub(crate) struct Tracker {
    // Latest starting time of a matching prefix of length 1, 2, 3. Later
    // starts dominate earlier ones under a single maxspan constraint.
    starts: Vec<[u64; MAX_STAGES - 1]>,
    epoch: u64,
    last: u64,
}

#[derive(Default)]
pub(crate) struct Catalog {
    rules: Vec<Rule>,
    epochs: HashMap<u32, u64>,
}

impl Pipeline {
    /// Startup only. A malformed replacement cannot partially install rules.
    pub fn load_rules(&mut self, text: &str) -> Result<()> {
        if !self.graph.is_cold() || text.len() > 64 * 1024 {
            return Err("load rules before monitoring, maximum 64 KiB");
        }
        let config: Config = serde_json::from_str(text).map_err(|_| "invalid detection JSON")?;
        if !(1..=MAX_RULES).contains(&(config.sigma.len() + config.eql.len())) {
            return Err("expected 1..16 rules");
        }
        let mut rules = Vec::new();
        for row in config.sigma {
            if row.detection.condition != "selection" {
                return Err("unsupported Sigma condition");
            }
            rules.push(Rule {
                id: row.id,
                stages: vec![row.detection.selection.compile()?],
                span: 0,
                reported: HashMap::new(),
            });
        }
        for row in config.eql {
            rules.push(sequence(row)?);
        }
        let mut ids = HashSet::new();
        for rule in &rules {
            if rule.id.is_empty()
                || rule.id.len() > 48
                || !rule
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
                || !ids.insert(&rule.id)
            {
                return Err("invalid or duplicate detection ID");
            }
        }
        self.external.rules = rules;
        Ok(())
    }
}

impl Catalog {
    pub(crate) fn lost(&mut self, uid: u32) {
        let epoch = self.epochs.entry(uid).or_default();
        *epoch = epoch.wrapping_add(1);
    }

    pub(crate) fn evaluate(
        &mut self,
        e: &Event,
        t: &mut Tracker,
        family: &Lineage,
    ) -> Vec<(&'static str, String, bool)> {
        let mut out = Vec::new();
        if self.rules.is_empty() {
            return out;
        }
        let epoch = self.epochs.get(&e.uid).copied().unwrap_or_default();
        if epoch != t.epoch || e.ts < t.last {
            t.starts.clear();
            t.epoch = epoch;
        }
        t.last = e.ts;
        t.starts.resize(self.rules.len(), [0; MAX_STAGES - 1]);
        for (rule, starts) in self.rules.iter_mut().zip(&mut t.starts) {
            let mut matched = false;
            // Reverse iteration prevents this record from satisfying two
            // adjacent stages. Controls, exits and losses never match.
            for (i, stage) in rule.stages.iter().enumerate().rev() {
                if !stage.matches(e) {
                    continue;
                }
                let start = if i == 0 {
                    e.ts
                } else {
                    let Some(&when) = starts.get(i - 1) else {
                        continue;
                    };
                    if !crate::graph::recent(e.ts, when, rule.span) {
                        continue;
                    }
                    when
                };
                if i + 1 == rule.stages.len() {
                    matched = true;
                } else if let Some(slot) = starts.get_mut(i) {
                    *slot = start;
                }
            }
            if matched {
                // Always revoke learning, even during output deduplication.
                family.exclude();
                let window = rule.reported.entry(e.uid).or_default();
                if let Some(grouped) = window.record(e.ts, family.id) {
                    out.push((
                        if rule.span == 0 {
                            "fusion.sigma"
                        } else {
                            "fusion.eql"
                        },
                        rule.id.clone(),
                        grouped,
                    ));
                }
            }
        }
        out
    }
}
