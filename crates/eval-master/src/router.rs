//! Alert deduplication, cooldown routing, escalation, resolution, and flood circuit breaking.

use std::collections::{HashMap, HashSet, VecDeque};

use eval_core::{AlertEvent, AlertState, Finding, Severity};
use serde_json::json;

const FLOOD_WINDOW_MS: i64 = 60_000;

/// Configuration governing [`AlertRouter`] cooldowns, escalation, resolution, and flood limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRouterConfig {
    /// Minimum seconds between repeated alerts for a `WARN` finding before cooldown expires.
    pub warn_cooldown_s: u64,
    /// Minimum seconds between repeated alerts for a `CRITICAL` finding before cooldown expires.
    pub critical_cooldown_s: u64,
    /// Number of consecutive `WARN` hits that triggers early escalation to [`AlertState::Persisted`].
    pub warn_escalate_hits: u32,
    /// Number of consecutive clean sweeps required to resolve an active alert.
    pub clean_sweeps_to_resolve: u32,
    /// Maximum number of `CRITICAL` alerts permitted within any 60-second window before tripping.
    pub flood_critical_limit_60s: usize,
}

impl Default for AlertRouterConfig {
    fn default() -> Self {
        Self {
            warn_cooldown_s: 900,
            critical_cooldown_s: 300,
            warn_escalate_hits: 3,
            clean_sweeps_to_resolve: 3,
            flood_critical_limit_60s: 10,
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveAlert {
    last_finding: Finding,
    last_emitted_severity: Severity,
    hit_count: u32,
    last_emitted_ms: i64,
    clean_sweeps: u32,
    escalated: bool,
}

/// Stateful router handling alert deduplication, cooldowns, escalation, resolution, and flood control.
#[derive(Debug)]
pub struct AlertRouter {
    cfg: AlertRouterConfig,
    active: HashMap<String, HashMap<String, ActiveAlert>>,
    critical_window: HashMap<String, VecDeque<i64>>,
    flood_tripped: HashMap<String, i64>,
    clean_streak: HashMap<String, u32>,
}

impl AlertRouter {
    /// Creates a new [`AlertRouter`] with the supplied configuration.
    pub fn new(cfg: AlertRouterConfig) -> Self {
        Self {
            cfg,
            active: HashMap::new(),
            critical_window: HashMap::new(),
            flood_tripped: HashMap::new(),
            clean_streak: HashMap::new(),
        }
    }

    /// Returns the number of currently active (unresolved) alerts tracked for `eval_name`.
    pub fn active_count(&self, eval_name: &str) -> usize {
        self.active.get(eval_name).map_or(0, HashMap::len)
    }

    /// Returns `true` if any evaluator's flood circuit breaker is currently tripped
    /// within the trailing 60-second window at `now_ms`.
    pub fn is_flood_tripped(&self, now_ms: i64) -> bool {
        self.flood_tripped
            .iter()
            .any(|(eval_name, &tripped_at_ms)| {
                if self.cfg.flood_critical_limit_60s == 0 {
                    now_ms.saturating_sub(tripped_at_ms) < FLOOD_WINDOW_MS
                } else {
                    self.critical_window.get(eval_name).is_some_and(|queue| {
                        queue
                            .iter()
                            .filter(|&&ts_ms| now_ms.saturating_sub(ts_ms) < FLOOD_WINDOW_MS)
                            .count()
                            >= self.cfg.flood_critical_limit_60s
                    })
                }
            })
    }

    /// Returns a read-only snapshot of all currently unresolved active alerts across evaluators,
    /// sorted deterministically by evaluator name and fingerprint.
    pub fn active_alerts(&self) -> Vec<AlertEvent> {
        let mut keys: Vec<(&str, &str)> = self
            .active
            .iter()
            .flat_map(|(eval_name, map)| {
                map.keys().map(move |fp| (eval_name.as_str(), fp.as_str()))
            })
            .collect();
        keys.sort_unstable();

        keys.into_iter()
            .filter_map(|(eval_name, fp)| {
                let alert = self.active.get(eval_name)?.get(fp)?;
                Some(AlertEvent {
                    finding: alert.last_finding.clone(),
                    state: if alert.hit_count <= 1 {
                        AlertState::Fired
                    } else {
                        AlertState::Persisted
                    },
                    hit_count: alert.hit_count,
                })
            })
            .collect()
    }

    /// Processes a single evaluation sweep for `eval_name` at `now_ms`, returning lifecycle [`AlertEvent`]s.
    ///
    /// Duplicate fingerprints within the same sweep are collapsed by maximum [`Severity`]
    /// (`Critical` > `Warn` > `Info`) before routing.
    pub fn process_sweep(
        &mut self,
        eval_name: &str,
        findings: Vec<Finding>,
        now_ms: i64,
    ) -> Vec<AlertEvent> {
        self.prune_critical_window(eval_name, now_ms);

        // Collapse duplicate intra-sweep fingerprints by max Severity (Critical > Warn > Info)
        // while preserving deterministic first-seen order.
        let mut dedup_idx: HashMap<String, usize> = HashMap::with_capacity(findings.len());
        let mut deduped: Vec<(String, Finding)> = Vec::with_capacity(findings.len());
        for finding in findings {
            let fp = finding.fingerprint();
            if let Some(&pos) = dedup_idx.get(&fp) {
                if finding.severity > deduped[pos].1.severity {
                    deduped[pos].1 = finding;
                }
            } else {
                dedup_idx.insert(fp.clone(), deduped.len());
                deduped.push((fp, finding));
            }
        }

        let mut events = Vec::new();
        let mut seen_in_sweep = HashSet::new();
        let mut suppressed_criticals = Vec::new();

        for (fp, finding) in deduped {
            if finding.severity == Severity::Info {
                continue;
            }
            seen_in_sweep.insert(fp.clone());

            let is_existing = self
                .active
                .get(eval_name)
                .is_some_and(|map| map.contains_key(&fp));

            if is_existing {
                if let Some(event) =
                    self.handle_existing(eval_name, &fp, finding, now_ms, &mut suppressed_criticals)
                {
                    events.push(event);
                }
            } else if let Some(event) =
                self.handle_new(eval_name, fp, finding, now_ms, &mut suppressed_criticals)
            {
                events.push(event);
            }
        }

        if !suppressed_criticals.is_empty()
            && self
                .flood_tripped
                .insert(eval_name.to_string(), now_ms)
                .is_none()
        {
            events.push(self.build_flood_event(eval_name, &suppressed_criticals, now_ms));
        }

        self.resolve_absent_alerts(eval_name, &seen_in_sweep, &mut events);
        self.update_clean_streak(eval_name, seen_in_sweep.is_empty());

        events
    }

    fn handle_existing(
        &mut self,
        eval_name: &str,
        fp: &str,
        finding: Finding,
        now_ms: i64,
        suppressed_criticals: &mut Vec<Finding>,
    ) -> Option<AlertEvent> {
        let cooldown_ms = self.cooldown_ms(finding.severity);
        let warn_escalate_hits = self.cfg.warn_escalate_hits;

        let (last_emitted_severity, hit_count, last_emitted_ms, escalated) = {
            let entry = self.active.get_mut(eval_name)?.get_mut(fp)?;
            entry.hit_count = entry.hit_count.saturating_add(1);
            entry.clean_sweeps = 0;
            entry.last_finding = finding.clone();
            (
                entry.last_emitted_severity,
                entry.hit_count,
                entry.last_emitted_ms,
                entry.escalated,
            )
        };

        let cooldown_elapsed = now_ms.saturating_sub(last_emitted_ms) >= cooldown_ms;
        let escalated_now =
            finding.severity == Severity::Warn && !escalated && hit_count >= warn_escalate_hits;
        let severity_upgraded = finding.severity > last_emitted_severity;

        if !(cooldown_elapsed || escalated_now || severity_upgraded) {
            return None;
        }

        if finding.severity == Severity::Critical && !self.try_record_critical(eval_name, now_ms) {
            suppressed_criticals.push(finding);
            return None;
        }

        if let Some(entry) = self.active.get_mut(eval_name).and_then(|m| m.get_mut(fp)) {
            entry.last_emitted_ms = now_ms;
            entry.last_emitted_severity = finding.severity;
            if finding.severity == Severity::Warn && hit_count >= warn_escalate_hits {
                entry.escalated = true;
            }
        }

        Some(AlertEvent {
            finding,
            state: AlertState::Persisted,
            hit_count,
        })
    }

    fn handle_new(
        &mut self,
        eval_name: &str,
        fp: String,
        finding: Finding,
        now_ms: i64,
        suppressed_criticals: &mut Vec<Finding>,
    ) -> Option<AlertEvent> {
        if finding.severity == Severity::Critical && !self.try_record_critical(eval_name, now_ms) {
            suppressed_criticals.push(finding);
            return None;
        }

        let severity = finding.severity;
        let eval_map = self.active.entry(eval_name.to_string()).or_default();
        eval_map.insert(
            fp,
            ActiveAlert {
                last_finding: finding.clone(),
                last_emitted_severity: severity,
                hit_count: 1,
                last_emitted_ms: now_ms,
                clean_sweeps: 0,
                escalated: false,
            },
        );

        Some(AlertEvent {
            finding,
            state: AlertState::Fired,
            hit_count: 1,
        })
    }

    fn resolve_absent_alerts(
        &mut self,
        eval_name: &str,
        seen_in_sweep: &HashSet<String>,
        events: &mut Vec<AlertEvent>,
    ) {
        let Some(eval_map) = self.active.get_mut(eval_name) else {
            return;
        };

        let resolve_threshold = self.cfg.clean_sweeps_to_resolve.max(1);
        let mut to_resolve = Vec::new();

        for (fp, alert) in eval_map.iter_mut() {
            if seen_in_sweep.contains(fp) {
                continue;
            }
            alert.clean_sweeps = alert.clean_sweeps.saturating_add(1);
            if alert.clean_sweeps >= resolve_threshold {
                to_resolve.push(fp.clone());
            }
        }

        to_resolve.sort();
        for fp in to_resolve {
            if let Some(alert) = eval_map.remove(&fp) {
                events.push(AlertEvent {
                    finding: alert.last_finding,
                    state: AlertState::Resolved,
                    hit_count: alert.hit_count,
                });
            }
        }

        if eval_map.is_empty() {
            self.active.remove(eval_name);
        }
    }

    fn update_clean_streak(&mut self, eval_name: &str, was_clean: bool) {
        if !was_clean {
            self.clean_streak.insert(eval_name.to_string(), 0);
            return;
        }

        let streak = self.clean_streak.entry(eval_name.to_string()).or_insert(0);
        *streak = streak.saturating_add(1);

        if *streak >= self.cfg.clean_sweeps_to_resolve.max(1) {
            self.critical_window.remove(eval_name);
            self.flood_tripped.remove(eval_name);
            self.clean_streak.remove(eval_name);
        }
    }

    fn prune_critical_window(&mut self, eval_name: &str, now_ms: i64) {
        let Some(queue) = self.critical_window.get_mut(eval_name) else {
            return;
        };

        while let Some(&ts_ms) = queue.front() {
            if now_ms.saturating_sub(ts_ms) >= FLOOD_WINDOW_MS {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() < self.cfg.flood_critical_limit_60s {
            self.flood_tripped.remove(eval_name);
        }
        if queue.is_empty() {
            self.critical_window.remove(eval_name);
        }
    }

    fn try_record_critical(&mut self, eval_name: &str, now_ms: i64) -> bool {
        let queue = self
            .critical_window
            .entry(eval_name.to_string())
            .or_default();
        if queue.len() >= self.cfg.flood_critical_limit_60s {
            return false;
        }
        queue.push_back(now_ms);
        true
    }

    fn build_flood_event(
        &self,
        eval_name: &str,
        suppressed: &[Finding],
        now_ms: i64,
    ) -> AlertEvent {
        let first = &suppressed[0];
        let count = suppressed.len();
        let summary_finding = Finding::new(
            eval_name,
            "FLOOD_SUPPRESSED",
            Severity::Critical,
            first.symbol.clone(),
            "flood-circuit-breaker",
            format!(
                "Suppressed {count} critical findings inside 60s flood window (limit {})",
                self.cfg.flood_critical_limit_60s
            ),
            self.cfg.flood_critical_limit_60s as f64,
            (self.cfg.flood_critical_limit_60s + count) as f64,
            first.contract_clause.clone(),
            json!({
                "suppressed_count": count,
                "sample_finding_id": first.finding_id,
                "sample_code": first.code,
            }),
            now_ms,
        );

        AlertEvent {
            finding: summary_finding,
            state: AlertState::FloodSuppressed,
            hit_count: count as u32,
        }
    }

    fn cooldown_ms(&self, severity: Severity) -> i64 {
        let secs = match severity {
            Severity::Critical => self.cfg.critical_cooldown_s,
            Severity::Warn | Severity::Info => self.cfg.warn_cooldown_s,
        };
        i64::try_from(secs.saturating_mul(1_000)).unwrap_or(i64::MAX)
    }
}
