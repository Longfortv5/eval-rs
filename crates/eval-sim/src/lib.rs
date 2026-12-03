//! Deterministic non-overlapping 1-trade and MFE trail simulator for `eval-rs`.

#![deny(missing_docs)]

use std::collections::HashMap;

use eval_core::{CandleBar, SignalEvent};
use serde::{Deserialize, Serialize};

/// Reason a simulated trade exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SimExitReason {
    /// Exited at the configured stop-loss distance (`stop_pts`).
    StopLoss,
    /// Exited at the configured take-profit distance (`target_pts`).
    TakeProfit,
    /// Exited via the MFE-activated trailing stop.
    MfeTrail,
    /// Reached `max_hold_bars` without hitting stop, target, or trail.
    HorizonTimeout,
    /// Market bars ended before `max_hold_bars` or any price exit triggered.
    EndOfData,
}

/// Configuration controlling trade simulation, costs, and trailing exits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimConfig {
    /// Round-trip spread cost in points deducted from `gross_pts`.
    pub spread_pts: f64,
    /// Round-trip slippage cost in points deducted from `gross_pts`.
    pub slippage_pts: f64,
    /// Maximum number of post-signal bars to hold a trade before `HorizonTimeout`.
    pub max_hold_bars: usize,
    /// When `true`, skip signals on a symbol while an earlier trade on that symbol is open.
    pub non_overlapping: bool,
    /// Minimum favorable excursion in points required to arm the MFE trailing stop.
    pub mfe_trail_activate_pts: Option<f64>,
    /// Trailing stop distance in points behind peak MFE once armed.
    pub mfe_trail_dist_pts: Option<f64>,
}

/// Completed simulated trade produced by [`simulate_signals`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulatedTrade {
    /// Source signal identifier.
    pub signal_id: String,
    /// Strategy or signal family name.
    pub family: String,
    /// Instrument symbol.
    pub symbol: String,
    /// Normalized trade side (`"LONG"` or `"SHORT"`).
    pub side: String,
    /// Timestamp (Unix ms) of the first scanned bar strictly after the signal.
    pub entry_ts_ms: i64,
    /// Timestamp (Unix ms) of the bar on which the trade exited.
    pub exit_ts_ms: i64,
    /// Entry reference price (`SignalEvent::price`).
    pub entry_px: f64,
    /// Simulated exit price.
    pub exit_px: f64,
    /// Signed gross PnL in points before spread and slippage.
    pub gross_pts: f64,
    /// Net PnL in points after deducting `spread_pts + slippage_pts`.
    pub net_pts: f64,
    /// Maximum favorable excursion in points observed while the trade was open.
    pub mfe_pts: f64,
    /// Maximum adverse excursion in points observed while the trade was open.
    pub mae_pts: f64,
    /// Reason the trade closed.
    pub exit_reason: SimExitReason,
    /// Passthrough flag indicating whether the source signal was counterfactual.
    pub counterfactual: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Long,
    Short,
}

impl Side {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("LONG") || trimmed.eq_ignore_ascii_case("BUY") {
            Some(Self::Long)
        } else if trimmed.eq_ignore_ascii_case("SHORT") || trimmed.eq_ignore_ascii_case("SELL") {
            Some(Self::Short)
        } else {
            None
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Long => "LONG",
            Self::Short => "SHORT",
        }
    }

    fn sign(self) -> f64 {
        match self {
            Self::Long => 1.0,
            Self::Short => -1.0,
        }
    }

    fn stop_px(self, entry_px: f64, stop_pts: f64) -> f64 {
        entry_px - self.sign() * stop_pts
    }

    fn target_px(self, entry_px: f64, target_pts: f64) -> f64 {
        entry_px + self.sign() * target_pts
    }

    fn trail_px(self, entry_px: f64, mfe_pts: f64, trail_dist_pts: f64) -> f64 {
        entry_px + self.sign() * (mfe_pts - trail_dist_pts)
    }

    fn hits_adverse(self, bar: &CandleBar, level_px: f64) -> bool {
        match self {
            Self::Long => bar.low <= level_px,
            Self::Short => bar.high >= level_px,
        }
    }

    fn hits_favorable(self, bar: &CandleBar, level_px: f64) -> bool {
        match self {
            Self::Long => bar.high >= level_px,
            Self::Short => bar.low <= level_px,
        }
    }

    fn favorable_excursion(self, bar: &CandleBar, entry_px: f64) -> f64 {
        match self {
            Self::Long => (bar.high - entry_px).max(0.0),
            Self::Short => (entry_px - bar.low).max(0.0),
        }
    }

    fn adverse_excursion(self, bar: &CandleBar, entry_px: f64) -> f64 {
        match self {
            Self::Long => (entry_px - bar.low).max(0.0),
            Self::Short => (bar.high - entry_px).max(0.0),
        }
    }

    fn gross_pts(self, entry_px: f64, exit_px: f64) -> f64 {
        self.sign() * (exit_px - entry_px)
    }
}

fn is_valid_price(px: f64) -> bool {
    px.is_finite() && px > 0.0
}

fn is_valid_bar(bar: &CandleBar) -> bool {
    is_valid_price(bar.open)
        && is_valid_price(bar.high)
        && is_valid_price(bar.low)
        && is_valid_price(bar.close)
        && bar.high >= bar.low
}

fn sanitize_positive_opt(opt: Option<f64>) -> Option<f64> {
    opt.filter(|v| v.is_finite() && *v > 0.0)
}

fn sanitize_nonneg(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

fn resolve_trail_cfg(cfg: &SimConfig) -> Option<(f64, f64)> {
    match (cfg.mfe_trail_activate_pts, cfg.mfe_trail_dist_pts) {
        (Some(activate), Some(dist))
            if activate.is_finite() && activate >= 0.0 && dist.is_finite() && dist > 0.0 =>
        {
            Some((activate, dist))
        }
        _ => None,
    }
}

/// Simulates signals deterministically against OHLC bars.
///
/// Both `signals` and `bars` are sorted chronologically without mutating the
/// input slices. Signals with unrecognized sides or non-finite/non-positive
/// prices are ignored, as are signals with no bars strictly after `sig.ts_ms`
/// or when `cfg.max_hold_bars == 0`. Bars with non-finite/non-positive OHLC
/// values or inverted high/low (`bar.high < bar.low`) are filtered out.
///
/// # Bars Slice Assumption
///
/// Because [`CandleBar`] does not carry a symbol field, `bars` is assumed to
/// represent a single price series (typically one symbol's bar stream). Callers
/// evaluating symbols with distinct price scales should pass per-symbol slices.
///
/// # Intrabar Exit Priority
///
/// On each scanned bar strictly after `sig.ts_ms` (up to `cfg.max_hold_bars`):
/// 1. `StopLoss` is checked first (wins ties against `TakeProfit` and `MfeTrail`).
/// 2. `TakeProfit` is checked second.
/// 3. `MfeTrail` is checked third against the trail stop computed from prior
///    bars' peak `mfe_pts` (preventing same-bar false triggers on bars that
///    open near the low before rallying).
/// 4. If the trade remains open, running `mfe_pts` and `mae_pts` are updated
///    from the bar's high and low.
///
/// # Non-Overlapping Lock
///
/// When `cfg.non_overlapping` is `true`, active trades are tracked by
/// `(sig.symbol, sig.counterfactual)`: any signal with
/// `sig.ts_ms < active_exit_ts_ms` for the same `(symbol, counterfactual)`
/// stream is skipped, while live (`counterfactual: false`) and counterfactual
/// (`counterfactual: true`) streams enforce non-overlap independently and
/// distinct symbols do not block each other.
pub fn simulate_signals(
    signals: &[SignalEvent],
    bars: &[CandleBar],
    cfg: &SimConfig,
) -> Vec<SimulatedTrade> {
    if cfg.max_hold_bars == 0 || signals.is_empty() || bars.is_empty() {
        return Vec::new();
    }

    let mut sorted_bars: Vec<&CandleBar> = bars.iter().filter(|b| is_valid_bar(b)).collect();
    if sorted_bars.is_empty() {
        return Vec::new();
    }
    sorted_bars.sort_by_key(|b| b.ts_ms);

    let mut sorted_signals: Vec<&SignalEvent> = signals.iter().collect();
    sorted_signals.sort_by_key(|s| s.ts_ms);

    let cost = sanitize_nonneg(cfg.spread_pts) + sanitize_nonneg(cfg.slippage_pts);
    let trail_cfg = resolve_trail_cfg(cfg);
    let mut active_exit_by_stream: HashMap<(&str, bool), i64> = HashMap::new();
    let mut trades = Vec::new();

    for sig in sorted_signals {
        let Some(side) = Side::parse(&sig.side) else {
            continue;
        };
        if !is_valid_price(sig.price) {
            continue;
        }
        let stream_key = (sig.symbol.as_str(), sig.counterfactual);
        if cfg.non_overlapping {
            if let Some(&active_exit_ts_ms) = active_exit_by_stream.get(&stream_key) {
                if sig.ts_ms < active_exit_ts_ms {
                    continue;
                }
            }
        }

        let start_idx = sorted_bars.partition_point(|b| b.ts_ms <= sig.ts_ms);
        if start_idx >= sorted_bars.len() {
            continue;
        }

        let trade = simulate_single_trade(
            sig,
            side,
            &sorted_bars[start_idx..],
            cfg.max_hold_bars,
            cost,
            trail_cfg,
        );

        if cfg.non_overlapping {
            active_exit_by_stream.insert(stream_key, trade.exit_ts_ms);
        }
        trades.push(trade);
    }

    trades
}

fn simulate_single_trade(
    sig: &SignalEvent,
    side: Side,
    future_bars: &[&CandleBar],
    max_hold_bars: usize,
    cost: f64,
    trail_cfg: Option<(f64, f64)>,
) -> SimulatedTrade {
    let entry_px = sig.price;
    let entry_ts_ms = future_bars[0].ts_ms;
    let stop_pts = sanitize_positive_opt(sig.stop_pts);
    let target_pts = sanitize_positive_opt(sig.target_pts);
    let sl_px = stop_pts.map(|pts| side.stop_px(entry_px, pts));
    let tp_px = target_pts.map(|pts| side.target_px(entry_px, pts));

    let avail = future_bars.len();
    let window_len = avail.min(max_hold_bars);
    let window = &future_bars[..window_len];

    let mut mfe_pts = 0.0_f64;
    let mut mae_pts = 0.0_f64;
    let mut exit_info: Option<(f64, i64, SimExitReason)> = None;

    for &bar in window {
        if let (Some(stop_d), Some(sl)) = (stop_pts, sl_px) {
            if side.hits_adverse(bar, sl) {
                mae_pts = mae_pts.max(stop_d);
                exit_info = Some((sl, bar.ts_ms, SimExitReason::StopLoss));
                break;
            }
        }

        // Check armed MFE trail BEFORE TakeProfit so wide bars touching both levels
        // resolve conservatively (adverse before favorable).
        if let Some((activate, dist)) = trail_cfg {
            if mfe_pts >= activate {
                let trail = side.trail_px(entry_px, mfe_pts, dist);
                if side.hits_adverse(bar, trail) {
                    let exit_adverse = (side.sign() * (entry_px - trail)).max(0.0);
                    mae_pts = mae_pts.max(exit_adverse);
                    exit_info = Some((trail, bar.ts_ms, SimExitReason::MfeTrail));
                    break;
                }
            }
        }

        if let (Some(target_d), Some(tp)) = (target_pts, tp_px) {
            if side.hits_favorable(bar, tp) {
                mae_pts = mae_pts.max(side.adverse_excursion(bar, entry_px));
                mfe_pts = mfe_pts.max(target_d);
                exit_info = Some((tp, bar.ts_ms, SimExitReason::TakeProfit));
                break;
            }
        }

        mfe_pts = mfe_pts.max(side.favorable_excursion(bar, entry_px));
        mae_pts = mae_pts.max(side.adverse_excursion(bar, entry_px));
    }

    let (exit_px, exit_ts_ms, exit_reason) = match exit_info {
        Some(info) => info,
        None => {
            let last_bar = window[window_len - 1];
            let reason = if avail >= max_hold_bars {
                SimExitReason::HorizonTimeout
            } else {
                SimExitReason::EndOfData
            };
            (last_bar.close, last_bar.ts_ms, reason)
        }
    };

    let gross_pts = side.gross_pts(entry_px, exit_px);
    let net_pts = gross_pts - cost;

    SimulatedTrade {
        signal_id: sig.signal_id.clone(),
        family: sig.family.clone(),
        symbol: sig.symbol.clone(),
        side: side.as_str().to_string(),
        entry_ts_ms,
        exit_ts_ms,
        entry_px,
        exit_px,
        gross_pts,
        net_pts,
        mfe_pts,
        mae_pts,
        exit_reason,
        counterfactual: sig.counterfactual,
    }
}
