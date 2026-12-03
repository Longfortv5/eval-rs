//! Statistical Court for `eval-rs`: Deflated Sharpe Ratio, stationary block
//! bootstrap confidence intervals, Brier calibration, excursion quantiles, and
//! embargoed purged walk-forward validation splits.

#![deny(missing_docs)]

mod bootstrap;
mod dsr;

use eval_core::FillRecord;
use eval_sim::SimulatedTrade;
use serde::{Deserialize, Serialize};

use crate::bootstrap::stationary_block_bootstrap;
use crate::dsr::deflated_sharpe_ratio;

const DEFAULT_BOOTSTRAP_RESAMPLES: usize = 1_000;

/// Normalized trade outcome sample consumed by [`compute_scorecard`] and
/// excursion analytics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TradeSample {
    /// Realized net PnL in points.
    pub pnl_pts: f64,
    /// Maximum favorable excursion in points during the trade.
    pub mfe_pts: f64,
    /// Maximum adverse excursion in points during the trade.
    pub mae_pts: f64,
    /// Trade timestamp in Unix milliseconds used for chronological ordering.
    pub ts_ms: i64,
    /// Optional market regime label attached to the trade.
    pub regime: Option<String>,
}

impl TradeSample {
    /// Converts a closed [`FillRecord`] into a [`TradeSample`] when `pnl_pts` is `Some`.
    pub fn from_fill_record(fill: &FillRecord) -> Option<Self> {
        let pnl_pts = fill.pnl_pts?;
        Some(Self {
            pnl_pts,
            mfe_pts: 0.0,
            mae_pts: 0.0,
            ts_ms: fill.close_ts_ms.unwrap_or(fill.open_ts_ms),
            regime: None,
        })
    }
}

impl From<&SimulatedTrade> for TradeSample {
    fn from(trade: &SimulatedTrade) -> Self {
        Self {
            pnl_pts: trade.net_pts,
            mfe_pts: trade.mfe_pts,
            mae_pts: trade.mae_pts,
            ts_ms: trade.exit_ts_ms,
            regime: None,
        }
    }
}

/// Complete statistical evaluation scorecard for a set of trade samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorecardStats {
    /// Number of finite trade samples included in the scorecard.
    pub n: usize,
    /// Fraction of winning trades (`pnl_pts > 0.0`).
    pub win_rate: f64,
    /// Arithmetic mean PnL per trade in points.
    pub expectancy_pts: f64,
    /// Ratio of gross winning points to gross losing points (`0.0` if undefined).
    pub profit_factor: f64,
    /// Per-trade sample Sharpe ratio (`mean / sample_std`, `0.0` if undefined).
    pub sharpe: f64,
    /// Per-trade Sortino ratio (`mean / downside_dev`, `0.0` if undefined).
    pub sortino: f64,
    /// Points Calmar ratio (`total_pnl_pts / max_dd_pts`, `0.0` if `max_dd_pts == 0.0`).
    pub calmar: f64,
    /// Maximum peak-to-trough drawdown in points along the chronological equity path.
    pub max_dd_pts: f64,
    /// Ratio `sum(pnl_pts) / sum(mfe_pts)` when `sum(mfe_pts) > 0.0`, else `0.0`.
    pub mfe_capture_ratio: f64,
    /// Bailey & Lopez de Prado (2014) Deflated Sharpe Ratio in `[0.0, 1.0]`.
    pub dsr: f64,
    /// Stationary block bootstrap 95% confidence interval `(p2.5, p97.5)` of expectancy.
    pub bootstrap_ci_95: (f64, f64),
    /// One-sided bootstrap p-value against the null hypothesis `mean <= 0.0`.
    pub bootstrap_p_val: f64,
    /// Effective multiple-testing trial count `N >= 1` used to deflate DSR.
    pub trial_count_n: usize,
}

fn safe_div(num: f64, den: f64) -> f64 {
    if den > 0.0 && den.is_finite() && num.is_finite() {
        let val = num / den;
        if val.is_finite() {
            return val;
        }
    }
    0.0
}

/// Computes all [`ScorecardStats`] metrics for `samples`.
///
/// Non-finite `pnl_pts` samples are filtered out before evaluation, and valid
/// samples are sorted chronologically by `ts_ms` so path-dependent drawdown and
/// block-bootstrap metrics are order-independent. Empty inputs return finite
/// defaults with `bootstrap_p_val = 1.0` (fail-closed) without `NaN` or `Inf`.
pub fn compute_scorecard(
    samples: &[TradeSample],
    trial_count_n: usize,
    seed: u64,
) -> ScorecardStats {
    let clamped_trials = trial_count_n.max(1);

    let mut ordered: Vec<&TradeSample> = samples.iter().filter(|s| s.pnl_pts.is_finite()).collect();
    if ordered.is_empty() {
        return ScorecardStats {
            n: 0,
            win_rate: 0.0,
            expectancy_pts: 0.0,
            profit_factor: 0.0,
            sharpe: 0.0,
            sortino: 0.0,
            calmar: 0.0,
            max_dd_pts: 0.0,
            mfe_capture_ratio: 0.0,
            dsr: 0.0,
            bootstrap_ci_95: (0.0, 0.0),
            bootstrap_p_val: 1.0,
            trial_count_n: clamped_trials,
        };
    }

    ordered.sort_by_key(|s| s.ts_ms);

    let n = ordered.len();
    let nf = n as f64;
    let pnls: Vec<f64> = ordered.iter().map(|s| s.pnl_pts).collect();

    let mut wins: usize = 0;
    let mut total_pnl = 0.0;
    let mut gross_profit = 0.0;
    let mut gross_loss = 0.0;
    let mut total_mfe = 0.0;
    let mut equity = 0.0;
    let mut peak = 0.0;
    let mut max_dd_pts = 0.0;
    let mut downside_sq_sum = 0.0;

    for s in &ordered {
        let pnl = s.pnl_pts;
        total_pnl += pnl;
        if pnl > 0.0 {
            wins += 1;
            gross_profit += pnl;
        } else if pnl < 0.0 {
            gross_loss += -pnl;
            downside_sq_sum += pnl * pnl;
        }

        if s.mfe_pts.is_finite() && s.mfe_pts > 0.0 {
            total_mfe += s.mfe_pts;
        }

        equity += pnl;
        if equity > peak {
            peak = equity;
        }
        let dd = peak - equity;
        if dd > max_dd_pts {
            max_dd_pts = dd;
        }
    }

    let win_rate = (wins as f64) / nf;
    let expectancy_pts = total_pnl / nf;
    let profit_factor = safe_div(gross_profit, gross_loss);

    let sharpe = if n >= 2 {
        let sum_sq: f64 = pnls
            .iter()
            .map(|&x| (x - expectancy_pts) * (x - expectancy_pts))
            .sum();
        let sample_std = (sum_sq / ((n - 1) as f64)).sqrt();
        safe_div(expectancy_pts, sample_std)
    } else {
        0.0
    };

    let sortino = if n >= 2 {
        let downside_dev = (downside_sq_sum / nf).sqrt();
        safe_div(expectancy_pts, downside_dev)
    } else {
        0.0
    };

    let calmar = safe_div(total_pnl, max_dd_pts);
    let mfe_capture_ratio = safe_div(total_pnl, total_mfe);
    let dsr = deflated_sharpe_ratio(&pnls, clamped_trials);
    let (bootstrap_ci_95, bootstrap_p_val) =
        stationary_block_bootstrap(&pnls, seed, DEFAULT_BOOTSTRAP_RESAMPLES);

    ScorecardStats {
        n,
        win_rate,
        expectancy_pts,
        profit_factor,
        sharpe,
        sortino,
        calmar,
        max_dd_pts,
        mfe_capture_ratio,
        dsr,
        bootstrap_ci_95,
        bootstrap_p_val,
        trial_count_n: clamped_trials,
    }
}

/// Computes the mean Brier probability calibration score across `(prob, outcome)` pairs.
///
/// Non-finite probabilities are ignored; probabilities are clamped to `[0.0, 1.0]`.
/// Returns `0.0` when no finite predictions are present.
pub fn brier_score(preds: &[(f64, bool)]) -> f64 {
    let mut sum = 0.0;
    let mut count: usize = 0;
    for &(prob, outcome) in preds {
        if !prob.is_finite() {
            continue;
        }
        let p = prob.clamp(0.0, 1.0);
        let y = if outcome { 1.0 } else { 0.0 };
        let diff = p - y;
        sum += diff * diff;
        count += 1;
    }
    if count == 0 {
        0.0
    } else {
        sum / (count as f64)
    }
}

/// Generates strictly causal `(train_indices, test_indices)` pairs for purged walk-forward validation.
///
/// Sorts sample indices chronologically by `timestamps_ms`, partitions them into
/// `splits` contiguous test blocks, and includes in each training fold ONLY strictly
/// prior indices whose timestamp satisfies `ts < test_min_ts - embargo_ms` (zero future leakage).
/// Returns an empty `Vec` when `splits <= 1` or `timestamps_ms.len() < splits`.
pub fn purged_walk_forward_indices(
    timestamps_ms: &[i64],
    embargo_ms: i64,
    splits: usize,
) -> Vec<(Vec<usize>, Vec<usize>)> {
    let n = timestamps_ms.len();
    if splits <= 1 || n < splits {
        return Vec::new();
    }

    let embargo = embargo_ms.max(0);
    let mut sorted_indices: Vec<usize> = (0..n).collect();
    sorted_indices.sort_by_key(|&i| timestamps_ms[i]);

    let base = n / splits;
    let rem = n % splits;

    let mut folds = Vec::with_capacity(splits);
    let mut start = 0;
    for split_idx in 0..splits {
        let len = base + usize::from(split_idx < rem);
        let end = start + len;
        let test = sorted_indices[start..end].to_vec();

        let test_min_ts = timestamps_ms[test[0]];
        let purge_start = test_min_ts.saturating_sub(embargo);

        let train: Vec<usize> = sorted_indices
            .iter()
            .copied()
            .filter(|&idx| timestamps_ms[idx] < purge_start)
            .collect();

        folds.push((train, test));
        start = end;
    }

    folds
}

/// Generates bidirectional `(train_indices, test_indices)` pairs for purged K-fold cross-validation.
///
/// Sorts sample indices chronologically by `timestamps_ms`, partitions them into
/// `splits` contiguous test blocks, and removes from each training fold any index
/// whose timestamp falls inside `[test_min_ts - embargo_ms, test_max_ts + embargo_ms]`.
/// Returns an empty `Vec` when `splits <= 1` or `timestamps_ms.len() < splits`.
pub fn purged_kfold_indices(
    timestamps_ms: &[i64],
    embargo_ms: i64,
    splits: usize,
) -> Vec<(Vec<usize>, Vec<usize>)> {
    let n = timestamps_ms.len();
    if splits <= 1 || n < splits {
        return Vec::new();
    }

    let embargo = embargo_ms.max(0);
    let mut sorted_indices: Vec<usize> = (0..n).collect();
    sorted_indices.sort_by_key(|&i| timestamps_ms[i]);

    let base = n / splits;
    let rem = n % splits;

    let mut folds = Vec::with_capacity(splits);
    let mut start = 0;
    for split_idx in 0..splits {
        let len = base + usize::from(split_idx < rem);
        let end = start + len;
        let test = sorted_indices[start..end].to_vec();

        let test_min_ts = timestamps_ms[test[0]];
        let test_max_ts = timestamps_ms[test[test.len() - 1]];
        let purge_start = test_min_ts.saturating_sub(embargo);
        let purge_end = test_max_ts.saturating_add(embargo);

        let train: Vec<usize> = sorted_indices
            .iter()
            .copied()
            .filter(|&idx| {
                let ts = timestamps_ms[idx];
                ts < purge_start || ts > purge_end
            })
            .collect();

        folds.push((train, test));
        start = end;
    }

    folds
}

/// Computes a linearly interpolated quantile on a pre-sorted slice.
///
/// Clamps `q` to `[0.0, 1.0]` and returns `0.0` when `sorted` is empty or `q` is non-finite.
pub fn quantile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() || !q.is_finite() {
        return 0.0;
    }
    let q = q.clamp(0.0, 1.0);
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = q * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - (lo as f64);
        sorted[lo] + frac * (sorted[hi] - sorted[lo])
    }
}

/// Computes `(mfe_quantile, mae_quantile)` at quantile `q` across finite sample excursions.
pub fn mfe_mae_quantiles(samples: &[TradeSample], q: f64) -> (f64, f64) {
    let mut mfes: Vec<f64> = samples
        .iter()
        .map(|s| s.mfe_pts)
        .filter(|v| v.is_finite())
        .collect();
    let mut maes: Vec<f64> = samples
        .iter()
        .map(|s| s.mae_pts)
        .filter(|v| v.is_finite())
        .collect();

    mfes.sort_by(f64::total_cmp);
    maes.sort_by(f64::total_cmp);

    (quantile(&mfes, q), quantile(&maes, q))
}
