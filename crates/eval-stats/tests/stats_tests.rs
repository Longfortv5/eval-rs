use std::collections::HashSet;

use eval_core::FillRecord;
use eval_sim::{SimExitReason, SimulatedTrade};
use eval_stats::{
    brier_score, compute_scorecard, mfe_mae_quantiles, purged_kfold_indices,
    purged_walk_forward_indices, quantile, ScorecardStats, TradeSample,
};

fn sample(ts_ms: i64, pnl_pts: f64, mfe_pts: f64, mae_pts: f64) -> TradeSample {
    TradeSample {
        pnl_pts,
        mfe_pts,
        mae_pts,
        ts_ms,
        regime: None,
    }
}

fn assert_all_finite(s: &ScorecardStats) {
    assert!(
        s.win_rate.is_finite(),
        "win_rate not finite: {}",
        s.win_rate
    );
    assert!(
        s.expectancy_pts.is_finite(),
        "expectancy_pts not finite: {}",
        s.expectancy_pts
    );
    assert!(
        s.profit_factor.is_finite(),
        "profit_factor not finite: {}",
        s.profit_factor
    );
    assert!(s.sharpe.is_finite(), "sharpe not finite: {}", s.sharpe);
    assert!(s.sortino.is_finite(), "sortino not finite: {}", s.sortino);
    assert!(s.calmar.is_finite(), "calmar not finite: {}", s.calmar);
    assert!(
        s.max_dd_pts.is_finite(),
        "max_dd_pts not finite: {}",
        s.max_dd_pts
    );
    assert!(
        s.mfe_capture_ratio.is_finite(),
        "mfe_capture_ratio not finite: {}",
        s.mfe_capture_ratio
    );
    assert!(s.dsr.is_finite(), "dsr not finite: {}", s.dsr);
    assert!(
        s.bootstrap_ci_95.0.is_finite() && s.bootstrap_ci_95.1.is_finite(),
        "bootstrap_ci_95 not finite: {:?}",
        s.bootstrap_ci_95
    );
    assert!(
        s.bootstrap_p_val.is_finite(),
        "bootstrap_p_val not finite: {}",
        s.bootstrap_p_val
    );
}

#[test]
fn test_dsr_penalizes_multiple_trials_and_bootstrap_ci_brackets_mean() {
    // 40 deterministic trades with positive expectancy and realistic variance.
    let pnls = [
        18.0, -7.0, 22.0, 12.0, -9.0, 15.0, 25.0, -5.0, 14.0, 19.0, -11.0, 16.0, 21.0, -6.0, 13.0,
        24.0, -8.0, 17.0, 11.0, -4.0, 20.0, -10.0, 15.0, 23.0, -7.0, 18.0, 14.0, -6.0, 22.0, 16.0,
        -9.0, 19.0, 12.0, -5.0, 21.0, 17.0, -8.0, 13.0, 24.0, -6.0,
    ];
    let samples: Vec<TradeSample> = pnls
        .iter()
        .enumerate()
        .map(|(i, &pnl)| {
            sample(
                1_700_000_000_000 + (i as i64) * 60_000,
                pnl,
                pnl.max(0.0) + 5.0,
                (-pnl).max(0.0) + 3.0,
            )
        })
        .collect();

    let s1 = compute_scorecard(&samples, 1, 42);
    let s50 = compute_scorecard(&samples, 50, 42);
    let s0 = compute_scorecard(&samples, 0, 42);

    assert_all_finite(&s1);
    assert_all_finite(&s50);
    assert_all_finite(&s0);

    assert_eq!(s1.n, samples.len());
    assert_eq!(s1.trial_count_n, 1);
    assert_eq!(s50.trial_count_n, 50);
    assert_eq!(s0.trial_count_n, 1);
    assert!((s0.dsr - s1.dsr).abs() < 1e-12);

    assert!(
        s1.dsr > s50.dsr,
        "expected s1.dsr ({}) > s50.dsr ({})",
        s1.dsr,
        s50.dsr
    );
    assert!((0.0..=1.0).contains(&s1.dsr));
    assert!((0.0..=1.0).contains(&s50.dsr));

    assert!(
        s1.bootstrap_ci_95.0 <= s1.expectancy_pts && s1.expectancy_pts <= s1.bootstrap_ci_95.1,
        "CI {:?} must bracket mean {}",
        s1.bootstrap_ci_95,
        s1.expectancy_pts
    );
    assert!(
        s1.bootstrap_p_val > 0.0 && s1.bootstrap_p_val < 0.05,
        "expected p_val in (0.0, 0.05), got {}",
        s1.bootstrap_p_val
    );

    // Deterministic repeatability for the same seed.
    let s1_repeat = compute_scorecard(&samples, 1, 42);
    assert_eq!(s1, s1_repeat);

    assert!((brier_score(&[(0.8, true), (0.2, false)]) - 0.04).abs() < 1e-12);
}

#[test]
fn test_empty_zero_variance_and_non_finite_samples_return_finite_values() {
    let empty = compute_scorecard(&[], 10, 7);
    assert_all_finite(&empty);
    assert_eq!(empty.n, 0);
    assert_eq!(empty.win_rate, 0.0);
    assert_eq!(empty.expectancy_pts, 0.0);
    assert_eq!(empty.profit_factor, 0.0);
    assert_eq!(empty.sharpe, 0.0);
    assert_eq!(empty.sortino, 0.0);
    assert_eq!(empty.calmar, 0.0);
    assert_eq!(empty.max_dd_pts, 0.0);
    assert_eq!(empty.mfe_capture_ratio, 0.0);
    assert_eq!(empty.dsr, 0.0);
    assert_eq!(empty.bootstrap_ci_95, (0.0, 0.0));
    assert_eq!(empty.bootstrap_p_val, 1.0);
    assert_eq!(empty.trial_count_n, 10);

    // All non-finite samples reduce to empty and must also fail-closed with bootstrap_p_val = 1.0.
    let all_nan = compute_scorecard(
        &[
            sample(1_000, f64::NAN, 1.0, 1.0),
            sample(2_000, f64::INFINITY, 1.0, 1.0),
        ],
        5,
        7,
    );
    assert_eq!(all_nan.n, 0);
    assert_eq!(all_nan.bootstrap_p_val, 1.0);

    let single = compute_scorecard(&[sample(1_000, 12.0, 15.0, 2.0)], 5, 7);
    assert_all_finite(&single);
    assert_eq!(single.n, 1);
    assert_eq!(single.dsr, 0.0);
    assert_eq!(single.sharpe, 0.0);
    assert_eq!(single.bootstrap_p_val, 1.0);

    // n = 2 positive trades must never report p_val == 0.0.
    let pair = compute_scorecard(
        &[sample(1_000, 1.0, 2.0, 0.5), sample(2_000, 2.0, 3.0, 0.5)],
        1,
        7,
    );
    assert_all_finite(&pair);
    assert_eq!(pair.n, 2);
    assert!(
        pair.bootstrap_p_val > 0.0 && pair.bootstrap_p_val <= 1.0,
        "n=2 bootstrap_p_val must be strictly positive, got {}",
        pair.bootstrap_p_val
    );

    let const_pos = vec![
        sample(1_000, 10.0, 12.0, 1.0),
        sample(2_000, 10.0, 12.0, 1.0),
        sample(3_000, 10.0, 12.0, 1.0),
        sample(4_000, 10.0, 12.0, 1.0),
    ];
    let s_const = compute_scorecard(&const_pos, 5, 7);
    assert_all_finite(&s_const);
    assert_eq!(s_const.n, 4);
    assert!((s_const.expectancy_pts - 10.0).abs() < 1e-12);
    assert_eq!(s_const.sharpe, 0.0);
    assert_eq!(s_const.dsr, 0.0);
    assert_eq!(s_const.bootstrap_p_val, 1.0);
    assert!((s_const.bootstrap_ci_95.0 - 10.0).abs() < 1e-12);
    assert!((s_const.bootstrap_ci_95.1 - 10.0).abs() < 1e-12);

    let const_zero = vec![
        sample(1_000, 0.0, 0.0, 0.0),
        sample(2_000, 0.0, 0.0, 0.0),
        sample(3_000, 0.0, 0.0, 0.0),
    ];
    let s_zero = compute_scorecard(&const_zero, 0, 7);
    assert_all_finite(&s_zero);
    assert_eq!(s_zero.dsr, 0.0);

    let mixed_nan = vec![
        sample(1_000, f64::NAN, 10.0, 1.0),
        sample(2_000, 10.0, 20.0, 2.0),
        sample(3_000, f64::INFINITY, 10.0, 1.0),
        sample(4_000, -5.0, 5.0, 6.0),
    ];
    let s_mixed = compute_scorecard(&mixed_nan, 2, 7);
    assert_all_finite(&s_mixed);
    assert_eq!(s_mixed.n, 2);
    assert!((s_mixed.expectancy_pts - 2.5).abs() < 1e-12);
    assert!((s_mixed.profit_factor - 2.0).abs() < 1e-12);
    assert!((s_mixed.max_dd_pts - 5.0).abs() < 1e-12);

    assert_eq!(brier_score(&[]), 0.0);
    assert_eq!(brier_score(&[(f64::NAN, true)]), 0.0);
}

#[test]
fn test_out_of_order_samples_sorted_chronologically_for_drawdown_and_ratios() {
    let chronological = vec![
        sample(100, 20.0, 22.0, 1.0),
        sample(200, -15.0, 3.0, 16.0),
        sample(300, -10.0, 2.0, 11.0),
        sample(400, 30.0, 32.0, 2.0),
    ];
    let scrambled = vec![
        chronological[2].clone(),
        chronological[0].clone(),
        chronological[3].clone(),
        chronological[1].clone(),
    ];

    let a = compute_scorecard(&chronological, 3, 99);
    let b = compute_scorecard(&scrambled, 3, 99);

    assert_eq!(a, b);
    // Equity path: 0 -> 20 (peak 20) -> 5 (dd 15) -> -5 (dd 25) -> 25 (dd 0) => max_dd = 25.0
    assert!((a.max_dd_pts - 25.0).abs() < 1e-12);
    // Total PnL = 25.0 => calmar = 25.0 / 25.0 = 1.0
    assert!((a.calmar - 1.0).abs() < 1e-12);
}

#[test]
fn test_purged_walk_forward_indices_is_strictly_causal_with_zero_future_leakage() {
    assert!(purged_walk_forward_indices(&[100, 200, 300], 50, 0).is_empty());
    assert!(purged_walk_forward_indices(&[100, 200, 300], 50, 1).is_empty());
    assert!(purged_walk_forward_indices(&[100, 200], 50, 3).is_empty());

    // Out-of-order timestamps every 1000ms from 0..20_000.
    let mut ts: Vec<i64> = (0..20).map(|i| i * 1_000).collect();
    ts.reverse();
    let embargo_ms = 2_500;
    let splits = 4;

    let folds = purged_walk_forward_indices(&ts, embargo_ms, splits);
    assert_eq!(folds.len(), splits);

    let mut seen_test = HashSet::new();
    for (fold_idx, (train, test)) in folds.iter().enumerate() {
        assert!(!test.is_empty());
        let test_min = test.iter().map(|&i| ts[i]).min().unwrap();
        let test_set: HashSet<usize> = test.iter().copied().collect();

        for &idx in test {
            assert!(seen_test.insert(idx), "duplicate test index {}", idx);
        }

        if fold_idx == 0 {
            assert!(
                train.is_empty(),
                "earliest causal walk-forward fold must have zero training rows"
            );
        } else {
            assert!(
                !train.is_empty(),
                "later causal walk-forward fold {fold_idx} must have strictly prior training rows"
            );
        }

        for &idx in train {
            assert!(!test_set.contains(&idx));
            let t = ts[idx];
            assert!(
                t < test_min - embargo_ms,
                "future or embargo leakage in fold {fold_idx}: train idx {idx} (ts={t}) >= purge_start {}",
                test_min - embargo_ms
            );
        }
    }
    assert_eq!(seen_test.len(), ts.len());

    // Interior walk-forward fold must contain ONLY strictly prior indices (< test_min - embargo),
    // never any future index (> test_max + embargo).
    let (train_mid, test_mid) = &folds[1];
    let mid_min = test_mid.iter().map(|&i| ts[i]).min().unwrap();
    for (idx, &t) in ts.iter().enumerate() {
        let should_keep = t < mid_min - embargo_ms;
        assert_eq!(train_mid.contains(&idx), should_keep);
    }
}

#[test]
fn test_purged_kfold_indices_enforces_bidirectional_embargo() {
    assert!(purged_kfold_indices(&[100, 200, 300], 50, 0).is_empty());
    assert!(purged_kfold_indices(&[100, 200, 300], 50, 1).is_empty());
    assert!(purged_kfold_indices(&[100, 200], 50, 3).is_empty());

    let mut ts: Vec<i64> = (0..20).map(|i| i * 1_000).collect();
    ts.reverse();
    let embargo_ms = 2_500;
    let folds = purged_kfold_indices(&ts, embargo_ms, 4);
    assert_eq!(folds.len(), 4);

    let (train_mid, test_mid) = &folds[1];
    let mid_min = test_mid.iter().map(|&i| ts[i]).min().unwrap();
    let mid_max = test_mid.iter().map(|&i| ts[i]).max().unwrap();
    for (idx, &t) in ts.iter().enumerate() {
        let should_keep = t < mid_min - embargo_ms || t > mid_max + embargo_ms;
        assert_eq!(train_mid.contains(&idx), should_keep);
    }
}

#[test]
fn test_trade_sample_conversions_mfe_capture_and_quantiles() {
    let sim = SimulatedTrade {
        signal_id: "sig-1".to_string(),
        family: "WPRDIV".to_string(),
        symbol: "NQ".to_string(),
        side: "LONG".to_string(),
        entry_ts_ms: 1_000,
        exit_ts_ms: 2_000,
        entry_px: 20_000.0,
        exit_px: 20_030.0,
        gross_pts: 30.0,
        net_pts: 28.0,
        mfe_pts: 40.0,
        mae_pts: 5.0,
        exit_reason: SimExitReason::MfeTrail,
        counterfactual: false,
    };
    let from_sim = TradeSample::from(&sim);
    assert_eq!(from_sim.pnl_pts, 28.0);
    assert_eq!(from_sim.mfe_pts, 40.0);
    assert_eq!(from_sim.mae_pts, 5.0);
    assert_eq!(from_sim.ts_ms, 2_000);
    assert_eq!(from_sim.regime, None);

    let open_fill = FillRecord {
        deal_id: "d-open".to_string(),
        family: "WPRDIV".to_string(),
        symbol: "NQ".to_string(),
        side: "LONG".to_string(),
        entry_px: 20_000.0,
        exit_px: None,
        pnl_pts: None,
        size: 1.0,
        open_ts_ms: 1_500,
        close_ts_ms: None,
        is_manual: false,
    };
    assert!(TradeSample::from_fill_record(&open_fill).is_none());

    let closed_fill = FillRecord {
        deal_id: "d-closed".to_string(),
        family: "WPRDIV".to_string(),
        symbol: "NQ".to_string(),
        side: "LONG".to_string(),
        entry_px: 20_000.0,
        exit_px: Some(20_015.0),
        pnl_pts: Some(15.0),
        size: 1.0,
        open_ts_ms: 1_500,
        close_ts_ms: Some(2_500),
        is_manual: false,
    };
    let from_fill = TradeSample::from_fill_record(&closed_fill).expect("closed fill converts");
    assert_eq!(from_fill.pnl_pts, 15.0);
    assert_eq!(from_fill.ts_ms, 2_500);

    let sc = compute_scorecard(&[from_sim.clone(), sample(3_000, -8.0, 10.0, 9.0)], 1, 1);
    // sum(pnl) = 20.0, sum(mfe) = 50.0 => mfe_capture_ratio = 0.4
    assert!((sc.mfe_capture_ratio - 0.4).abs() < 1e-12);

    assert_eq!(quantile(&[], 0.5), 0.0);
    assert!((quantile(&[10.0, 20.0, 30.0, 40.0], 0.5) - 25.0).abs() < 1e-12);
    let (mfe_q, mae_q) = mfe_mae_quantiles(&[from_sim, sample(3_000, -8.0, 10.0, 9.0)], 0.5);
    assert!((mfe_q - 25.0).abs() < 1e-12);
    assert!((mae_q - 7.0).abs() < 1e-12);
}
