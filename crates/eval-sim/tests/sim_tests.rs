use eval_core::{CandleBar, SignalEvent};
use eval_sim::{simulate_signals, SimConfig, SimExitReason};
use serde_json::json;

fn make_signal(
    signal_id: &str,
    symbol: &str,
    side: &str,
    price: f64,
    stop_pts: Option<f64>,
    target_pts: Option<f64>,
    ts_ms: i64,
) -> SignalEvent {
    SignalEvent {
        signal_id: signal_id.to_string(),
        family: "WPRDIV".to_string(),
        tf: "5m".to_string(),
        symbol: symbol.to_string(),
        side: side.to_string(),
        price,
        stop_pts,
        target_pts,
        ts_ms,
        counterfactual: false,
        gate_reason: None,
        meta: json!({}),
    }
}

fn make_counterfactual(mut sig: SignalEvent) -> SignalEvent {
    sig.counterfactual = true;
    sig.gate_reason = Some("regime_compressed".to_string());
    sig
}

fn make_bar(ts_ms: i64, open: f64, high: f64, low: f64, close: f64) -> CandleBar {
    CandleBar {
        ts_ms,
        open,
        high,
        low,
        close,
        volume: 100.0,
    }
}

#[test]
fn test_sim_stop_before_target_tie_and_non_overlapping_lock() {
    let cfg = SimConfig {
        spread_pts: 0.25,
        slippage_pts: 0.50,
        max_hold_bars: 10,
        non_overlapping: true,
        mfe_trail_activate_pts: None,
        mfe_trail_dist_pts: None,
    };
    let cost = cfg.spread_pts + cfg.slippage_pts;

    let signals = vec![
        // Signal 1: LONG entry 100.0, SL 90.0 (-10), TP 110.0 (+10) at ts=1000.
        make_signal("sig-1", "NQ", "LONG", 100.0, Some(10.0), Some(10.0), 1000),
        // Signal 2: Same symbol NQ arriving while Signal 1 is open (1500 < 2000) -> skipped.
        make_signal("sig-2", "NQ", "LONG", 102.0, Some(5.0), Some(10.0), 1500),
        // Signal 3: Different symbol DAX arriving concurrently at 1500 -> MUST be simulated.
        make_signal("sig-3", "DAX", "LONG", 100.0, Some(10.0), Some(10.0), 1500),
        // Signal 4: Same symbol NQ arriving at exit timestamp (2000 == 2000) -> allowed.
        make_signal("sig-4", "NQ", "LONG", 105.0, Some(10.0), Some(5.0), 2000),
    ];

    let bars = vec![
        // Signal bar itself (ts=1000) must be ignored for Signal 1.
        make_bar(1000, 100.0, 120.0, 80.0, 100.0),
        // Bar 1 after sig-1 & sig-3 (ts=2000): hits BOTH SL 90.0 and TP 110.0!
        make_bar(2000, 100.0, 112.0, 89.0, 105.0),
        // Bar 2 (ts=3000): hits sig-4 TP at 110.0 (+5.0) without hitting SL 95.0.
        make_bar(3000, 105.0, 111.0, 99.0, 110.0),
    ];

    let trades = simulate_signals(&signals, &bars, &cfg);
    assert_eq!(trades.len(), 3);

    // sig-1: StopLoss wins tie over TakeProfit.
    assert_eq!(trades[0].signal_id, "sig-1");
    assert_eq!(trades[0].symbol, "NQ");
    assert_eq!(trades[0].exit_reason, SimExitReason::StopLoss);
    assert_eq!(trades[0].exit_px, 90.0);
    assert_eq!(trades[0].exit_ts_ms, 2000);
    assert!((trades[0].gross_pts - (-10.0)).abs() < 1e-9);
    assert!((trades[0].net_pts - (-10.0 - cost)).abs() < 1e-9);

    // sig-2 was skipped; sig-3 (DAX) ran concurrently and also stopped out on bar ts=2000.
    assert_eq!(trades[1].signal_id, "sig-3");
    assert_eq!(trades[1].symbol, "DAX");
    assert_eq!(trades[1].exit_reason, SimExitReason::StopLoss);
    assert!((trades[1].gross_pts - (-10.0)).abs() < 1e-9);

    // sig-4 entered after sig-1 exited and took profit on bar ts=3000.
    assert_eq!(trades[2].signal_id, "sig-4");
    assert_eq!(trades[2].symbol, "NQ");
    assert_eq!(trades[2].exit_reason, SimExitReason::TakeProfit);
    assert!((trades[2].gross_pts - 5.0).abs() < 1e-9);
    assert!((trades[2].net_pts - (5.0 - cost)).abs() < 1e-9);
}

#[test]
fn test_sim_mfe_trail_and_horizon_excursions() {
    let cfg = SimConfig {
        spread_pts: 0.5,
        slippage_pts: 0.5,
        max_hold_bars: 3,
        non_overlapping: true,
        mfe_trail_activate_pts: Some(32.0),
        mfe_trail_dist_pts: Some(34.0),
    };
    let cost = cfg.spread_pts + cfg.slippage_pts;

    // Part A: LONG rallies +40pts activating 32/34 MFE trail (-> stop at entry+6 = 106.0),
    // then pulls back 34pts to 106.0 -> closes MfeTrail with gross_pts = 6.0, mfe_pts = 40.0.
    let trail_signal = vec![make_signal(
        "trail-long",
        "NQ",
        "LONG",
        100.0,
        Some(50.0),
        Some(80.0),
        1000,
    )];
    let trail_bars = vec![
        make_bar(1000, 99.0, 100.5, 98.5, 100.0),
        // Bar 1: rallies +40pts (high=140.0). Low=100.0 must NOT false-trigger trail on same bar.
        make_bar(2000, 100.0, 140.0, 100.0, 138.0),
        // Bar 2: pulls back 34pts from 140.0 peak to 106.0 (entry + 6).
        make_bar(3000, 138.0, 139.0, 106.0, 108.0),
    ];

    let trail_trades = simulate_signals(&trail_signal, &trail_bars, &cfg);
    assert_eq!(trail_trades.len(), 1);
    let t = &trail_trades[0];
    assert_eq!(t.exit_reason, SimExitReason::MfeTrail);
    assert_eq!(t.exit_px, 106.0);
    assert_eq!(t.exit_ts_ms, 3000);
    assert!((t.gross_pts - 6.0).abs() < 1e-9);
    assert!((t.net_pts - (6.0 - cost)).abs() < 1e-9);
    assert!((t.mfe_pts - 40.0).abs() < 1e-9);
    assert!((t.mae_pts - 0.0).abs() < 1e-9);

    // Part B: StopLoss still wins tie against an armed MfeTrail on the same bar.
    let tie_signal = vec![make_signal(
        "sl-beats-trail",
        "NQ",
        "LONG",
        100.0,
        Some(10.0),
        Some(80.0),
        1000,
    )];
    let tie_bars = vec![
        make_bar(2000, 100.0, 135.0, 95.0, 130.0), // arms trail: 100 + (35-34) = 101.0
        make_bar(3000, 130.0, 130.0, 88.0, 89.0),  // hits both MfeTrail (101) and SL (90)
    ];
    let tie_trades = simulate_signals(&tie_signal, &tie_bars, &cfg);
    assert_eq!(tie_trades.len(), 1);
    assert_eq!(tie_trades[0].exit_reason, SimExitReason::StopLoss);
    assert_eq!(tie_trades[0].exit_px, 90.0);

    // Part C: HorizonTimeout across max_hold_bars=3 records full MFE and MAE excursions.
    let horizon_signal = vec![make_signal(
        "horizon-long",
        "NQ",
        "LONG",
        100.0,
        Some(20.0),
        Some(50.0),
        1000,
    )];
    let horizon_bars = vec![
        make_bar(2000, 100.0, 118.0, 98.0, 112.0), // mfe=18, mae=2
        make_bar(3000, 112.0, 114.0, 91.0, 95.0),  // mfe=18, mae=9
        make_bar(4000, 95.0, 105.0, 94.0, 103.0),  // 3rd bar close = 103.0 -> HorizonTimeout
        make_bar(5000, 103.0, 160.0, 70.0, 150.0), // beyond max_hold_bars, ignored
    ];

    let horizon_trades = simulate_signals(&horizon_signal, &horizon_bars, &cfg);
    assert_eq!(horizon_trades.len(), 1);
    let h = &horizon_trades[0];
    assert_eq!(h.exit_reason, SimExitReason::HorizonTimeout);
    assert_eq!(h.exit_px, 103.0);
    assert_eq!(h.exit_ts_ms, 4000);
    assert!((h.gross_pts - 3.0).abs() < 1e-9);
    assert!((h.net_pts - (3.0 - cost)).abs() < 1e-9);
    assert!((h.mfe_pts - 18.0).abs() < 1e-9);
    assert!((h.mae_pts - 9.0).abs() < 1e-9);
}

#[test]
fn test_sim_short_side_stop_target_and_mfe_trail() {
    let cfg = SimConfig {
        spread_pts: 0.2,
        slippage_pts: 0.3,
        max_hold_bars: 5,
        non_overlapping: false,
        mfe_trail_activate_pts: Some(20.0),
        mfe_trail_dist_pts: Some(10.0),
    };

    // 1. SHORT SL before TP tie (entry 200, SL=210, TP=190).
    let sig_sl = make_signal(
        "short-sl",
        "NQ",
        "SHORT",
        200.0,
        Some(10.0),
        Some(10.0),
        1000,
    );
    // 2. Case-insensitive "sell" TakeProfit (entry 200, SL=215, TP=185).
    let sig_tp = make_signal(
        "short-tp",
        "NQ",
        "sell",
        200.0,
        Some(15.0),
        Some(15.0),
        3000,
    );
    // 3. SHORT MFE trail: drops -25pts (to 175, mfe=25 >= 20 -> trail stop = 200 - (25-10) = 185),
    //    then bounces to 185 -> MfeTrail with gross_pts = +15.0.
    let sig_trail = make_signal(
        "short-trail",
        "NQ",
        "short",
        200.0,
        Some(30.0),
        Some(40.0),
        5000,
    );

    let bars = vec![
        make_bar(2000, 200.0, 212.0, 188.0, 195.0), // hits both SL 210 and TP 190 -> StopLoss
        make_bar(4000, 200.0, 204.0, 184.0, 186.0), // hits TP 185 without SL 215 -> TakeProfit
        make_bar(6000, 200.0, 202.0, 175.0, 178.0), // mfe=25, trail_px=185
        make_bar(7000, 178.0, 186.0, 177.0, 184.0), // bounces to 185 -> MfeTrail
    ];

    let trades = simulate_signals(&[sig_sl, sig_tp, sig_trail], &bars, &cfg);
    assert_eq!(trades.len(), 3);

    assert_eq!(trades[0].signal_id, "short-sl");
    assert_eq!(trades[0].exit_reason, SimExitReason::StopLoss);
    assert_eq!(trades[0].exit_px, 210.0);
    assert!((trades[0].gross_pts - (-10.0)).abs() < 1e-9);
    assert!((trades[0].net_pts - (-10.5)).abs() < 1e-9);

    assert_eq!(trades[1].signal_id, "short-tp");
    assert_eq!(trades[1].side, "SHORT");
    assert_eq!(trades[1].exit_reason, SimExitReason::TakeProfit);
    assert_eq!(trades[1].exit_px, 185.0);
    assert!((trades[1].gross_pts - 15.0).abs() < 1e-9);

    assert_eq!(trades[2].signal_id, "short-trail");
    assert_eq!(trades[2].exit_reason, SimExitReason::MfeTrail);
    assert_eq!(trades[2].exit_px, 185.0);
    assert!((trades[2].gross_pts - 15.0).abs() < 1e-9);
    assert!((trades[2].mfe_pts - 25.0).abs() < 1e-9);
}

#[test]
fn test_sim_non_overlapping_false_allows_concurrent_same_symbol() {
    let cfg = SimConfig {
        spread_pts: 0.0,
        slippage_pts: 0.0,
        max_hold_bars: 2,
        non_overlapping: false,
        mfe_trail_activate_pts: None,
        mfe_trail_dist_pts: None,
    };

    let signals = vec![
        make_signal("s1", "NQ", "buy", 100.0, Some(20.0), Some(20.0), 1000),
        make_counterfactual(make_signal(
            "s2",
            "NQ",
            "LONG",
            101.0,
            Some(20.0),
            Some(20.0),
            2000,
        )),
    ];
    let bars = vec![
        make_bar(2000, 100.0, 103.0, 99.0, 101.0),
        make_bar(3000, 101.0, 104.0, 98.0, 102.0),
        make_bar(4000, 102.0, 105.0, 100.0, 104.0),
    ];

    let trades = simulate_signals(&signals, &bars, &cfg);
    assert_eq!(trades.len(), 2);
    assert_eq!(trades[0].signal_id, "s1");
    assert_eq!(trades[0].exit_reason, SimExitReason::HorizonTimeout);
    assert_eq!(trades[0].exit_ts_ms, 3000);
    assert!(!trades[0].counterfactual);

    assert_eq!(trades[1].signal_id, "s2");
    assert_eq!(trades[1].side, "LONG");
    assert_eq!(trades[1].exit_reason, SimExitReason::HorizonTimeout);
    assert_eq!(trades[1].exit_ts_ms, 4000);
    assert!(trades[1].counterfactual);
}

#[test]
fn test_sim_end_of_data_counterfactual_sorting_and_invalid_filtering() {
    let cfg = SimConfig {
        spread_pts: 0.0,
        slippage_pts: 0.0,
        max_hold_bars: 5,
        non_overlapping: true,
        mfe_trail_activate_pts: None,
        mfe_trail_dist_pts: None,
    };

    // Intentionally unsorted signals + invalid sides/prices + signal after last bar.
    let signals = vec![
        make_signal("after-bars", "NQ", "LONG", 100.0, None, None, 5000),
        make_signal("bad-side", "NQ", "HOLD", 100.0, None, None, 1000),
        make_signal("bad-nan", "NQ", "LONG", f64::NAN, None, None, 1000),
        make_signal("bad-zero", "NQ", "LONG", 0.0, None, None, 1000),
        make_signal("bad-neg", "NQ", "SHORT", -10.0, None, None, 1000),
        make_counterfactual(make_signal(
            "valid-eod",
            "NQ",
            "Buy",
            100.0,
            Some(50.0),
            Some(50.0),
            1000,
        )),
    ];

    // Intentionally unsorted bars; fewer than max_hold_bars=5 bars follow ts=1000.
    let bars = vec![
        make_bar(3000, 102.0, 108.0, 99.0, 106.0),
        make_bar(2000, 100.0, 104.0, 97.0, 102.0),
    ];

    let trades = simulate_signals(&signals, &bars, &cfg);
    assert_eq!(trades.len(), 1);
    let t = &trades[0];
    assert_eq!(t.signal_id, "valid-eod");
    assert_eq!(t.side, "LONG");
    assert!(t.counterfactual);
    assert_eq!(t.exit_reason, SimExitReason::EndOfData);
    assert_eq!(t.exit_ts_ms, 3000);
    assert_eq!(t.exit_px, 106.0);
    assert!((t.gross_pts - 6.0).abs() < 1e-9);
    assert!((t.mfe_pts - 8.0).abs() < 1e-9);
    assert!((t.mae_pts - 3.0).abs() < 1e-9);
}

#[test]
fn test_sim_counterfactual_does_not_block_live_and_filters_inverted_bars() {
    let cfg = SimConfig {
        spread_pts: 0.0,
        slippage_pts: 0.0,
        max_hold_bars: 10,
        non_overlapping: true,
        mfe_trail_activate_pts: None,
        mfe_trail_dist_pts: None,
    };

    let signals = vec![
        // Counterfactual signal opens at ts=1000 and stays open until exit at ts=4000.
        make_counterfactual(make_signal(
            "cf-1",
            "NQ",
            "LONG",
            100.0,
            Some(10.0),
            Some(15.0),
            1000,
        )),
        // Live signal on the SAME symbol at ts=2000 must NOT be blocked by cf-1.
        make_signal("live-1", "NQ", "LONG", 102.0, Some(10.0), Some(8.0), 2000),
        // Second counterfactual signal at ts=2500 (< 4000) IS blocked by cf-1.
        make_counterfactual(make_signal(
            "cf-2-blocked",
            "NQ",
            "LONG",
            103.0,
            Some(10.0),
            Some(10.0),
            2500,
        )),
        // Second live signal at ts=2500 (< 4000) IS blocked by live-1.
        make_signal(
            "live-2-blocked",
            "NQ",
            "LONG",
            103.0,
            Some(10.0),
            Some(10.0),
            2500,
        ),
    ];

    let bars = vec![
        make_bar(2000, 100.0, 105.0, 99.0, 102.0),
        // Inverted bar (high < low) at ts=2500 must be filtered out completely.
        make_bar(2500, 100.0, 80.0, 150.0, 100.0),
        make_bar(3000, 102.0, 106.0, 98.0, 104.0),
        // Bar at ts=4000 hits both cf-1 TP (115.0) and live-1 TP (110.0).
        make_bar(4000, 104.0, 116.0, 101.0, 115.0),
    ];

    let trades = simulate_signals(&signals, &bars, &cfg);
    assert_eq!(trades.len(), 2);

    assert_eq!(trades[0].signal_id, "cf-1");
    assert!(trades[0].counterfactual);
    assert_eq!(trades[0].exit_reason, SimExitReason::TakeProfit);
    assert_eq!(trades[0].exit_ts_ms, 4000);
    assert!((trades[0].gross_pts - 15.0).abs() < 1e-9);
    assert!((trades[0].mae_pts - 2.0).abs() < 1e-9);

    assert_eq!(trades[1].signal_id, "live-1");
    assert!(!trades[1].counterfactual);
    assert_eq!(trades[1].exit_reason, SimExitReason::TakeProfit);
    assert_eq!(trades[1].exit_ts_ms, 4000);
    assert!((trades[1].gross_pts - 8.0).abs() < 1e-9);
    assert!((trades[1].mae_pts - 4.0).abs() < 1e-9);
}

#[test]
fn test_sim_wide_bar_touching_armed_mfe_trail_and_take_profit_exits_at_mfe_trail() {
    let cfg = SimConfig {
        spread_pts: 0.25,
        slippage_pts: 0.25,
        max_hold_bars: 5,
        non_overlapping: false,
        mfe_trail_activate_pts: Some(20.0),
        mfe_trail_dist_pts: Some(10.0),
    };
    let cost = cfg.spread_pts + cfg.slippage_pts;

    // LONG entry 100, SL=70 (-30), TP=135 (+35).
    // Bar 1 rallies to 125 (mfe=25 >= 20 -> armed trail_px = 100 + (25-10) = 115.0).
    // Bar 2 is a wide bar [low=110.0, high=140.0] touching BOTH armed MfeTrail (115.0) and TP (135.0)
    // without touching SL (70.0) -> conservative adverse-first rule MUST exit at MfeTrail (115.0).
    let long_sig = make_signal(
        "wide-long",
        "NQ",
        "LONG",
        100.0,
        Some(30.0),
        Some(35.0),
        1000,
    );
    let long_bars = vec![
        make_bar(2000, 100.0, 125.0, 99.0, 122.0),
        make_bar(3000, 122.0, 140.0, 110.0, 136.0),
    ];
    let long_trades = simulate_signals(&[long_sig], &long_bars, &cfg);
    assert_eq!(long_trades.len(), 1);
    assert_eq!(long_trades[0].exit_reason, SimExitReason::MfeTrail);
    assert_eq!(long_trades[0].exit_px, 115.0);
    assert!((long_trades[0].gross_pts - 15.0).abs() < 1e-9);
    assert!((long_trades[0].net_pts - (15.0 - cost)).abs() < 1e-9);

    // SHORT entry 200, SL=230 (+30), TP=165 (-35).
    // Bar 1 drops to 175 (mfe=25 >= 20 -> armed trail_px = 200 - (25-10) = 185.0).
    // Bar 2 is a wide bar [low=160.0, high=190.0] touching BOTH armed MfeTrail (185.0) and TP (165.0)
    // without touching SL (230.0) -> MUST exit at MfeTrail (185.0).
    let short_sig = make_signal(
        "wide-short",
        "NQ",
        "SHORT",
        200.0,
        Some(30.0),
        Some(35.0),
        1000,
    );
    let short_bars = vec![
        make_bar(2000, 200.0, 201.0, 175.0, 178.0),
        make_bar(3000, 178.0, 190.0, 160.0, 162.0),
    ];
    let short_trades = simulate_signals(&[short_sig], &short_bars, &cfg);
    assert_eq!(short_trades.len(), 1);
    assert_eq!(short_trades[0].exit_reason, SimExitReason::MfeTrail);
    assert_eq!(short_trades[0].exit_px, 185.0);
    assert!((short_trades[0].gross_pts - 15.0).abs() < 1e-9);
    assert!((short_trades[0].net_pts - (15.0 - cost)).abs() < 1e-9);
}
