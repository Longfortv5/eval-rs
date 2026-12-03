//! Bailey & Lopez de Prado (2014) Deflated Sharpe Ratio (DSR).

use std::f64::consts::{E, SQRT_2};

/// Euler-Mascheroni constant (gamma).
const EULER_MASCHERONI: f64 = 0.577_215_664_901_532_9;

/// Error function approximation (Abramowitz & Stegun 7.1.26).
fn erf_approx(x: f64) -> f64 {
    if x == 0.0 {
        return 0.0;
    }
    let sign = x.signum();
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let poly = t
        * (0.254_829_592
            + t * (-0.284_496_736
                + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    let y = 1.0 - poly * (-ax * ax).exp();
    sign * y
}

/// Standard normal cumulative distribution function `Phi(x)`.
pub(crate) fn norm_cdf(x: f64) -> f64 {
    if !x.is_finite() {
        return if x.is_sign_positive() { 1.0 } else { 0.0 };
    }
    (0.5 * (1.0 + erf_approx(x / SQRT_2))).clamp(0.0, 1.0)
}

/// Inverse standard normal CDF `Phi^-1(p)` via rational approximation.
pub(crate) fn norm_ppf(p: f64) -> f64 {
    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996,
        3.754_408_661_907_416,
    ];

    let p = p.clamp(1e-15, 1.0 - 1e-15);

    if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        let num = ((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5];
        let den = (((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0;
        num / den
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        let num = (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q;
        let den = ((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0;
        num / den
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        let num = ((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5];
        let den = (((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0;
        -(num / den)
    }
}

/// Expected maximum Sharpe ratio benchmark `SR_0` across `trial_count_n` trials.
pub(crate) fn expected_max_sharpe(n_obs: usize, trial_count_n: usize) -> f64 {
    let n_trials = trial_count_n.max(1);
    if n_obs < 2 || n_trials <= 1 {
        return 0.0;
    }

    let inv_n = 1.0 / (n_trials as f64);
    let z1 = norm_ppf(1.0 - inv_n);
    let z2 = norm_ppf(1.0 - inv_n / E);
    let z_max = (1.0 - EULER_MASCHERONI) * z1 + EULER_MASCHERONI * z2;

    let sr_null_std = 1.0 / ((n_obs - 1) as f64).sqrt();
    (sr_null_std * z_max).max(0.0)
}

/// Computes the Deflated Sharpe Ratio (DSR) in `[0.0, 1.0]`.
///
/// Returns `0.0` cleanly when `pnls.len() < 2` or sample variance is zero.
pub(crate) fn deflated_sharpe_ratio(pnls: &[f64], trial_count_n: usize) -> f64 {
    let n = pnls.len();
    if n < 2 {
        return 0.0;
    }

    let first = pnls[0];
    if pnls.iter().all(|&x| x == first) {
        return 0.0;
    }

    let nf = n as f64;
    let mean = pnls.iter().sum::<f64>() / nf;
    let sum_sq: f64 = pnls.iter().map(|&x| (x - mean) * (x - mean)).sum();
    let sample_var = sum_sq / ((n - 1) as f64);
    let sample_std = sample_var.sqrt();
    if !sample_std.is_finite() || sample_std <= 0.0 {
        return 0.0;
    }

    let pop_std = (sum_sq / nf).sqrt();
    if !pop_std.is_finite() || pop_std <= 0.0 {
        return 0.0;
    }

    let mut m3 = 0.0;
    let mut m4 = 0.0;
    for &x in pnls {
        let z = (x - mean) / pop_std;
        let z2 = z * z;
        m3 += z2 * z;
        m4 += z2 * z2;
    }
    let gamma3 = m3 / nf;
    let gamma4 = m4 / nf;

    let sr = mean / sample_std;
    let sr0 = expected_max_sharpe(n, trial_count_n);

    let variance_adj = (1.0 - gamma3 * sr + 0.25 * (gamma4 - 1.0) * sr * sr).max(1e-12);
    let z = ((sr - sr0) * ((n - 1) as f64).sqrt()) / variance_adj.sqrt();
    if !z.is_finite() {
        return 0.0;
    }

    norm_cdf(z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_cdf_and_ppf_sanity() {
        assert_eq!(norm_cdf(0.0), 0.5);
        assert!((norm_ppf(0.5)).abs() < 1e-12);
        assert!((norm_ppf(0.975) - 1.959_963_984_54).abs() < 1e-6);
        assert!((norm_cdf(1.959_963_984_54) - 0.975).abs() < 1e-6);
    }

    #[test]
    fn expected_max_sharpe_monotonically_increases() {
        let s1 = expected_max_sharpe(50, 1);
        let s2 = expected_max_sharpe(50, 2);
        let s10 = expected_max_sharpe(50, 10);
        let s100 = expected_max_sharpe(50, 100);
        assert_eq!(s1, 0.0);
        assert!(s1 < s2);
        assert!(s2 < s10);
        assert!(s10 < s100);
    }
}
