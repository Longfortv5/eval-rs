//! Stationary block bootstrap using deterministic SplitMix64 PRNG.

use crate::quantile;

/// Deterministic 64-bit SplitMix64 PRNG (zero external RNG dependencies).
#[derive(Debug, Clone)]
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a new SplitMix64 generator initialized with `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next pseudo-random `u64`.
    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generates a uniform `f64` in `[0.0, 1.0)`.
    pub(crate) fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64))
    }

    /// Generates a uniformly distributed `usize` in `0..upper`.
    pub(crate) fn gen_range_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        let n = upper as u64;
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let r = self.next_u64();
            if r < zone {
                return (r % n) as usize;
            }
        }
    }
}

/// Runs a stationary block bootstrap (Politis & Romano, 1994) on `pnls`.
///
/// Returns `((ci_low_95, ci_high_95), p_val)` where `p_val` tests the one-sided
/// null hypothesis `mean <= 0.0` via centered bootstrap resamples.
pub(crate) fn stationary_block_bootstrap(
    pnls: &[f64],
    seed: u64,
    n_resamples: usize,
) -> ((f64, f64), f64) {
    let n = pnls.len();
    if n == 0 || n_resamples == 0 {
        return ((0.0, 0.0), 1.0);
    }

    let nf = n as f64;
    let sample_mean = pnls.iter().sum::<f64>() / nf;
    if n < 2 || pnls.iter().all(|&x| x == pnls[0]) {
        return ((sample_mean, sample_mean), 1.0);
    }

    let expected_block_len = nf.cbrt().round().clamp(1.0, nf);
    let jump_prob = 1.0 / expected_block_len;

    let mut rng = SplitMix64::new(seed);
    let mut boot_means = Vec::with_capacity(n_resamples);
    let mut null_ge_count: usize = 0;

    for _ in 0..n_resamples {
        let mut idx = rng.gen_range_usize(n);
        let mut sum = 0.0;
        for step in 0..n {
            sum += pnls[idx];
            if step + 1 < n {
                if rng.next_f64() < jump_prob {
                    idx = rng.gen_range_usize(n);
                } else {
                    idx = (idx + 1) % n;
                }
            }
        }
        let boot_mean = sum / nf;
        if (boot_mean - sample_mean) >= sample_mean {
            null_ge_count += 1;
        }
        boot_means.push(boot_mean);
    }

    boot_means.sort_by(f64::total_cmp);
    let ci_low = quantile(&boot_means, 0.025);
    let ci_high = quantile(&boot_means, 0.975);
    // Phipson & Smyth (2010) Monte Carlo p-value: (count + 1) / (B + 1) is strictly > 0.0.
    let p_val = ((null_ge_count + 1) as f64 / (n_resamples + 1) as f64).clamp(0.0, 1.0);

    ((ci_low, ci_high), p_val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tiny_zero_var_and_general_bootstrap_never_return_zero_p_val() {
        let (ci_empty, p_empty) = stationary_block_bootstrap(&[], 42, 1_000);
        assert_eq!(ci_empty, (0.0, 0.0));
        assert_eq!(p_empty, 1.0);

        let (ci_zero, p_zero) = stationary_block_bootstrap(&[10.0, 20.0, 15.0], 42, 0);
        assert_eq!(ci_zero, (0.0, 0.0));
        assert_eq!(p_zero, 1.0);

        // n = 1 must fail closed with p_val = 1.0 even when positive.
        let (ci_one, p_one) = stationary_block_bootstrap(&[5.0], 42, 1_000);
        assert_eq!(ci_one, (5.0, 5.0));
        assert_eq!(p_one, 1.0);

        // Identical positive samples (zero variance) must fail closed with p_val = 1.0.
        let (ci_const, p_const) = stationary_block_bootstrap(&[18.0, 18.0, 18.0], 42, 1_000);
        assert_eq!(ci_const, (18.0, 18.0));
        assert_eq!(p_const, 1.0);

        // n = 2 with positive mean must still have strictly positive p_val (> 0.0).
        let (_ci_two, p_two) = stationary_block_bootstrap(&[1.0, 2.0], 42, 1_000);
        assert!(
            p_two > 0.0 && p_two <= 1.0,
            "expected p_val in (0, 1], got {p_two}"
        );
    }
}
