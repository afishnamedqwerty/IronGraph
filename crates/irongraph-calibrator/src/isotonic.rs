use serde::{Deserialize, Serialize};

/// Monotonic Isotonic Regression fitted via Pool Adjacent Violators Algorithm (PAVA) (§3.4 Regime 2).
/// Trigger classes graduate here strictly after accumulating >= 100 real adjudicated TPs and >= 500 real negatives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsotonicCalibrator {
    pub breakpoints: Vec<(f64, f64)>, // sorted (score, calibrated_prob)
    pub sample_count: usize,
    pub rolling_ece: f64,
}

impl IsotonicCalibrator {
    /// Fits a non-decreasing piecewise-constant calibration curve using PAVA.
    pub fn fit_pava(samples: &[(f64, bool)]) -> Self {
        if samples.is_empty() {
            return Self {
                breakpoints: vec![(0.0, 0.5), (1.0, 0.5)],
                sample_count: 0,
                rolling_ece: 0.0,
            };
        }
        let mut sorted: Vec<(f64, f64)> = samples
            .iter()
            .map(|(s, y)| (*s, if *y { 1.0 } else { 0.0 }))
            .collect();
        sorted.sort_by(|a, b| a.0.total_cmp(&b.0));

        // Pool identical x-scores BEFORE PAVA so tied scores are 100% permutation-invariant!
        let mut pooled: Vec<(f64, usize, f64, f64)> = Vec::with_capacity(sorted.len());
        for (x, y) in sorted {
            if let Some(last) = pooled.last_mut() {
                if (x - last.3).abs() <= 1e-12 {
                    last.0 += y;
                    last.1 += 1;
                    continue;
                }
            }
            pooled.push((y, 1, x, x));
        }

        // Each block stores (sum_y, count, min_x, max_x)
        let mut blocks: Vec<(f64, usize, f64, f64)> = Vec::with_capacity(pooled.len());
        for blk in pooled {
            blocks.push(blk);
            while blocks.len() >= 2 {
                let n = blocks.len();
                let prev_mean = blocks[n - 2].0 / blocks[n - 2].1 as f64;
                let curr_mean = blocks[n - 1].0 / blocks[n - 1].1 as f64;
                if prev_mean > curr_mean {
                    let b = blocks.pop().unwrap();
                    let a = blocks.last_mut().unwrap();
                    a.0 += b.0;
                    a.1 += b.1;
                    a.3 = b.3;
                } else {
                    break;
                }
            }
        }

        let breakpoints: Vec<(f64, f64)> = blocks
            .into_iter()
            .map(|(sum_y, cnt, min_x, max_x)| {
                let mid = 0.5 * (min_x + max_x);
                let prob = (sum_y / cnt as f64).clamp(0.001, 0.999);
                (mid, prob)
            })
            .collect();

        let mut cal = Self {
            breakpoints,
            sample_count: samples.len(),
            rolling_ece: 0.0,
        };
        cal.rolling_ece = cal.compute_ece(samples, 10);
        cal
    }

    pub fn predict(&self, score: f64) -> f64 {
        if self.breakpoints.is_empty() {
            return 0.5;
        }
        if score <= self.breakpoints[0].0 {
            return self.breakpoints[0].1;
        }
        let last = self.breakpoints.last().unwrap();
        if score >= last.0 {
            return last.1;
        }
        for w in self.breakpoints.windows(2) {
            let (x0, y0) = w[0];
            let (x1, y1) = w[1];
            if score >= x0 && score <= x1 {
                if (x1 - x0).abs() < 1e-12 {
                    return 0.5 * (y0 + y1);
                }
                let t = (score - x0) / (x1 - x0);
                return (y0 + t * (y1 - y0)).clamp(0.001, 0.999);
            }
        }
        last.1
    }

    /// Computes Expected Calibration Error (ECE) over `num_bins` equal-width bins (§3.4 alerts if > 0.04).
    pub fn compute_ece(&self, samples: &[(f64, bool)], num_bins: usize) -> f64 {
        if samples.is_empty() || num_bins == 0 {
            return 0.0;
        }
        let mut bin_count = vec![0usize; num_bins];
        let mut bin_pred_sum = vec![0.0f64; num_bins];
        let mut bin_true_sum = vec![0.0f64; num_bins];

        for &(score, label) in samples {
            let p = self.predict(score);
            let idx = ((p * num_bins as f64).floor() as usize).min(num_bins - 1);
            bin_count[idx] += 1;
            bin_pred_sum[idx] += p;
            if label {
                bin_true_sum[idx] += 1.0;
            }
        }

        let n = samples.len() as f64;
        let mut ece = 0.0;
        for i in 0..num_bins {
            if bin_count[i] > 0 {
                let c = bin_count[i] as f64;
                let avg_pred = bin_pred_sum[i] / c;
                let avg_true = bin_true_sum[i] / c;
                ece += (c / n) * (avg_pred - avg_true).abs();
            }
        }
        ece
    }
}
