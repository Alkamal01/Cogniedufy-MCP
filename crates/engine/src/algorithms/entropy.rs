// SPDX-License-Identifier: MIT

//! Binary entropy of a mastery estimate.

/// Shannon binary entropy in bits; 0 at the saturation edges (p <= 0 or
/// p >= 1); NaN propagates.
pub fn binary_entropy(p: f64) -> f64 {
    if p <= 0.0 || p >= 1.0 {
        return 0.0;
    }
    -p * p.log2() - (1.0 - p) * (1.0 - p).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_entropy_reference() {
        for (p, want) in [
            (-0.1, 0.0),
            (0.0, 0.0),
            (1.0, 0.0),
            (1.2, 0.0),
            (0.5, 1.0),
            (0.1, -0.1 * 0.1f64.log2() - 0.9 * 0.9f64.log2()),
        ] {
            assert!((binary_entropy(p) - want).abs() <= 1e-12, "p={p}");
        }
        assert_eq!(binary_entropy(0.2), binary_entropy(0.8));
    }
}
