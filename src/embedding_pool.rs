//! Dependency-free pooling for a single sequence of token embeddings.
//!
//! Candidate for the Rust-native embedding adapter. Model inference and
//! tokenizer parity must be verified separately before selecting that adapter.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    Shape,
    InvalidMask,
    NonFinite,
    EmptyMask,
    ZeroNorm,
}

/// Row-major [tokens, dimensions] hidden states and a binary attention mask.
/// Accumulate and normalize in f64, then return f32 like the reference.
/// Nonfinite states are rejected even when masked out. No model I/O.
pub fn attention_mask_mean_l2(
    hidden: &[f32],
    mask: &[u8],
    dimensions: usize,
) -> Result<Vec<f32>, PoolError> {
    if dimensions == 0
        || mask.is_empty()
        || mask.len().checked_mul(dimensions) != Some(hidden.len())
    {
        return Err(PoolError::Shape);
    }
    if mask.iter().any(|&m| m > 1) {
        return Err(PoolError::InvalidMask);
    }
    if hidden.iter().any(|x| !x.is_finite()) {
        return Err(PoolError::NonFinite);
    }
    let count = mask.iter().filter(|&&m| m == 1).count();
    if count == 0 {
        return Err(PoolError::EmptyMask);
    }
    let mut mean = vec![0.0_f64; dimensions];
    for (row, &active) in hidden.chunks_exact(dimensions).zip(mask) {
        if active == 1 {
            for (sum, &x) in mean.iter_mut().zip(row) {
                *sum += f64::from(x);
            }
        }
    }
    for x in &mut mean {
        *x /= count as f64;
    }
    let norm = mean.iter().map(|x| x * x).sum::<f64>().sqrt();
    if !norm.is_finite() {
        return Err(PoolError::NonFinite);
    }
    if norm == 0.0 {
        return Err(PoolError::ZeroNorm);
    }
    Ok(mean.into_iter().map(|x| (x / norm) as f32).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_mean_and_normalization() {
        let v = attention_mask_mean_l2(&[3., 0., 999., -999., 3., 8.], &[1, 0, 1], 2).unwrap();
        assert!((v[0] - 0.6).abs() < 1e-6);
        assert!((v[1] - 0.8).abs() < 1e-6);
    }

    #[test]
    fn bekko_dimension_and_padding_invariance() {
        let mut hidden = vec![0.0; 384 * 3];
        hidden[0] = 1.;
        hidden[383] = -2.;
        hidden[384] = 99.;
        hidden[768] = 3.;
        hidden[1151] = -6.;
        let v = attention_mask_mean_l2(&hidden, &[1, 0, 1], 384).unwrap();
        let expected = attention_mask_mean_l2(&hidden[..384], &[1], 384).unwrap();
        assert_eq!(v, expected);
        assert_eq!(v.len(), 384);
        assert!((v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() - 1.).abs() < 1e-6);
    }

    #[test]
    fn rejects_wrong_shapes() {
        for (h, m, d) in [
            (&[][..], &[][..], 1),
            (&[][..], &[1][..], 0),
            (&[1.][..], &[1][..], 2),
            (&[1.][..], &[1, 1][..], usize::MAX),
        ] {
            assert_eq!(attention_mask_mean_l2(h, m, d), Err(PoolError::Shape));
        }
    }

    #[test]
    fn rejects_invalid_and_empty_masks() {
        assert_eq!(
            attention_mask_mean_l2(&[1., 2.], &[1, 2], 1),
            Err(PoolError::InvalidMask)
        );
        assert_eq!(
            attention_mask_mean_l2(&[1., 2.], &[0, 0], 1),
            Err(PoolError::EmptyMask)
        );
    }

    #[test]
    fn rejects_nonfinite_even_in_padding() {
        for x in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(
                attention_mask_mean_l2(&[1., x], &[1, 0], 1),
                Err(PoolError::NonFinite)
            );
        }
    }

    #[test]
    fn rejects_zero_and_exact_cancellation() {
        assert_eq!(
            attention_mask_mean_l2(&[0.], &[1], 1),
            Err(PoolError::ZeroNorm)
        );
        assert_eq!(
            attention_mask_mean_l2(&[1., -1.], &[1, 1], 1),
            Err(PoolError::ZeroNorm)
        );
    }

    #[test]
    fn extreme_finite_f32_values_normalize() {
        for x in [f32::MAX, f32::MIN_POSITIVE, f32::from_bits(1)] {
            let v = attention_mask_mean_l2(&[x, x], &[1], 2).unwrap();
            assert!((v[0] - std::f32::consts::FRAC_1_SQRT_2).abs() < 1e-6);
            assert_eq!(v[0], v[1]);
        }
    }
}
