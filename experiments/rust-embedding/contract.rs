//! Dependency-free boundary for a single Bekko token sequence.
//! This is a candidate interface, not a production admission decision.

#[path = "pooling.rs"]
mod pooling;
pub use pooling::{PoolError, BEKKO_DIM, BEKKO_MAX_TOKENS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    InputShape,
    TokenRange,
    Mask,
    ModelSize,
    ModelLoad,
    ModelInterface,
    Runtime,
    OutputShape,
    Pool(PoolError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBatch {
    ids: Vec<i32>,
    mask: Vec<u8>,
    mask_i32: Vec<i32>,
    types: Option<Vec<i32>>,
}

fn checked_ids(values: &[i64]) -> Result<Vec<i32>, EncodeError> {
    values
        .iter()
        .map(|&x| {
            if x < 0 {
                return Err(EncodeError::TokenRange);
            }
            i32::try_from(x).map_err(|_| EncodeError::TokenRange)
        })
        .collect()
}

impl TokenBatch {
    pub fn new(ids: &[i64], mask: &[u8], types: Option<&[i64]>) -> Result<Self, EncodeError> {
        let n = ids.len();
        if n == 0 || n > BEKKO_MAX_TOKENS || mask.len() != n || types.is_some_and(|t| t.len() != n)
        {
            return Err(EncodeError::InputShape);
        }
        if mask.iter().any(|&m| m > 1) || !mask.contains(&1) {
            return Err(EncodeError::Mask);
        }
        Ok(Self {
            ids: checked_ids(ids)?,
            mask: mask.to_vec(),
            mask_i32: mask.iter().copied().map(i32::from).collect(),
            types: types.map(checked_ids).transpose()?,
        })
    }
    pub fn ids(&self) -> &[i32] {
        &self.ids
    }
    pub fn mask(&self) -> &[u8] {
        &self.mask
    }
    pub fn mask_i32(&self) -> &[i32] {
        &self.mask_i32
    }
    pub fn types(&self) -> Option<&[i32]> {
        self.types.as_deref()
    }
    pub fn len(&self) -> usize {
        self.ids.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

pub fn pool_output(
    batch: &TokenBatch,
    shape: &[usize],
    values: &[f32],
) -> Result<Vec<f32>, EncodeError> {
    if shape != [1, batch.len(), BEKKO_DIM] {
        return Err(EncodeError::OutputShape);
    }
    pooling::bekko_pool(values, batch.mask()).map_err(EncodeError::Pool)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid_batch_keeps_all_fields() {
        let b = TokenBatch::new(&[0, 1, i32::MAX as i64], &[1, 0, 1], Some(&[0, 1, 0])).unwrap();
        assert_eq!(b.ids(), &[0, 1, i32::MAX]);
        assert_eq!(b.mask(), &[1, 0, 1]);
        assert_eq!(b.mask_i32(), &[1, 0, 1]);
        assert_eq!(b.types(), Some(&[0, 1, 0][..]));
        assert_eq!(b.len(), 3);
        assert!(!b.is_empty());
    }
    #[test]
    fn shape_and_mask_fail_closed() {
        assert_eq!(
            TokenBatch::new(&[], &[], None),
            Err(EncodeError::InputShape)
        );
        assert_eq!(
            TokenBatch::new(&[1], &[1, 1], None),
            Err(EncodeError::InputShape)
        );
        assert_eq!(
            TokenBatch::new(&[1], &[1], Some(&[])),
            Err(EncodeError::InputShape)
        );
        assert_eq!(TokenBatch::new(&[1], &[2], None), Err(EncodeError::Mask));
        assert_eq!(TokenBatch::new(&[1], &[0], None), Err(EncodeError::Mask));
        assert!(TokenBatch::new(&[1; 512], &[1; 512], None).is_ok());
        assert_eq!(
            TokenBatch::new(&[1; 513], &[1; 513], None),
            Err(EncodeError::InputShape)
        );
    }
    #[test]
    fn no_silent_integer_narrowing() {
        for x in [-1, i64::MIN, i32::MAX as i64 + 1, i64::MAX] {
            assert_eq!(
                TokenBatch::new(&[x], &[1], None),
                Err(EncodeError::TokenRange)
            );
            assert_eq!(
                TokenBatch::new(&[1], &[1], Some(&[x])),
                Err(EncodeError::TokenRange)
            );
        }
    }
    #[test]
    fn output_rank_dimensions_and_mask_are_bound() {
        let b = TokenBatch::new(&[1, 2], &[1, 0], None).unwrap();
        let mut v = vec![0.0; 2 * BEKKO_DIM];
        v[0] = 3.0;
        v[BEKKO_DIM + 1] = 999.0;
        assert_eq!(pool_output(&b, &[1, 2, BEKKO_DIM], &v).unwrap()[0], 1.0);
        for shape in [
            vec![2, BEKKO_DIM],
            vec![2, 1, BEKKO_DIM],
            vec![1, 1, BEKKO_DIM],
            vec![1, 2, 383],
        ] {
            assert_eq!(pool_output(&b, &shape, &v), Err(EncodeError::OutputShape));
        }
        assert_eq!(
            pool_output(&b, &[1, 2, BEKKO_DIM], &v[..BEKKO_DIM]),
            Err(EncodeError::Pool(PoolError::Shape))
        );
        v[BEKKO_DIM] = f32::NAN;
        assert_eq!(
            pool_output(&b, &[1, 2, BEKKO_DIM], &v),
            Err(EncodeError::Pool(PoolError::NonFinite))
        );
    }
}
