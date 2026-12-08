//! RTen 0.28.0 CPU-only candidate. Caller must provide already admitted bytes.
//! No disk, download, tokenizer, or product mutation API is exposed here.

#[path = "contract.rs"]
mod contract;
pub use contract::{EncodeError, PoolError, TokenBatch, BEKKO_DIM, BEKKO_MAX_TOKENS};

use rten::{DataType, Dimension, Model, NodeId, Value, ValueType, ValueView};
use rten_tensor::prelude::*;

const MAX_MODEL_BYTES: usize = 128 * 1024 * 1024;

pub struct RtenEncoder {
    model: Model,
    ids: NodeId,
    mask: NodeId,
    types: Option<NodeId>,
    output: NodeId,
}

fn batch_dim(d: &Dimension) -> bool {
    matches!(d, Dimension::Fixed(1) | Dimension::Symbolic(_))
}
fn token_dim(d: &Dimension) -> bool {
    matches!(
        d,
        Dimension::Fixed(1..=BEKKO_MAX_TOKENS) | Dimension::Symbolic(_)
    )
}
fn input_shape(s: &[Dimension]) -> bool {
    s.len() == 2 && batch_dim(&s[0]) && token_dim(&s[1])
}
fn output_shape(s: &[Dimension]) -> bool {
    s.len() == 3
        && batch_dim(&s[0])
        && token_dim(&s[1])
        && matches!(s[2], Dimension::Fixed(BEKKO_DIM))
}

impl RtenEncoder {
    /// Buffer loading supplies no external-data file mapping. Only self-contained,
    /// trusted and independently admitted ONNX bytes are in scope. Size is a
    /// simple input bound, not a general resource sandbox for arbitrary models.
    pub fn from_admitted_onnx(bytes: Vec<u8>) -> Result<Self, EncodeError> {
        if bytes.is_empty() || bytes.len() > MAX_MODEL_BYTES {
            return Err(EncodeError::ModelSize);
        }
        let model = Model::load(bytes).map_err(|_| EncodeError::ModelLoad)?;
        let mut ids = None;
        let mut mask = None;
        let mut types = None;
        for &id in model.input_ids() {
            let node = model.node_info(id).ok_or(EncodeError::ModelInterface)?;
            if !matches!(node.dtype(), Some(ValueType::Tensor(DataType::Int32)))
                || !node.shape().as_deref().is_some_and(input_shape)
            {
                return Err(EncodeError::ModelInterface);
            }
            let dest = match node.name() {
                Some("input_ids") => &mut ids,
                Some("attention_mask") => &mut mask,
                Some("token_type_ids") => &mut types,
                _ => return Err(EncodeError::ModelInterface),
            };
            if dest.replace(id).is_some() {
                return Err(EncodeError::ModelInterface);
            }
        }
        let ids = ids.ok_or(EncodeError::ModelInterface)?;
        let mask = mask.ok_or(EncodeError::ModelInterface)?;
        let mut output = None;
        for &id in model.output_ids() {
            let node = model.node_info(id).ok_or(EncodeError::ModelInterface)?;
            if matches!(node.dtype(), Some(ValueType::Tensor(DataType::Float)))
                && node.shape().as_deref().is_some_and(output_shape)
                && output.replace(id).is_some()
            {
                return Err(EncodeError::ModelInterface);
            }
        }
        Ok(Self {
            model,
            ids,
            mask,
            types,
            output: output.ok_or(EncodeError::ModelInterface)?,
        })
    }

    pub fn requires_token_types(&self) -> bool {
        self.types.is_some()
    }

    pub fn encode(&self, batch: &TokenBatch) -> Result<Vec<f32>, EncodeError> {
        if self.requires_token_types() != batch.types().is_some() {
            return Err(EncodeError::ModelInterface);
        }
        let shape = [1, batch.len()];
        let input =
            ValueView::from_shape(shape, batch.ids()).map_err(|_| EncodeError::InputShape)?;
        let mask =
            ValueView::from_shape(shape, batch.mask_i32()).map_err(|_| EncodeError::InputShape)?;
        let mut inputs = vec![(self.ids, input.into()), (self.mask, mask.into())];
        if let (Some(id), Some(types)) = (self.types, batch.types()) {
            let t = ValueView::from_shape(shape, types).map_err(|_| EncodeError::InputShape)?;
            inputs.push((id, t.into()));
        }
        let [output] = self
            .model
            .run_n(inputs, [self.output], None)
            .map_err(|_| EncodeError::Runtime)?;
        let Value::FloatTensor(t) = output else {
            return Err(EncodeError::OutputShape);
        };
        if t.shape() != [1, batch.len(), BEKKO_DIM] {
            return Err(EncodeError::OutputShape);
        }
        let values: Vec<f32> = t.iter().copied().collect();
        contract::pool_output(batch, t.shape(), &values)
    }
}

#[cfg(test)]
#[path = "synthetic_onnx.rs"]
mod synthetic_onnx;
