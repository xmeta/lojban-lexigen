//! Hand-constructed, project-authored ONNX protobuf fixture: Gather over
//! a tiny deterministic table. No pretrained weights or external model files.

use super::*;

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}
fn int(out: &mut Vec<u8>, field: u64, n: u64) {
    varint(out, field << 3);
    varint(out, n);
}
fn bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    varint(out, (field << 3) | 2);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}
fn info(name: &str, dtype: u64, dims: &[u64]) -> Vec<u8> {
    let mut shape = Vec::new();
    for &d in dims {
        let mut dim = Vec::new();
        if d == 0 {
            bytes(&mut dim, 2, b"seq");
        } else {
            int(&mut dim, 1, d);
        }
        bytes(&mut shape, 1, &dim);
    }
    let mut tensor = Vec::new();
    int(&mut tensor, 1, dtype);
    bytes(&mut tensor, 2, &shape);
    let mut typ = Vec::new();
    bytes(&mut typ, 1, &tensor);
    let mut result = Vec::new();
    bytes(&mut result, 1, name.as_bytes());
    bytes(&mut result, 2, &typ);
    result
}

fn graph(dim: usize, extra_input: bool, types: bool, external: bool) -> Vec<u8> {
    let mut node = Vec::new();
    bytes(&mut node, 1, b"table");
    bytes(&mut node, 1, b"input_ids");
    bytes(&mut node, 2, b"hidden");
    bytes(&mut node, 4, b"Gather");
    let mut weights = Vec::new();
    int(&mut weights, 1, 3);
    int(&mut weights, 1, dim as u64);
    int(&mut weights, 2, 1); // FLOAT
    bytes(&mut weights, 8, b"table");
    let mut raw = Vec::new();
    for i in 0..3 * dim {
        let x: f32 = if i == 0 {
            3.0
        } else if i == dim + 1 {
            4.0
        } else if i == 2 * dim + 2 {
            999.0
        } else {
            0.0
        };
        raw.extend_from_slice(&x.to_le_bytes());
    }
    if external {
        let mut location = Vec::new();
        bytes(&mut location, 1, b"location");
        bytes(&mut location, 2, b"unmapped-synthetic-external.bin");
        bytes(&mut weights, 13, &location);
        int(&mut weights, 14, 1); // EXTERNAL
    } else {
        bytes(&mut weights, 9, &raw);
    }
    let mut graph = Vec::new();
    bytes(&mut graph, 1, &node);
    bytes(&mut graph, 2, b"synthetic-gather");
    bytes(&mut graph, 5, &weights);
    bytes(&mut graph, 11, &info("input_ids", 7, &[1, 0])); // INT64
    bytes(&mut graph, 11, &info("attention_mask", 7, &[1, 0]));
    if extra_input {
        bytes(&mut graph, 11, &info("unknown", 7, &[1, 0]));
    }
    if types {
        bytes(&mut graph, 11, &info("token_type_ids", 7, &[1, 0]));
    }
    bytes(&mut graph, 12, &info("hidden", 1, &[1, 0, dim as u64]));
    let mut model = Vec::new();
    int(&mut model, 1, 8); // IR version
    bytes(&mut model, 7, &graph);
    let mut opset = Vec::new();
    int(&mut opset, 2, 13);
    bytes(&mut model, 8, &opset);
    model
}

#[test]
fn synthetic_onnx_masked_pool() {
    let m = RtenEncoder::from_admitted_onnx(graph(BEKKO_DIM, false, false, false)).unwrap();
    let batch = TokenBatch::new(&[0, 1, 2], &[1, 1, 0], None).unwrap();
    let result = m.encode(&batch).unwrap();
    assert_eq!(result.len(), BEKKO_DIM);
    assert!((result[0] - 0.6).abs() < 1e-6);
    assert!((result[1] - 0.8).abs() < 1e-6);
    assert!(result[2..].iter().all(|&x| x == 0.0));
    let out_of_vocab = TokenBatch::new(&[99], &[1], None).unwrap();
    assert_eq!(m.encode(&out_of_vocab), Err(EncodeError::Runtime));
}
#[test]
fn synthetic_interface_and_external_data_rejected() {
    assert!(RtenEncoder::from_admitted_onnx(graph(383, false, false, false)).is_err());
    assert!(RtenEncoder::from_admitted_onnx(graph(BEKKO_DIM, true, false, false)).is_err());
    assert!(RtenEncoder::from_admitted_onnx(graph(BEKKO_DIM, false, false, true)).is_err());
    assert!(matches!(
        RtenEncoder::from_admitted_onnx(Vec::new()),
        Err(EncodeError::ModelSize)
    ));
}
#[test]
fn synthetic_optional_token_types() {
    let m = RtenEncoder::from_admitted_onnx(graph(BEKKO_DIM, false, true, false)).unwrap();
    assert!(m.requires_token_types());
    assert_eq!(
        m.encode(&TokenBatch::new(&[0], &[1], None).unwrap()),
        Err(EncodeError::ModelInterface)
    );
    assert!(m
        .encode(&TokenBatch::new(&[0], &[1], Some(&[0])).unwrap())
        .is_ok());
}
