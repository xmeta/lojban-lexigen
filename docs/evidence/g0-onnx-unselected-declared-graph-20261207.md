# Unselected ONNX Runtime declared candidate graph (2026-12-07 JST)

Follow-up to `g0-onnx-candidate-metadata-delta-20261207.md`. The fixed 35-wheel lock and approved release configuration are unchanged. Neither ONNX version nor either additional dependency is selected. Only public JSON and exact PEP 658 metadata sidecar endpoints were requested, without redirects or wheel bodies. These observations do not establish actual package rights, installed runtime, native dependencies, ABI behavior, independent provenance, or an actual selected transitive closure.

The latest stable candidate versions at observation were compared for the two missing direct dependencies; this is not a resolver or an optimization decision. Public Simple JSON and version-specific JSON agreed on wheel URL, SHA256 and size; exact raw sidecar SHA256 matched the publisher's metadata index. Raw sidecars are embedded in the canonical evidence. Full Simple/release response bytes were not retained; their observed digests and sizes cannot be fully replayed offline.

| Candidate | Declared wheel bytes | Sidecar bytes | Requires-Python | Requires-Dist declarations |
| --- | ---: | ---: | --- | ---: |
| flatbuffers 25.12.19, py2.py3-none-any | 26,661 | 1,004 | Absent | 0 |
| protobuf 7.36.2, cp310-abi3-manylinux2014_x86_64 | 343,223 | 595 | >=3.10 | 0 |

The flatbuffers Python constraint is absent, not proof of actual compatibility. The protobuf artifact is a candidate ABI3 wheel, not verified native execution. Both have zero `License-File` declarations; this says nothing about actual archive notices. Declared license fields are Apache 2.0 and 3-Clause BSD License respectively; no permission granted by this evidence.

The new offline validator independently runs the actual pinned direct-candidate validator and actual known-root projection, reparses and pins both raw sidecars, evaluates the four active ONNX declarations using the existing bounded semantic primitives, and verifies reachability and declaration census. Every node remains only a fixed-metadata or unselected public-metadata candidate. At the fixed synthetic target CPython 3.12.1, Linux x86_64, no extras:

| ONNX candidate | Reachable candidate nodes | Total declarations | Active edges | Unresolved active declared edges | Additional declared wheel bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.31.1 | 28 | 345 | 29 | 0 | 24,130,872 |
| 1.32.0 | 28 | 345 | 29 | 0 | 28,150,095 |

Graph digests respectively `b0b16b7f829a0b9c6531ab7cc29a7a8653ba26ecabe77669f256f3aa6f4ea39c`, `8bd391f9542ba46a8de84976c79ba63c11b33fccc43f7e86f1a51bb7140d0ef0`. This is a bounded candidate scenario, not authenticated actual closure. No solver executed; no install, wheel body, execution, or native link inspected. All formal and authority flags remain false, including `onnx_transitive_closure_known`, `complete_closure_metadata_consistent`, `selected_closure_verified` and `actual_dependency_closure_verified`.

Windows isolated `python -I -B -S tools/test_g0_onnx_candidate_declared_graph_v1.py`: 5/5 PASS (1.014 s), actual graphs, fixed CLI, missing/incompatible leaves, mutated sidecar/fields/authority and coherently resealed evidence denial. CLI code 2 for consistent blocked scenario and 1 for rejection. Direct candidate tests remain 5/5 PASS (0.618 s).

| File | Git blob SHA1 | SHA256 |
| --- | --- | --- |
| Leaf evidence JSON | `3ac1df204d3ed8549d48b98751cd50ca6089d6d2` | `b5abf8a9ff0388f3d53d2d668a62b438402d4d1657ebee65fc1b793bf24e27e5` |
| Graph validator | `11a52db8f026a74bfcd12d940f626c58fbbf009a` | `266f5edea1d003fa3bf08e94b0f6943c6c7752b3f7bf66a8e5b22544d44a440b` |
| Graph test | `d3e185519267909959e976de61d5442edb2174b6` | `b809ee7314d382de53c801914a892e89f11ec5699af41a3a54681ef1fba73b94` |

The fixed 35-wheel lock's missing ONNX root stays missing. No actual or formal gate is promoted.
