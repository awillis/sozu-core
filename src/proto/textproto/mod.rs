//! Self-contained, zero-`protoc` Google Protobuf TextFormat (`textproto`) parser
//! and canonical deterministic formatter for `ProtoModel` and `ProtoDiagram`.
//!
//! Designed for Git VCS workflows (`*.sozu.textproto`):
//! - 2-space indentation, proto3 default omission, sorted `BTreeMap` entries,
//!   and deterministic ID/slug sorting for entity & tag slices.
//! - Byte-for-byte deterministic round-trips (`proto -> textproto -> proto -> textproto`).

pub(crate) mod lexer;
pub(crate) mod parser;
pub(crate) mod writer;

use thiserror::Error;

pub use parser::{parse_diagram, parse_model};
pub use writer::{format_diagram, format_model};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TextProtoError {
    #[error("textproto syntax error at line {line}, col {col}: {message}")]
    Syntax {
        line: usize,
        col: usize,
        message: String,
    },
    #[error("unknown field '{field}' in message '{message_name}' at line {line}")]
    UnknownField {
        message_name: &'static str,
        field: String,
        line: usize,
    },
    #[error("invalid enum value '{value}' for '{field}' at line {line}")]
    InvalidEnum {
        field: &'static str,
        value: String,
        line: usize,
    },
    #[error("invalid utf-8 in string literal at line {line}")]
    InvalidUtf8 { line: usize },
}

#[cfg(test)]
mod tests {
    use crate::core::classification::{
        Caveat, Classification, EntityProvenance, Integrity, Sensitivity, Ttl,
    };
    use crate::core::flow::Flow;
    use crate::core::node::Node;
    use crate::model::{ContainerStencil, Diagram, DiagramPort, Model};
    use crate::proto::{
        decode_model, diagram_from_textproto, diagram_to_textproto, encode_model,
        model_from_textproto, model_to_textproto,
    };

    #[test]
    fn canonical_textproto_roundtrip_is_byte_identical_and_order_independent() {
        let cls = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_integrity(Integrity::SignedImmutable)
            .with_ttl(Ttl::Unknown)
            .with_caveat(Caveat::FinancialPci)
            .with_caveat_slug("GDPR")
            .with_jurisdiction("US-CA")
            .with_jurisdiction("eu");

        let mut d_a = Diagram::new("d1", "Payments");
        d_a.add_node(
            Node::database("n-b", "Second Node")
                .with_classification(cls.clone())
                .with_provenance(EntityProvenance::HumanVerified)
                .with_external_resource_id("aws_rds.b")
                .with_external_resource_id("aws_kms.a"),
        );
        d_a.add_node(Node::server("n-a", "First Node"));
        d_a.add_flow(Flow::data("f1", "Write", "n-a", "c1").with_auth_required(true));
        d_a.add_container_stencil(
            ContainerStencil::new("c1", "Vault", "d2").with_port_binding("p1", "f1"),
        );
        d_a.add_policy(
            "multiline.rego",
            "package test\ndeny contains \"quoted \\\"msg\\\"\" if {\n\ttrue\n}\n",
        );

        let mut d_b = Diagram::new("d1", "Payments");
        d_b.add_node(Node::server("n-a", "First Node"));
        d_b.add_node(
            Node::database("n-b", "Second Node")
                .with_classification(cls)
                .with_provenance(EntityProvenance::HumanVerified)
                .with_external_resource_id("aws_kms.a")
                .with_external_resource_id("aws_rds.b"),
        );
        d_b.add_flow(Flow::data("f1", "Write", "n-a", "c1").with_auth_required(true));
        d_b.add_container_stencil(
            ContainerStencil::new("c1", "Vault", "d2").with_port_binding("p1", "f1"),
        );
        d_b.add_policy(
            "multiline.rego",
            "package test\ndeny contains \"quoted \\\"msg\\\"\" if {\n\ttrue\n}\n",
        );

        let mut d2 = Diagram::new("d2", "Vault");
        d2.add_node(Node::database("n-vault", "Vault DB"));
        d2.add_port(DiagramPort::ingress("p1", "Ingress", "n-vault"));

        let mut m1 = Model::new("m1", "Model");
        m1.add_diagram(d_a);
        m1.add_diagram(d2.clone());

        let mut m2 = Model::new("m1", "Model");
        m2.add_diagram(d_b);
        m2.add_diagram(d2);

        let txt1 = model_to_textproto(&m1);
        let txt2 = model_to_textproto(&m2);
        assert_eq!(
            txt1, txt2,
            "canonical textproto must sort entities deterministically"
        );
        assert!(txt1.contains("sensitivity: SENSITIVITY_RESTRICTED"));
        assert!(txt1.contains("ttl: TTL_UNKNOWN"));
        assert!(txt1.contains("caveats: \"financial_pci\""));
        assert!(txt1.contains("caveats: \"gdpr\""));

        let parsed = model_from_textproto(&txt1).expect("parse canonical textproto");
        let wire = encode_model(&parsed);
        let decoded = decode_model(&wire).expect("decode proto");
        let txt_roundtrip = model_to_textproto(&decoded);
        assert_eq!(
            txt1, txt_roundtrip,
            "proto -> textproto -> proto -> textproto must be byte-identical"
        );

        let hand_authored = r#"
            # Hand-authored diagram with comments
            id: "d-hand"
            name: "Hand Authored"
            nodes: <
              id: "n1"
              name: "App" "Service"
              node_type: NODE_TYPE_SERVICE
              external_resource_ids: ["aws_ecs_service.app", "aws_iam_role.app"]
              attributes: {
                classification: {
                  sensitivity: SENSITIVITY_CONFIDENTIAL
                  caveats: ["pii", "sox"]
                }
              }
            >
        "#;
        let parsed_d = diagram_from_textproto(hand_authored).expect("parse flexible textproto");
        assert_eq!(parsed_d.nodes[0].name, "AppService");
        assert_eq!(parsed_d.nodes[0].external_resource_ids.len(), 2);
        let canonical_d = diagram_to_textproto(&parsed_d);
        assert_eq!(
            diagram_to_textproto(&diagram_from_textproto(&canonical_d).unwrap()),
            canonical_d
        );
    }
}
