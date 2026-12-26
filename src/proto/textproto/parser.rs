//! Recursive-descent Google Protobuf TextFormat (`textproto`) parser.

use std::collections::BTreeMap;

use crate::proto::textproto::lexer::{Lexer, Token, TokenKind};
use crate::proto::textproto::TextProtoError;
use crate::proto::{
    ProtoBoundary, ProtoBoundaryAttributes, ProtoBoundaryType, ProtoClassification,
    ProtoContainerPortBinding, ProtoContainerStencil, ProtoDiagram, ProtoDiagramPort,
    ProtoDirection, ProtoEntityProvenance, ProtoFlow, ProtoFlowAttributes, ProtoFlowCategory,
    ProtoFlowType, ProtoGovernance, ProtoGovernanceRule, ProtoImpact, ProtoIntegrity, ProtoLevel,
    ProtoModel, ProtoNode, ProtoNodeAttributes, ProtoNodeType, ProtoOrigin, ProtoPortDirection,
    ProtoRuleTarget, ProtoRuleType, ProtoSensitivity, ProtoTlp, ProtoTtl,
};

macro_rules! parse_msg_fields {
    ($parser:expr, $msg_name:literal, |$p:ident| { $($pat:pat => $body:expr),+ $(,)? }) => {{
        $parser.parse_block(|$p, field, line| match field {
            $($pat => {
                $body;
                Ok(())
            })+
            other => Err(TextProtoError::UnknownField {
                message_name: $msg_name,
                field: other.to_string(),
                line,
            }),
        })
    }};
}

pub(crate) struct Parser {
    tokens: Vec<Token>,
    idx: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, idx: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.idx)
    }

    fn bump(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.idx)?;
        self.idx += 1;
        Some(tok)
    }

    fn current_pos(&self) -> (usize, usize) {
        self.peek()
            .map(|t| (t.line, t.col))
            .or_else(|| self.tokens.last().map(|t| (t.line, t.col)))
            .unwrap_or((1, 1))
    }

    fn skip_field_sep(&mut self) {
        while matches!(
            self.peek().map(|t| &t.kind),
            Some(TokenKind::Comma | TokenKind::Semi)
        ) {
            self.bump();
        }
    }

    fn expect_ident(&mut self) -> Result<(String, usize), TextProtoError> {
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                line,
                ..
            }) => Ok((s.clone(), *line)),
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected field identifier".into(),
            }),
        }
    }

    fn consume_optional_colon(&mut self) -> bool {
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Colon)) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_colon(&mut self) -> Result<(), TextProtoError> {
        if self.consume_optional_colon() {
            Ok(())
        } else {
            let (line, col) = self.current_pos();
            Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected ':' before scalar value".into(),
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, TextProtoError> {
        self.expect_colon()?;
        self.parse_string_value()
    }

    fn parse_string_value(&mut self) -> Result<String, TextProtoError> {
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Str(s),
                ..
            }) => Ok(s.clone()),
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected quoted string".into(),
            }),
        }
    }

    fn parse_repeated_strings(&mut self, out: &mut Vec<String>) -> Result<(), TextProtoError> {
        self.expect_colon()?;
        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBracket)) {
            self.bump();
            while !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                out.push(self.parse_string_value()?);
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                    self.bump();
                } else {
                    break;
                }
            }
            let (line, col) = self.current_pos();
            if !matches!(self.bump().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                return Err(TextProtoError::Syntax {
                    line,
                    col,
                    message: "expected ']'".into(),
                });
            }
            Ok(())
        } else {
            out.push(self.parse_string_value()?);
            Ok(())
        }
    }

    fn parse_bool(&mut self) -> Result<bool, TextProtoError> {
        self.expect_colon()?;
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) => match s.as_str() {
                "true" | "True" | "TRUE" | "t" | "1" => Ok(true),
                "false" | "False" | "FALSE" | "f" | "0" => Ok(false),
                _ => Err(TextProtoError::Syntax {
                    line,
                    col,
                    message: format!("invalid boolean literal '{s}'"),
                }),
            },
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected boolean literal".into(),
            }),
        }
    }

    fn parse_int<T>(&mut self, type_label: &str) -> Result<T, TextProtoError>
    where
        T: std::str::FromStr,
    {
        self.expect_colon()?;
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) => s.parse::<T>().map_err(|_| TextProtoError::Syntax {
                line,
                col,
                message: format!("invalid {type_label} literal '{s}'"),
            }),
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: format!("expected {type_label} literal"),
            }),
        }
    }

    fn parse_i32(&mut self) -> Result<i32, TextProtoError> {
        self.parse_int("int32")
    }

    fn parse_u32(&mut self) -> Result<u32, TextProtoError> {
        self.parse_int("uint32")
    }

    fn parse_enum(
        &mut self,
        field_name: &'static str,
        lookup: fn(&str) -> Option<i32>,
    ) -> Result<i32, TextProtoError> {
        self.expect_colon()?;
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                line,
                ..
            }) => {
                if let Ok(num) = s.parse::<i32>() {
                    Ok(num)
                } else if let Some(val) = lookup(s) {
                    Ok(val)
                } else {
                    Err(TextProtoError::InvalidEnum {
                        field: field_name,
                        value: s.clone(),
                        line: *line,
                    })
                }
            }
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: format!("expected enum identifier for '{field_name}'"),
            }),
        }
    }

    fn parse_block<F>(&mut self, mut body: F) -> Result<(), TextProtoError>
    where
        F: FnMut(&mut Self, &str, usize) -> Result<(), TextProtoError>,
    {
        self.consume_optional_colon();
        let (line, col) = self.current_pos();
        let close = match self.bump().map(|t| &t.kind) {
            Some(TokenKind::LBrace) => TokenKind::RBrace,
            Some(TokenKind::LAngle) => TokenKind::RAngle,
            _ => {
                return Err(TextProtoError::Syntax {
                    line,
                    col,
                    message: "expected '{' or '<' to open message block".into(),
                });
            }
        };

        loop {
            self.skip_field_sep();
            if self.peek().map(|t| &t.kind) == Some(&close) {
                self.bump();
                return Ok(());
            }
            if self.peek().is_none() {
                let (l, c) = self.current_pos();
                return Err(TextProtoError::Syntax {
                    line: l,
                    col: c,
                    message: "unclosed message block".into(),
                });
            }
            let (field, fline) = self.expect_ident()?;
            body(self, &field, fline)?;
        }
    }

    fn parse_map_entry(
        &mut self,
        map: &mut BTreeMap<String, String>,
    ) -> Result<(), TextProtoError> {
        let mut key = String::new();
        let mut val = String::new();
        parse_msg_fields!(self, "MapEntry", |p| {
            "key" => key = p.parse_string()?,
            "value" => val = p.parse_string()?,
        })?;
        map.insert(key, val);
        Ok(())
    }

    fn parse_classification(&mut self) -> Result<ProtoClassification, TextProtoError> {
        let mut cls = ProtoClassification::default();
        parse_msg_fields!(self, "Classification", |p| {
            "sensitivity" => cls.sensitivity = p.parse_enum("sensitivity", ProtoSensitivity::parse_textproto)?,
            "integrity" => cls.integrity = p.parse_enum("integrity", ProtoIntegrity::parse_textproto)?,
            "impact" => cls.impact = p.parse_enum("impact", ProtoImpact::parse_textproto)?,
            "origin" => cls.origin = p.parse_enum("origin", ProtoOrigin::parse_textproto)?,
            "tlp" => cls.tlp = p.parse_enum("tlp", ProtoTlp::parse_textproto)?,
            "ttl" => cls.ttl = p.parse_enum("ttl", ProtoTtl::parse_textproto)?,
            "caveats" => p.parse_repeated_strings(&mut cls.caveats)?,
            "jurisdictions" => p.parse_repeated_strings(&mut cls.jurisdictions)?,
        })?;
        Ok(cls)
    }

    fn parse_diagram_field(
        &mut self,
        d: &mut ProtoDiagram,
        field: &str,
        line: usize,
    ) -> Result<(), TextProtoError> {
        match field {
            "id" => d.id = self.parse_string()?,
            "name" => d.name = self.parse_string()?,
            "description" => d.description = self.parse_string()?,
            "legacy_classification" => d.legacy_classification = self.parse_u32()?,
            "classification" => d.classification = Some(self.parse_classification()?),
            "nodes" => {
                let mut n = ProtoNode::default();
                parse_msg_fields!(self, "Node", |p| {
                    "id" => n.id = p.parse_string()?,
                    "name" => n.name = p.parse_string()?,
                    "node_type" => n.node_type = p.parse_enum("node_type", ProtoNodeType::parse_textproto)?,
                    "other_node_type" => n.other_node_type = p.parse_string()?,
                    "provenance" => n.provenance = p.parse_enum("provenance", ProtoEntityProvenance::parse_textproto)?,
                    "external_resource_ids" => p.parse_repeated_strings(&mut n.external_resource_ids)?,
                    "boundary_ids" => p.parse_repeated_strings(&mut n.boundary_ids)?,
                    "attributes" => {
                        let mut a = ProtoNodeAttributes::default();
                        parse_msg_fields!(p, "NodeAttributes", |p| {
                            "legacy_classification" => a.legacy_classification = p.parse_u32()?,
                            "classification" => a.classification = Some(p.parse_classification()?),
                            "authorized_users" => p.parse_repeated_strings(&mut a.authorized_users)?,
                            "description" => a.description = p.parse_string()?,
                            "custom" => p.parse_map_entry(&mut a.custom)?,
                        })?;
                        n.attributes = Some(a);
                    },
                })?;
                d.nodes.push(n);
            }
            "flows" => {
                let mut f = ProtoFlow::default();
                parse_msg_fields!(self, "Flow", |p| {
                    "id" => f.id = p.parse_string()?,
                    "name" => f.name = p.parse_string()?,
                    "flow_type" => f.flow_type = p.parse_enum("flow_type", ProtoFlowType::parse_textproto)?,
                    "source" => f.source = p.parse_string()?,
                    "target" => f.target = p.parse_string()?,
                    "provenance" => f.provenance = p.parse_enum("provenance", ProtoEntityProvenance::parse_textproto)?,
                    "external_resource_ids" => p.parse_repeated_strings(&mut f.external_resource_ids)?,
                    "attributes" => {
                        let mut a = ProtoFlowAttributes::default();
                        parse_msg_fields!(p, "FlowAttributes", |p| {
                            "direction" => a.direction = p.parse_enum("direction", ProtoDirection::parse_textproto)?,
                            "auth_required" => a.auth_required = p.parse_bool()?,
                            "authorized_users" => p.parse_repeated_strings(&mut a.authorized_users)?,
                            "legacy_classification" => a.legacy_classification = p.parse_u32()?,
                            "classification" => a.classification = Some(p.parse_classification()?),
                            "categories" => {
                                let mut cat = ProtoFlowCategory::default();
                                parse_msg_fields!(p, "FlowCategory", |p| {
                                    "value" => cat.value = p.parse_i32()?,
                                    "label" => cat.label = p.parse_string()?,
                                })?;
                                a.categories.push(cat);
                            },
                            "description" => a.description = p.parse_string()?,
                            "custom" => p.parse_map_entry(&mut a.custom)?,
                        })?;
                        f.attributes = Some(a);
                    },
                })?;
                d.flows.push(f);
            }
            "boundaries" => {
                let mut b = ProtoBoundary::default();
                parse_msg_fields!(self, "Boundary", |p| {
                    "id" => b.id = p.parse_string()?,
                    "name" => b.name = p.parse_string()?,
                    "boundary_type" => b.boundary_type = p.parse_enum("boundary_type", ProtoBoundaryType::parse_textproto)?,
                    "parent_boundary_id" => b.parent_boundary_id = p.parse_string()?,
                    "provenance" => b.provenance = p.parse_enum("provenance", ProtoEntityProvenance::parse_textproto)?,
                    "external_resource_ids" => p.parse_repeated_strings(&mut b.external_resource_ids)?,
                    "attributes" => {
                        let mut a = ProtoBoundaryAttributes::default();
                        parse_msg_fields!(p, "BoundaryAttributes", |p| {
                            "legacy_classification" => a.legacy_classification = p.parse_u32()?,
                            "classification" => a.classification = Some(p.parse_classification()?),
                            "description" => a.description = p.parse_string()?,
                            "custom" => p.parse_map_entry(&mut a.custom)?,
                        })?;
                        b.attributes = Some(a);
                    },
                })?;
                d.boundaries.push(b);
            }
            "container_stencils" => {
                let mut c = ProtoContainerStencil::default();
                parse_msg_fields!(self, "ContainerStencil", |p| {
                    "id" => c.id = p.parse_string()?,
                    "name" => c.name = p.parse_string()?,
                    "description" => c.description = p.parse_string()?,
                    "target_diagram_id" => c.target_diagram_id = p.parse_string()?,
                    "legacy_classification" => c.legacy_classification = p.parse_u32()?,
                    "classification" => c.classification = Some(p.parse_classification()?),
                    "provenance" => c.provenance = p.parse_enum("provenance", ProtoEntityProvenance::parse_textproto)?,
                    "external_resource_ids" => p.parse_repeated_strings(&mut c.external_resource_ids)?,
                    "boundary_ids" => p.parse_repeated_strings(&mut c.boundary_ids)?,
                    "port_bindings" => {
                        let mut pb = ProtoContainerPortBinding::default();
                        parse_msg_fields!(p, "ContainerPortBinding", |p| {
                            "container_port_id" => pb.container_port_id = p.parse_string()?,
                            "parent_flow_id" => pb.parent_flow_id = p.parse_string()?,
                        })?;
                        c.port_bindings.push(pb);
                    },
                    "custom" => p.parse_map_entry(&mut c.custom)?,
                })?;
                d.container_stencils.push(c);
            }
            "ports" => {
                let mut port = ProtoDiagramPort::default();
                parse_msg_fields!(self, "DiagramPort", |p| {
                    "id" => port.id = p.parse_string()?,
                    "name" => port.name = p.parse_string()?,
                    "direction" => port.direction = p.parse_enum("direction", ProtoPortDirection::parse_textproto)?,
                    "internal_node_id" => port.internal_node_id = p.parse_string()?,
                })?;
                d.ports.push(port);
            }
            "policies" => self.parse_map_entry(&mut d.policies)?,
            "governance" => {
                let mut gov = ProtoGovernance::default();
                parse_msg_fields!(self, "Governance", |p| {
                    "level" => gov.level = p.parse_enum("level", ProtoLevel::parse_textproto)?,
                    "rules" => {
                        let mut r = ProtoGovernanceRule::default();
                        parse_msg_fields!(p, "GovernanceRule", |p| {
                            "rule_type" => r.rule_type = p.parse_enum("rule_type", ProtoRuleType::parse_textproto)?,
                            "policy" => r.policy = p.parse_string()?,
                            "legacy_node_classification" => {
                                r.target = Some(ProtoRuleTarget::LegacyNodeClassification(p.parse_u32()?));
                            },
                            "node_classification" => {
                                r.target = Some(ProtoRuleTarget::NodeClassification(p.parse_classification()?));
                            },
                            "flow_type" => {
                                r.target = Some(ProtoRuleTarget::FlowType(
                                    p.parse_enum("flow_type", ProtoFlowType::parse_textproto)?,
                                ));
                            },
                            "flow_category" => {
                                r.target = Some(ProtoRuleTarget::FlowCategory(p.parse_i32()?));
                            },
                            "boundary_type" => {
                                r.target = Some(ProtoRuleTarget::BoundaryType(
                                    p.parse_enum("boundary_type", ProtoBoundaryType::parse_textproto)?,
                                ));
                            },
                        })?;
                        gov.rules.push(r);
                    },
                })?;
                d.governance.push(gov);
            }
            "custom" => self.parse_map_entry(&mut d.custom)?,
            other => {
                return Err(TextProtoError::UnknownField {
                    message_name: "Diagram",
                    field: other.to_string(),
                    line,
                })
            }
        }
        Ok(())
    }
}

/// Parses Google Protobuf TextFormat (`textproto`) into a `ProtoDiagram`.
pub fn parse_diagram(text: &str) -> Result<ProtoDiagram, TextProtoError> {
    let tokens = Lexer::new(text).tokenize()?;
    let mut parser = Parser::new(tokens);
    let mut diagram = ProtoDiagram::default();
    while parser.peek().is_some() {
        parser.skip_field_sep();
        if parser.peek().is_none() {
            break;
        }
        let (field, line) = parser.expect_ident()?;
        parser.parse_diagram_field(&mut diagram, &field, line)?;
    }
    Ok(diagram)
}

/// Parses Google Protobuf TextFormat (`textproto`) into a `ProtoModel`.
pub fn parse_model(text: &str) -> Result<ProtoModel, TextProtoError> {
    let tokens = Lexer::new(text).tokenize()?;
    let mut parser = Parser::new(tokens);
    let mut model = ProtoModel::default();
    while parser.peek().is_some() {
        parser.skip_field_sep();
        if parser.peek().is_none() {
            break;
        }
        let (field, line) = parser.expect_ident()?;
        match field.as_str() {
            "id" => model.id = parser.parse_string()?,
            "name" => model.name = parser.parse_string()?,
            "description" => model.description = parser.parse_string()?,
            "legacy_classification" => model.legacy_classification = parser.parse_u32()?,
            "classification" => model.classification = Some(parser.parse_classification()?),
            "diagrams" => {
                let mut d = ProtoDiagram::default();
                parser.parse_block(|p, df, dline| p.parse_diagram_field(&mut d, df, dline))?;
                model.diagrams.push(d);
            }
            "entry_points" => parser.parse_map_entry(&mut model.entry_points)?,
            "policies" => parser.parse_map_entry(&mut model.policies)?,
            other => {
                return Err(TextProtoError::UnknownField {
                    message_name: "Model",
                    field: other.to_string(),
                    line,
                })
            }
        }
    }
    Ok(model)
}
