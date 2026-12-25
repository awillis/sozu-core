//! Self-contained, zero-`protoc` Google Protobuf TextFormat (`textproto`) parser
//! and canonical deterministic formatter for `ProtoModel` and `ProtoDiagram`.
//!
//! Designed for Git VCS workflows (`*.sozu.textproto`):
//! - 2-space indentation, proto3 default omission, sorted `BTreeMap` entries,
//!   and deterministic ID/slug sorting for entity & tag slices.
//! - Byte-for-byte deterministic round-trips (`proto -> textproto -> proto -> textproto`).

use std::collections::BTreeMap;

use thiserror::Error;

use crate::core::classification::normalize_slug;
use crate::proto::{
    ProtoBoundary, ProtoBoundaryAttributes, ProtoBoundaryType, ProtoClassification,
    ProtoContainerPortBinding, ProtoContainerStencil, ProtoDiagram, ProtoDiagramPort,
    ProtoDirection, ProtoEntityProvenance, ProtoFlow, ProtoFlowAttributes, ProtoFlowCategory,
    ProtoFlowType, ProtoGovernance, ProtoGovernanceRule, ProtoImpact, ProtoIntegrity, ProtoLevel,
    ProtoModel, ProtoNode, ProtoNodeAttributes, ProtoNodeType, ProtoOrigin, ProtoPortDirection,
    ProtoRuleTarget, ProtoRuleType, ProtoSensitivity, ProtoTlp, ProtoTtl,
};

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

// ============================================================================
// Canonical Formatter
// ============================================================================

struct TextWriter {
    buf: String,
    indent: usize,
}

impl TextWriter {
    fn new() -> Self {
        Self {
            buf: String::new(),
            indent: 0,
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.buf.push_str("  ");
        }
    }

    fn str_field(&mut self, name: &str, val: &str) {
        if !val.is_empty() {
            self.write_indent();
            self.buf.push_str(name);
            self.buf.push_str(": ");
            self.write_escaped_str(val);
            self.buf.push('\n');
        }
    }

    fn str_field_always(&mut self, name: &str, val: &str) {
        self.write_indent();
        self.buf.push_str(name);
        self.buf.push_str(": ");
        self.write_escaped_str(val);
        self.buf.push('\n');
    }

    fn bool_field(&mut self, name: &str, val: bool) {
        if val {
            self.write_indent();
            self.buf.push_str(name);
            self.buf.push_str(": true\n");
        }
    }

    fn i32_field(&mut self, name: &str, val: i32) {
        if val != 0 {
            self.write_indent();
            self.buf.push_str(name);
            self.buf.push_str(": ");
            self.buf.push_str(&val.to_string());
            self.buf.push('\n');
        }
    }

    fn enum_field(&mut self, name: &str, val: i32, sym: fn(i32) -> Option<&'static str>) {
        if val != 0 {
            self.write_indent();
            self.buf.push_str(name);
            self.buf.push_str(": ");
            if let Some(s) = sym(val) {
                self.buf.push_str(s);
            } else {
                self.buf.push_str(&val.to_string());
            }
            self.buf.push('\n');
        }
    }

    fn sorted_str_slice(&mut self, name: &str, items: &[String], normalize: bool) {
        let mut sorted: Vec<String> = if normalize {
            items.iter().filter_map(|s| normalize_slug(s)).collect()
        } else {
            items.iter().filter(|s| !s.is_empty()).cloned().collect()
        };
        sorted.sort();
        sorted.dedup();
        for item in sorted {
            self.str_field_always(name, &item);
        }
    }

    fn str_slice_preserve_order(&mut self, name: &str, items: &[String]) {
        for item in items {
            self.str_field_always(name, item);
        }
    }

    fn map_str_str(&mut self, name: &str, map: &BTreeMap<String, String>) {
        for (k, v) in map {
            self.block(name, |w| {
                w.str_field_always("key", k);
                w.str_field_always("value", v);
            });
        }
    }

    fn block<F: FnOnce(&mut Self)>(&mut self, name: &str, f: F) {
        self.write_indent();
        self.buf.push_str(name);
        self.buf.push_str(" {\n");
        self.indent += 1;
        f(self);
        self.indent -= 1;
        self.write_indent();
        self.buf.push_str("}\n");
    }

    fn write_escaped_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 || c == '\x7f' => {
                    let b = c as u8;
                    self.buf.push_str(&format!("\\{:03o}", b));
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }
}

fn is_classification_empty(c: &ProtoClassification) -> bool {
    c.sensitivity == 0
        && c.integrity == 0
        && c.impact == 0
        && c.origin == 0
        && c.tlp == 0
        && c.ttl == 0
        && c.caveats.is_empty()
        && c.jurisdictions.is_empty()
}

fn write_classification(w: &mut TextWriter, field: &str, legacy: u32, cls: &Option<ProtoClassification>) {
    let effective = match cls {
        Some(c) if legacy != 0 => {
            let merged = crate::proto::decode_classification_fields(legacy, Some(c.clone()))
                .unwrap_or_default();
            crate::proto::opt_proto_classification(&merged)
        }
        Some(c) if !is_classification_empty(c) => Some(c.clone()),
        _ if legacy != 0 => {
            let migrated = crate::core::classification::Classification::from_legacy_u32(legacy);
            crate::proto::opt_proto_classification(&migrated)
        }
        _ => None,
    };

    if let Some(c) = effective {
        if !is_classification_empty(&c) {
            w.block(field, |w| {
                w.enum_field("sensitivity", c.sensitivity, sensitivity_name);
                w.enum_field("integrity", c.integrity, integrity_name);
                w.enum_field("impact", c.impact, impact_name);
                w.enum_field("origin", c.origin, origin_name);
                w.enum_field("tlp", c.tlp, tlp_name);
                w.enum_field("ttl", c.ttl, ttl_name);
                w.sorted_str_slice("caveats", &c.caveats, true);
                w.sorted_str_slice("jurisdictions", &c.jurisdictions, true);
            });
        }
    }
}

fn write_diagram_fields(w: &mut TextWriter, d: &ProtoDiagram) {
    w.str_field("id", &d.id);
    w.str_field("name", &d.name);
    w.str_field("description", &d.description);
    write_classification(w, "classification", d.legacy_classification, &d.classification);

    let mut nodes = d.nodes.clone();
    nodes.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for n in &nodes {
        w.block("nodes", |w| {
            w.str_field("id", &n.id);
            w.str_field("name", &n.name);
            w.enum_field("node_type", n.node_type, node_type_name);
            w.str_field("other_node_type", &n.other_node_type);
            w.enum_field("provenance", n.provenance, provenance_name);
            w.sorted_str_slice("external_resource_ids", &n.external_resource_ids, false);
            w.sorted_str_slice("boundary_ids", &n.boundary_ids, false);
            if let Some(attr) = &n.attributes {
                let has_cls = attr.legacy_classification != 0
                    || attr
                        .classification
                        .as_ref()
                        .is_some_and(|c| !is_classification_empty(c));
                if has_cls
                    || !attr.authorized_users.is_empty()
                    || !attr.description.is_empty()
                    || !attr.custom.is_empty()
                {
                    w.block("attributes", |w| {
                        write_classification(
                            w,
                            "classification",
                            attr.legacy_classification,
                            &attr.classification,
                        );
                        w.str_slice_preserve_order("authorized_users", &attr.authorized_users);
                        w.str_field("description", &attr.description);
                        w.map_str_str("custom", &attr.custom);
                    });
                }
            }
        });
    }

    let mut flows = d.flows.clone();
    flows.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for f in &flows {
        w.block("flows", |w| {
            w.str_field("id", &f.id);
            w.str_field("name", &f.name);
            w.enum_field("flow_type", f.flow_type, flow_type_name);
            w.str_field("source", &f.source);
            w.str_field("target", &f.target);
            w.enum_field("provenance", f.provenance, provenance_name);
            w.sorted_str_slice("external_resource_ids", &f.external_resource_ids, false);
            if let Some(attr) = &f.attributes {
                let has_cls = attr.legacy_classification != 0
                    || attr
                        .classification
                        .as_ref()
                        .is_some_and(|c| !is_classification_empty(c));
                let non_default_dir =
                    attr.direction != 0 && attr.direction != ProtoDirection::Inbound as i32;
                if non_default_dir
                    || attr.auth_required
                    || !attr.authorized_users.is_empty()
                    || has_cls
                    || !attr.categories.is_empty()
                    || !attr.description.is_empty()
                    || !attr.custom.is_empty()
                {
                    w.block("attributes", |w| {
                        if non_default_dir {
                            w.enum_field("direction", attr.direction, direction_name);
                        }
                        w.bool_field("auth_required", attr.auth_required);
                        w.str_slice_preserve_order("authorized_users", &attr.authorized_users);
                        write_classification(
                            w,
                            "classification",
                            attr.legacy_classification,
                            &attr.classification,
                        );
                        for cat in &attr.categories {
                            w.block("categories", |w| {
                                w.i32_field("value", cat.value);
                                w.str_field("label", &cat.label);
                            });
                        }
                        w.str_field("description", &attr.description);
                        w.map_str_str("custom", &attr.custom);
                    });
                }
            }
        });
    }

    let mut boundaries = d.boundaries.clone();
    boundaries.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for b in &boundaries {
        w.block("boundaries", |w| {
            w.str_field("id", &b.id);
            w.str_field("name", &b.name);
            w.enum_field("boundary_type", b.boundary_type, boundary_type_name);
            w.str_field("parent_boundary_id", &b.parent_boundary_id);
            w.enum_field("provenance", b.provenance, provenance_name);
            w.sorted_str_slice("external_resource_ids", &b.external_resource_ids, false);
            if let Some(attr) = &b.attributes {
                let has_cls = attr.legacy_classification != 0
                    || attr
                        .classification
                        .as_ref()
                        .is_some_and(|c| !is_classification_empty(c));
                if has_cls || !attr.description.is_empty() || !attr.custom.is_empty() {
                    w.block("attributes", |w| {
                        write_classification(
                            w,
                            "classification",
                            attr.legacy_classification,
                            &attr.classification,
                        );
                        w.str_field("description", &attr.description);
                        w.map_str_str("custom", &attr.custom);
                    });
                }
            }
        });
    }

    let mut containers = d.container_stencils.clone();
    containers.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for c in &containers {
        w.block("container_stencils", |w| {
            w.str_field("id", &c.id);
            w.str_field("name", &c.name);
            w.str_field("description", &c.description);
            w.str_field("target_diagram_id", &c.target_diagram_id);
            write_classification(
                w,
                "classification",
                c.legacy_classification,
                &c.classification,
            );
            w.enum_field("provenance", c.provenance, provenance_name);
            w.sorted_str_slice("external_resource_ids", &c.external_resource_ids, false);
            w.sorted_str_slice("boundary_ids", &c.boundary_ids, false);
            let mut bindings = c.port_bindings.clone();
            bindings.sort_by(|a, b| {
                (&a.container_port_id, &a.parent_flow_id)
                    .cmp(&(&b.container_port_id, &b.parent_flow_id))
            });
            for pb in &bindings {
                w.block("port_bindings", |w| {
                    w.str_field("container_port_id", &pb.container_port_id);
                    w.str_field("parent_flow_id", &pb.parent_flow_id);
                });
            }
            w.map_str_str("custom", &c.custom);
        });
    }

    let mut ports = d.ports.clone();
    ports.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for p in &ports {
        w.block("ports", |w| {
            w.str_field("id", &p.id);
            w.str_field("name", &p.name);
            w.enum_field("direction", p.direction, port_direction_name);
            w.str_field("internal_node_id", &p.internal_node_id);
        });
    }

    w.map_str_str("policies", &d.policies);

    for gov in &d.governance {
        w.block("governance", |w| {
            w.enum_field("level", gov.level, level_name);
            for rule in &gov.rules {
                w.block("rules", |w| {
                    w.enum_field("rule_type", rule.rule_type, rule_type_name);
                    w.str_field("policy", &rule.policy);
                    match &rule.target {
                        Some(ProtoRuleTarget::LegacyNodeClassification(raw)) => {
                            write_classification(w, "node_classification", *raw, &None);
                        }
                        Some(ProtoRuleTarget::NodeClassification(cls)) => {
                            if is_classification_empty(cls) {
                                w.block("node_classification", |_| {});
                            } else {
                                write_classification(
                                    w,
                                    "node_classification",
                                    0,
                                    &Some(cls.clone()),
                                );
                            }
                        }
                        Some(ProtoRuleTarget::FlowType(ft)) => {
                            w.enum_field("flow_type", *ft, flow_type_name);
                        }
                        Some(ProtoRuleTarget::FlowCategory(cat)) => {
                            w.write_indent();
                            w.buf.push_str(&format!("flow_category: {cat}\n"));
                        }
                        Some(ProtoRuleTarget::BoundaryType(bt)) => {
                            w.enum_field("boundary_type", *bt, boundary_type_name);
                        }
                        None => {}
                    }
                });
            }
        });
    }

    w.map_str_str("custom", &d.custom);
}

/// Formats a `ProtoDiagram` into canonical sorted Protobuf TextFormat (`textproto`).
pub fn format_diagram(diagram: &ProtoDiagram) -> String {
    let mut w = TextWriter::new();
    write_diagram_fields(&mut w, diagram);
    w.buf
}

/// Formats a `ProtoModel` into canonical sorted Protobuf TextFormat (`textproto`).
pub fn format_model(model: &ProtoModel) -> String {
    let mut w = TextWriter::new();
    w.str_field("id", &model.id);
    w.str_field("name", &model.name);
    w.str_field("description", &model.description);
    write_classification(
        &mut w,
        "classification",
        model.legacy_classification,
        &model.classification,
    );

    let mut diagrams = model.diagrams.clone();
    diagrams.sort_by(|a, b| (&a.id, &a.name).cmp(&(&b.id, &b.name)));
    for d in &diagrams {
        w.block("diagrams", |w| write_diagram_fields(w, d));
    }

    w.map_str_str("entry_points", &model.entry_points);
    w.map_str_str("policies", &model.policies);
    w.buf
}

// ============================================================================
// Parser (Google Protobuf TextFormat Compatible)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String),
    Colon,
    LBrace,
    RBrace,
    LAngle,
    RAngle,
    LBracket,
    RBracket,
    Comma,
    Semi,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
    col: usize,
}

struct Lexer<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#') {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token>, TextProtoError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let line = self.line;
            let col = self.col;
            let Some(b) = self.peek() else { break };

            let kind = match b {
                b':' => {
                    self.bump();
                    TokenKind::Colon
                }
                b'{' => {
                    self.bump();
                    TokenKind::LBrace
                }
                b'}' => {
                    self.bump();
                    TokenKind::RBrace
                }
                b'<' => {
                    self.bump();
                    TokenKind::LAngle
                }
                b'>' => {
                    self.bump();
                    TokenKind::RAngle
                }
                b'[' => {
                    self.bump();
                    TokenKind::LBracket
                }
                b']' => {
                    self.bump();
                    TokenKind::RBracket
                }
                b',' => {
                    self.bump();
                    TokenKind::Comma
                }
                b';' => {
                    self.bump();
                    TokenKind::Semi
                }
                b'"' | b'\'' => {
                    // Concatenate adjacent string literals per TextFormat spec
                    let mut raw_bytes = Vec::new();
                    loop {
                        let q = self.bump().unwrap();
                        self.read_quoted_bytes(q, line, col, &mut raw_bytes)?;
                        self.skip_ws_and_comments();
                        if matches!(self.peek(), Some(b'"') | Some(b'\'')) {
                            continue;
                        }
                        break;
                    }
                    let s = String::from_utf8(raw_bytes)
                        .map_err(|_| TextProtoError::InvalidUtf8 { line })?;
                    TokenKind::Str(s)
                }
                c if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'+' => {
                    let mut s = String::new();
                    while let Some(ch) = self.peek() {
                        if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'-' || ch == b'+' {
                            s.push(ch as char);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    TokenKind::Ident(s)
                }
                other => {
                    return Err(TextProtoError::Syntax {
                        line,
                        col,
                        message: format!("unexpected character {:?}", other as char),
                    });
                }
            };

            tokens.push(Token { kind, line, col });
        }
        Ok(tokens)
    }

    fn read_quoted_bytes(
        &mut self,
        quote: u8,
        start_line: usize,
        start_col: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), TextProtoError> {
        loop {
            let Some(b) = self.bump() else {
                return Err(TextProtoError::Syntax {
                    line: start_line,
                    col: start_col,
                    message: "unterminated string literal".into(),
                });
            };
            if b == quote {
                return Ok(());
            }
            if b == b'\n' {
                return Err(TextProtoError::Syntax {
                    line: self.line,
                    col: self.col,
                    message: "unquoted newline inside string literal".into(),
                });
            }
            if b != b'\\' {
                out.push(b);
                continue;
            }
            let Some(esc) = self.bump() else {
                return Err(TextProtoError::Syntax {
                    line: self.line,
                    col: self.col,
                    message: "incomplete escape sequence".into(),
                });
            };
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'\'' => out.push(b'\''),
                b'?' => out.push(b'?'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'x' | b'X' => {
                    let mut val = 0u8;
                    let mut digits = 0;
                    while digits < 2 {
                        if let Some(d) = self.peek().and_then(hex_digit) {
                            self.bump();
                            val = (val << 4) | d;
                            digits += 1;
                        } else {
                            break;
                        }
                    }
                    if digits == 0 {
                        return Err(TextProtoError::Syntax {
                            line: self.line,
                            col: self.col,
                            message: "invalid \\x escape".into(),
                        });
                    }
                    out.push(val);
                }
                d @ b'0'..=b'7' => {
                    let mut val = (d - b'0') as u16;
                    for _ in 0..2 {
                        if let Some(od @ b'0'..=b'7') = self.peek() {
                            self.bump();
                            val = (val * 8) + (od - b'0') as u16;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8);
                }
                other => out.push(other),
            }
        }
    }
}

const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct Parser {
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

    fn parse_i32(&mut self) -> Result<i32, TextProtoError> {
        self.expect_colon()?;
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) => s.parse::<i32>().map_err(|_| TextProtoError::Syntax {
                line,
                col,
                message: format!("invalid int32 literal '{s}'"),
            }),
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected integer literal".into(),
            }),
        }
    }

    fn parse_u32(&mut self) -> Result<u32, TextProtoError> {
        self.expect_colon()?;
        let (line, col) = self.current_pos();
        match self.bump() {
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) => s.parse::<u32>().map_err(|_| TextProtoError::Syntax {
                line,
                col,
                message: format!("invalid uint32 literal '{s}'"),
            }),
            _ => Err(TextProtoError::Syntax {
                line,
                col,
                message: "expected unsigned integer literal".into(),
            }),
        }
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
        self.parse_block(|p, field, line| match field {
            "key" => {
                key = p.parse_string()?;
                Ok(())
            }
            "value" => {
                val = p.parse_string()?;
                Ok(())
            }
            other => Err(TextProtoError::UnknownField {
                message_name: "MapEntry",
                field: other.to_string(),
                line,
            }),
        })?;
        map.insert(key, val);
        Ok(())
    }

    fn parse_classification(&mut self) -> Result<ProtoClassification, TextProtoError> {
        let mut cls = ProtoClassification::default();
        self.parse_block(|p, field, line| match field {
            "sensitivity" => {
                cls.sensitivity = p.parse_enum("sensitivity", parse_sensitivity)?;
                Ok(())
            }
            "integrity" => {
                cls.integrity = p.parse_enum("integrity", parse_integrity)?;
                Ok(())
            }
            "impact" => {
                cls.impact = p.parse_enum("impact", parse_impact)?;
                Ok(())
            }
            "origin" => {
                cls.origin = p.parse_enum("origin", parse_origin)?;
                Ok(())
            }
            "tlp" => {
                cls.tlp = p.parse_enum("tlp", parse_tlp)?;
                Ok(())
            }
            "ttl" => {
                cls.ttl = p.parse_enum("ttl", parse_ttl)?;
                Ok(())
            }
            "caveats" => p.parse_repeated_strings(&mut cls.caveats),
            "jurisdictions" => p.parse_repeated_strings(&mut cls.jurisdictions),
            other => Err(TextProtoError::UnknownField {
                message_name: "Classification",
                field: other.to_string(),
                line,
            }),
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
                self.parse_block(|p, nf, nline| match nf {
                    "id" => {
                        n.id = p.parse_string()?;
                        Ok(())
                    }
                    "name" => {
                        n.name = p.parse_string()?;
                        Ok(())
                    }
                    "node_type" => {
                        n.node_type = p.parse_enum("node_type", parse_node_type)?;
                        Ok(())
                    }
                    "other_node_type" => {
                        n.other_node_type = p.parse_string()?;
                        Ok(())
                    }
                    "provenance" => {
                        n.provenance = p.parse_enum("provenance", parse_provenance)?;
                        Ok(())
                    }
                    "external_resource_ids" => {
                        p.parse_repeated_strings(&mut n.external_resource_ids)
                    }
                    "boundary_ids" => p.parse_repeated_strings(&mut n.boundary_ids),
                    "attributes" => {
                        let mut a = ProtoNodeAttributes::default();
                        p.parse_block(|p, af, aline| match af {
                            "legacy_classification" => {
                                a.legacy_classification = p.parse_u32()?;
                                Ok(())
                            }
                            "classification" => {
                                a.classification = Some(p.parse_classification()?);
                                Ok(())
                            }
                            "authorized_users" => p.parse_repeated_strings(&mut a.authorized_users),
                            "description" => {
                                a.description = p.parse_string()?;
                                Ok(())
                            }
                            "custom" => p.parse_map_entry(&mut a.custom),
                            other => Err(TextProtoError::UnknownField {
                                message_name: "NodeAttributes",
                                field: other.to_string(),
                                line: aline,
                            }),
                        })?;
                        n.attributes = Some(a);
                        Ok(())
                    }
                    other => Err(TextProtoError::UnknownField {
                        message_name: "Node",
                        field: other.to_string(),
                        line: nline,
                    }),
                })?;
                d.nodes.push(n);
            }
            "flows" => {
                let mut f = ProtoFlow::default();
                self.parse_block(|p, ff, fline| match ff {
                    "id" => {
                        f.id = p.parse_string()?;
                        Ok(())
                    }
                    "name" => {
                        f.name = p.parse_string()?;
                        Ok(())
                    }
                    "flow_type" => {
                        f.flow_type = p.parse_enum("flow_type", parse_flow_type)?;
                        Ok(())
                    }
                    "source" => {
                        f.source = p.parse_string()?;
                        Ok(())
                    }
                    "target" => {
                        f.target = p.parse_string()?;
                        Ok(())
                    }
                    "provenance" => {
                        f.provenance = p.parse_enum("provenance", parse_provenance)?;
                        Ok(())
                    }
                    "external_resource_ids" => {
                        p.parse_repeated_strings(&mut f.external_resource_ids)
                    }
                    "attributes" => {
                        let mut a = ProtoFlowAttributes::default();
                        p.parse_block(|p, af, aline| match af {
                            "direction" => {
                                a.direction = p.parse_enum("direction", parse_direction)?;
                                Ok(())
                            }
                            "auth_required" => {
                                a.auth_required = p.parse_bool()?;
                                Ok(())
                            }
                            "authorized_users" => p.parse_repeated_strings(&mut a.authorized_users),
                            "legacy_classification" => {
                                a.legacy_classification = p.parse_u32()?;
                                Ok(())
                            }
                            "classification" => {
                                a.classification = Some(p.parse_classification()?);
                                Ok(())
                            }
                            "categories" => {
                                let mut cat = ProtoFlowCategory::default();
                                p.parse_block(|p, cf, cline| match cf {
                                    "value" => {
                                        cat.value = p.parse_i32()?;
                                        Ok(())
                                    }
                                    "label" => {
                                        cat.label = p.parse_string()?;
                                        Ok(())
                                    }
                                    other => Err(TextProtoError::UnknownField {
                                        message_name: "FlowCategory",
                                        field: other.to_string(),
                                        line: cline,
                                    }),
                                })?;
                                a.categories.push(cat);
                                Ok(())
                            }
                            "description" => {
                                a.description = p.parse_string()?;
                                Ok(())
                            }
                            "custom" => p.parse_map_entry(&mut a.custom),
                            other => Err(TextProtoError::UnknownField {
                                message_name: "FlowAttributes",
                                field: other.to_string(),
                                line: aline,
                            }),
                        })?;
                        f.attributes = Some(a);
                        Ok(())
                    }
                    other => Err(TextProtoError::UnknownField {
                        message_name: "Flow",
                        field: other.to_string(),
                        line: fline,
                    }),
                })?;
                d.flows.push(f);
            }
            "boundaries" => {
                let mut b = ProtoBoundary::default();
                self.parse_block(|p, bf, bline| match bf {
                    "id" => {
                        b.id = p.parse_string()?;
                        Ok(())
                    }
                    "name" => {
                        b.name = p.parse_string()?;
                        Ok(())
                    }
                    "boundary_type" => {
                        b.boundary_type = p.parse_enum("boundary_type", parse_boundary_type)?;
                        Ok(())
                    }
                    "parent_boundary_id" => {
                        b.parent_boundary_id = p.parse_string()?;
                        Ok(())
                    }
                    "provenance" => {
                        b.provenance = p.parse_enum("provenance", parse_provenance)?;
                        Ok(())
                    }
                    "external_resource_ids" => {
                        p.parse_repeated_strings(&mut b.external_resource_ids)
                    }
                    "attributes" => {
                        let mut a = ProtoBoundaryAttributes::default();
                        p.parse_block(|p, af, aline| match af {
                            "legacy_classification" => {
                                a.legacy_classification = p.parse_u32()?;
                                Ok(())
                            }
                            "classification" => {
                                a.classification = Some(p.parse_classification()?);
                                Ok(())
                            }
                            "description" => {
                                a.description = p.parse_string()?;
                                Ok(())
                            }
                            "custom" => p.parse_map_entry(&mut a.custom),
                            other => Err(TextProtoError::UnknownField {
                                message_name: "BoundaryAttributes",
                                field: other.to_string(),
                                line: aline,
                            }),
                        })?;
                        b.attributes = Some(a);
                        Ok(())
                    }
                    other => Err(TextProtoError::UnknownField {
                        message_name: "Boundary",
                        field: other.to_string(),
                        line: bline,
                    }),
                })?;
                d.boundaries.push(b);
            }
            "container_stencils" => {
                let mut c = ProtoContainerStencil::default();
                self.parse_block(|p, cf, cline| match cf {
                    "id" => {
                        c.id = p.parse_string()?;
                        Ok(())
                    }
                    "name" => {
                        c.name = p.parse_string()?;
                        Ok(())
                    }
                    "description" => {
                        c.description = p.parse_string()?;
                        Ok(())
                    }
                    "target_diagram_id" => {
                        c.target_diagram_id = p.parse_string()?;
                        Ok(())
                    }
                    "legacy_classification" => {
                        c.legacy_classification = p.parse_u32()?;
                        Ok(())
                    }
                    "classification" => {
                        c.classification = Some(p.parse_classification()?);
                        Ok(())
                    }
                    "provenance" => {
                        c.provenance = p.parse_enum("provenance", parse_provenance)?;
                        Ok(())
                    }
                    "external_resource_ids" => {
                        p.parse_repeated_strings(&mut c.external_resource_ids)
                    }
                    "boundary_ids" => p.parse_repeated_strings(&mut c.boundary_ids),
                    "port_bindings" => {
                        let mut pb = ProtoContainerPortBinding::default();
                        p.parse_block(|p, pbf, pbline| match pbf {
                            "container_port_id" => {
                                pb.container_port_id = p.parse_string()?;
                                Ok(())
                            }
                            "parent_flow_id" => {
                                pb.parent_flow_id = p.parse_string()?;
                                Ok(())
                            }
                            other => Err(TextProtoError::UnknownField {
                                message_name: "ContainerPortBinding",
                                field: other.to_string(),
                                line: pbline,
                            }),
                        })?;
                        c.port_bindings.push(pb);
                        Ok(())
                    }
                    "custom" => p.parse_map_entry(&mut c.custom),
                    other => Err(TextProtoError::UnknownField {
                        message_name: "ContainerStencil",
                        field: other.to_string(),
                        line: cline,
                    }),
                })?;
                d.container_stencils.push(c);
            }
            "ports" => {
                let mut port = ProtoDiagramPort::default();
                self.parse_block(|p, pf, pline| match pf {
                    "id" => {
                        port.id = p.parse_string()?;
                        Ok(())
                    }
                    "name" => {
                        port.name = p.parse_string()?;
                        Ok(())
                    }
                    "direction" => {
                        port.direction = p.parse_enum("direction", parse_port_direction)?;
                        Ok(())
                    }
                    "internal_node_id" => {
                        port.internal_node_id = p.parse_string()?;
                        Ok(())
                    }
                    other => Err(TextProtoError::UnknownField {
                        message_name: "DiagramPort",
                        field: other.to_string(),
                        line: pline,
                    }),
                })?;
                d.ports.push(port);
            }
            "policies" => self.parse_map_entry(&mut d.policies)?,
            "governance" => {
                let mut gov = ProtoGovernance::default();
                self.parse_block(|p, gf, gline| match gf {
                    "level" => {
                        gov.level = p.parse_enum("level", parse_level)?;
                        Ok(())
                    }
                    "rules" => {
                        let mut r = ProtoGovernanceRule::default();
                        p.parse_block(|p, rf, rline| match rf {
                            "rule_type" => {
                                r.rule_type = p.parse_enum("rule_type", parse_rule_type)?;
                                Ok(())
                            }
                            "policy" => {
                                r.policy = p.parse_string()?;
                                Ok(())
                            }
                            "legacy_node_classification" => {
                                r.target =
                                    Some(ProtoRuleTarget::LegacyNodeClassification(p.parse_u32()?));
                                Ok(())
                            }
                            "node_classification" => {
                                r.target = Some(ProtoRuleTarget::NodeClassification(
                                    p.parse_classification()?,
                                ));
                                Ok(())
                            }
                            "flow_type" => {
                                r.target = Some(ProtoRuleTarget::FlowType(
                                    p.parse_enum("flow_type", parse_flow_type)?,
                                ));
                                Ok(())
                            }
                            "flow_category" => {
                                r.target = Some(ProtoRuleTarget::FlowCategory(p.parse_i32()?));
                                Ok(())
                            }
                            "boundary_type" => {
                                r.target = Some(ProtoRuleTarget::BoundaryType(
                                    p.parse_enum("boundary_type", parse_boundary_type)?,
                                ));
                                Ok(())
                            }
                            other => Err(TextProtoError::UnknownField {
                                message_name: "GovernanceRule",
                                field: other.to_string(),
                                line: rline,
                            }),
                        })?;
                        gov.rules.push(r);
                        Ok(())
                    }
                    other => Err(TextProtoError::UnknownField {
                        message_name: "Governance",
                        field: other.to_string(),
                        line: gline,
                    }),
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

// --- Enum Symbol Tables (exact model.proto enum names + short-form parse aliases) ---

fn sensitivity_name(v: i32) -> Option<&'static str> {
    match ProtoSensitivity::try_from(v).ok()? {
        ProtoSensitivity::Unspecified => Some("SENSITIVITY_UNSPECIFIED"),
        ProtoSensitivity::Unclassified => Some("SENSITIVITY_UNCLASSIFIED"),
        ProtoSensitivity::Internal => Some("SENSITIVITY_INTERNAL"),
        ProtoSensitivity::Confidential => Some("SENSITIVITY_CONFIDENTIAL"),
        ProtoSensitivity::Restricted => Some("SENSITIVITY_RESTRICTED"),
        ProtoSensitivity::Compartmented => Some("SENSITIVITY_COMPARTMENTED"),
        ProtoSensitivity::TopSecret => Some("SENSITIVITY_TOP_SECRET"),
    }
}
fn parse_sensitivity(s: &str) -> Option<i32> {
    match s {
        "SENSITIVITY_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoSensitivity::Unspecified as i32),
        "SENSITIVITY_UNCLASSIFIED" | "UNCLASSIFIED" => Some(ProtoSensitivity::Unclassified as i32),
        "SENSITIVITY_INTERNAL" | "INTERNAL" => Some(ProtoSensitivity::Internal as i32),
        "SENSITIVITY_CONFIDENTIAL" | "CONFIDENTIAL" => Some(ProtoSensitivity::Confidential as i32),
        "SENSITIVITY_RESTRICTED" | "RESTRICTED" => Some(ProtoSensitivity::Restricted as i32),
        "SENSITIVITY_COMPARTMENTED" | "COMPARTMENTED" => {
            Some(ProtoSensitivity::Compartmented as i32)
        }
        "SENSITIVITY_TOP_SECRET" | "TOP_SECRET" => Some(ProtoSensitivity::TopSecret as i32),
        _ => None,
    }
}

fn integrity_name(v: i32) -> Option<&'static str> {
    match ProtoIntegrity::try_from(v).ok()? {
        ProtoIntegrity::Unspecified => Some("INTEGRITY_UNSPECIFIED"),
        ProtoIntegrity::Unverified => Some("INTEGRITY_UNVERIFIED"),
        ProtoIntegrity::TransportVerified => Some("INTEGRITY_TRANSPORT_VERIFIED"),
        ProtoIntegrity::SignedImmutable => Some("INTEGRITY_SIGNED_IMMUTABLE"),
        ProtoIntegrity::HardwareSealed => Some("INTEGRITY_HARDWARE_SEALED"),
    }
}
fn parse_integrity(s: &str) -> Option<i32> {
    match s {
        "INTEGRITY_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoIntegrity::Unspecified as i32),
        "INTEGRITY_UNVERIFIED" | "UNVERIFIED" => Some(ProtoIntegrity::Unverified as i32),
        "INTEGRITY_TRANSPORT_VERIFIED" | "TRANSPORT_VERIFIED" => {
            Some(ProtoIntegrity::TransportVerified as i32)
        }
        "INTEGRITY_SIGNED_IMMUTABLE" | "SIGNED_IMMUTABLE" => {
            Some(ProtoIntegrity::SignedImmutable as i32)
        }
        "INTEGRITY_HARDWARE_SEALED" | "HARDWARE_SEALED" => {
            Some(ProtoIntegrity::HardwareSealed as i32)
        }
        _ => None,
    }
}

fn impact_name(v: i32) -> Option<&'static str> {
    match ProtoImpact::try_from(v).ok()? {
        ProtoImpact::Unspecified => Some("IMPACT_UNSPECIFIED"),
        ProtoImpact::None => Some("IMPACT_NONE"),
        ProtoImpact::Low => Some("IMPACT_LOW"),
        ProtoImpact::Moderate => Some("IMPACT_MODERATE"),
        ProtoImpact::High => Some("IMPACT_HIGH"),
    }
}
fn parse_impact(s: &str) -> Option<i32> {
    match s {
        "IMPACT_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoImpact::Unspecified as i32),
        "IMPACT_NONE" | "NONE" => Some(ProtoImpact::None as i32),
        "IMPACT_LOW" | "LOW" => Some(ProtoImpact::Low as i32),
        "IMPACT_MODERATE" | "MODERATE" => Some(ProtoImpact::Moderate as i32),
        "IMPACT_HIGH" | "HIGH" => Some(ProtoImpact::High as i32),
        _ => None,
    }
}

fn origin_name(v: i32) -> Option<&'static str> {
    match ProtoOrigin::try_from(v).ok()? {
        ProtoOrigin::Unspecified => Some("ORIGIN_UNSPECIFIED"),
        ProtoOrigin::UntrustedExternal => Some("ORIGIN_UNTRUSTED_EXTERNAL"),
        ProtoOrigin::ThirdPartyExternal => Some("ORIGIN_THIRD_PARTY_EXTERNAL"),
        ProtoOrigin::InternalUser => Some("ORIGIN_INTERNAL_USER"),
        ProtoOrigin::InternalService => Some("ORIGIN_INTERNAL_SERVICE"),
        ProtoOrigin::ControlPlane => Some("ORIGIN_CONTROL_PLANE"),
        ProtoOrigin::HardwareAttested => Some("ORIGIN_HARDWARE_ATTESTED"),
    }
}
fn parse_origin(s: &str) -> Option<i32> {
    match s {
        "ORIGIN_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoOrigin::Unspecified as i32),
        "ORIGIN_UNTRUSTED_EXTERNAL" | "UNTRUSTED_EXTERNAL" => {
            Some(ProtoOrigin::UntrustedExternal as i32)
        }
        "ORIGIN_THIRD_PARTY_EXTERNAL" | "THIRD_PARTY_EXTERNAL" => {
            Some(ProtoOrigin::ThirdPartyExternal as i32)
        }
        "ORIGIN_INTERNAL_USER" | "INTERNAL_USER" => Some(ProtoOrigin::InternalUser as i32),
        "ORIGIN_INTERNAL_SERVICE" | "INTERNAL_SERVICE" => {
            Some(ProtoOrigin::InternalService as i32)
        }
        "ORIGIN_CONTROL_PLANE" | "CONTROL_PLANE" => Some(ProtoOrigin::ControlPlane as i32),
        "ORIGIN_HARDWARE_ATTESTED" | "HARDWARE_ATTESTED" => {
            Some(ProtoOrigin::HardwareAttested as i32)
        }
        _ => None,
    }
}

fn tlp_name(v: i32) -> Option<&'static str> {
    match ProtoTlp::try_from(v).ok()? {
        ProtoTlp::Unspecified => Some("TLP_UNSPECIFIED"),
        ProtoTlp::Clear => Some("TLP_CLEAR"),
        ProtoTlp::Green => Some("TLP_GREEN"),
        ProtoTlp::Amber => Some("TLP_AMBER"),
        ProtoTlp::AmberStrict => Some("TLP_AMBER_STRICT"),
        ProtoTlp::Red => Some("TLP_RED"),
    }
}
fn parse_tlp(s: &str) -> Option<i32> {
    match s {
        "TLP_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoTlp::Unspecified as i32),
        "TLP_CLEAR" | "CLEAR" => Some(ProtoTlp::Clear as i32),
        "TLP_GREEN" | "GREEN" => Some(ProtoTlp::Green as i32),
        "TLP_AMBER" | "AMBER" => Some(ProtoTlp::Amber as i32),
        "TLP_AMBER_STRICT" | "AMBER_STRICT" => Some(ProtoTlp::AmberStrict as i32),
        "TLP_RED" | "RED" => Some(ProtoTlp::Red as i32),
        _ => None,
    }
}

fn ttl_name(v: i32) -> Option<&'static str> {
    match ProtoTtl::try_from(v).ok()? {
        ProtoTtl::Unspecified => Some("TTL_UNSPECIFIED"),
        ProtoTtl::Ephemeral => Some("TTL_EPHEMERAL"),
        ProtoTtl::ShortSession => Some("TTL_SHORT_SESSION"),
        ProtoTtl::Operational => Some("TTL_OPERATIONAL"),
        ProtoTtl::MediumTerm => Some("TTL_MEDIUM_TERM"),
        ProtoTtl::MultiYear => Some("TTL_MULTI_YEAR"),
        ProtoTtl::Perpetual => Some("TTL_PERPETUAL"),
        ProtoTtl::Historical => Some("TTL_HISTORICAL"),
        ProtoTtl::Unknown => Some("TTL_UNKNOWN"),
    }
}
fn parse_ttl(s: &str) -> Option<i32> {
    match s {
        "TTL_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoTtl::Unspecified as i32),
        "TTL_EPHEMERAL" | "EPHEMERAL" => Some(ProtoTtl::Ephemeral as i32),
        "TTL_SHORT_SESSION" | "SHORT_SESSION" => Some(ProtoTtl::ShortSession as i32),
        "TTL_OPERATIONAL" | "OPERATIONAL" => Some(ProtoTtl::Operational as i32),
        "TTL_MEDIUM_TERM" | "MEDIUM_TERM" => Some(ProtoTtl::MediumTerm as i32),
        "TTL_MULTI_YEAR" | "MULTI_YEAR" => Some(ProtoTtl::MultiYear as i32),
        "TTL_PERPETUAL" | "PERPETUAL" => Some(ProtoTtl::Perpetual as i32),
        "TTL_HISTORICAL" | "HISTORICAL" => Some(ProtoTtl::Historical as i32),
        "TTL_UNKNOWN" | "UNKNOWN" => Some(ProtoTtl::Unknown as i32),
        _ => None,
    }
}

fn provenance_name(v: i32) -> Option<&'static str> {
    match ProtoEntityProvenance::try_from(v).ok()? {
        ProtoEntityProvenance::Unspecified => Some("ENTITY_PROVENANCE_UNSPECIFIED"),
        ProtoEntityProvenance::Manual => Some("ENTITY_PROVENANCE_MANUAL"),
        ProtoEntityProvenance::IacExtracted => Some("ENTITY_PROVENANCE_IAC_EXTRACTED"),
        ProtoEntityProvenance::AiProposed => Some("ENTITY_PROVENANCE_AI_PROPOSED"),
        ProtoEntityProvenance::HumanVerified => Some("ENTITY_PROVENANCE_HUMAN_VERIFIED"),
    }
}
fn parse_provenance(s: &str) -> Option<i32> {
    match s {
        "ENTITY_PROVENANCE_UNSPECIFIED" | "UNSPECIFIED" => {
            Some(ProtoEntityProvenance::Unspecified as i32)
        }
        "ENTITY_PROVENANCE_MANUAL" | "MANUAL" => Some(ProtoEntityProvenance::Manual as i32),
        "ENTITY_PROVENANCE_IAC_EXTRACTED" | "IAC_EXTRACTED" => {
            Some(ProtoEntityProvenance::IacExtracted as i32)
        }
        "ENTITY_PROVENANCE_AI_PROPOSED" | "AI_PROPOSED" => {
            Some(ProtoEntityProvenance::AiProposed as i32)
        }
        "ENTITY_PROVENANCE_HUMAN_VERIFIED" | "HUMAN_VERIFIED" => {
            Some(ProtoEntityProvenance::HumanVerified as i32)
        }
        _ => None,
    }
}

fn node_type_name(v: i32) -> Option<&'static str> {
    match ProtoNodeType::try_from(v).ok()? {
        ProtoNodeType::Unspecified => Some("NODE_TYPE_UNSPECIFIED"),
        ProtoNodeType::Compute => Some("NODE_TYPE_COMPUTE"),
        ProtoNodeType::Data => Some("NODE_TYPE_DATA"),
        ProtoNodeType::Application => Some("NODE_TYPE_APPLICATION"),
        ProtoNodeType::Service => Some("NODE_TYPE_SERVICE"),
        ProtoNodeType::Server => Some("NODE_TYPE_SERVER"),
        ProtoNodeType::Client => Some("NODE_TYPE_CLIENT"),
        ProtoNodeType::Database => Some("NODE_TYPE_DATABASE"),
        ProtoNodeType::Firewall => Some("NODE_TYPE_FIREWALL"),
        ProtoNodeType::ExternalService => Some("NODE_TYPE_EXTERNAL_SERVICE"),
        ProtoNodeType::Other => Some("NODE_TYPE_OTHER"),
    }
}
fn parse_node_type(s: &str) -> Option<i32> {
    match s {
        "NODE_TYPE_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoNodeType::Unspecified as i32),
        "NODE_TYPE_COMPUTE" | "COMPUTE" => Some(ProtoNodeType::Compute as i32),
        "NODE_TYPE_DATA" | "DATA" => Some(ProtoNodeType::Data as i32),
        "NODE_TYPE_APPLICATION" | "APPLICATION" => Some(ProtoNodeType::Application as i32),
        "NODE_TYPE_SERVICE" | "SERVICE" => Some(ProtoNodeType::Service as i32),
        "NODE_TYPE_SERVER" | "SERVER" => Some(ProtoNodeType::Server as i32),
        "NODE_TYPE_CLIENT" | "CLIENT" => Some(ProtoNodeType::Client as i32),
        "NODE_TYPE_DATABASE" | "DATABASE" => Some(ProtoNodeType::Database as i32),
        "NODE_TYPE_FIREWALL" | "FIREWALL" => Some(ProtoNodeType::Firewall as i32),
        "NODE_TYPE_EXTERNAL_SERVICE" | "EXTERNAL_SERVICE" => {
            Some(ProtoNodeType::ExternalService as i32)
        }
        "NODE_TYPE_OTHER" | "OTHER" => Some(ProtoNodeType::Other as i32),
        _ => None,
    }
}

fn flow_type_name(v: i32) -> Option<&'static str> {
    match ProtoFlowType::try_from(v).ok()? {
        ProtoFlowType::Unspecified => Some("FLOW_TYPE_UNSPECIFIED"),
        ProtoFlowType::Data => Some("FLOW_TYPE_DATA"),
        ProtoFlowType::Control => Some("FLOW_TYPE_CONTROL"),
    }
}
fn parse_flow_type(s: &str) -> Option<i32> {
    match s {
        "FLOW_TYPE_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoFlowType::Unspecified as i32),
        "FLOW_TYPE_DATA" | "DATA" => Some(ProtoFlowType::Data as i32),
        "FLOW_TYPE_CONTROL" | "CONTROL" => Some(ProtoFlowType::Control as i32),
        _ => None,
    }
}

fn direction_name(v: i32) -> Option<&'static str> {
    match ProtoDirection::try_from(v).ok()? {
        ProtoDirection::Unspecified => Some("DIRECTION_UNSPECIFIED"),
        ProtoDirection::Inbound => Some("DIRECTION_INBOUND"),
        ProtoDirection::Outbound => Some("DIRECTION_OUTBOUND"),
        ProtoDirection::Bidirectional => Some("DIRECTION_BIDIRECTIONAL"),
    }
}
fn parse_direction(s: &str) -> Option<i32> {
    match s {
        "DIRECTION_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoDirection::Unspecified as i32),
        "DIRECTION_INBOUND" | "INBOUND" => Some(ProtoDirection::Inbound as i32),
        "DIRECTION_OUTBOUND" | "OUTBOUND" => Some(ProtoDirection::Outbound as i32),
        "DIRECTION_BIDIRECTIONAL" | "BIDIRECTIONAL" => Some(ProtoDirection::Bidirectional as i32),
        _ => None,
    }
}

fn boundary_type_name(v: i32) -> Option<&'static str> {
    match ProtoBoundaryType::try_from(v).ok()? {
        ProtoBoundaryType::Unspecified => Some("BOUNDARY_TYPE_UNSPECIFIED"),
        ProtoBoundaryType::CrossBoundary => Some("BOUNDARY_TYPE_CROSS_BOUNDARY"),
        ProtoBoundaryType::Perimeter => Some("BOUNDARY_TYPE_PERIMETER"),
        ProtoBoundaryType::External => Some("BOUNDARY_TYPE_EXTERNAL"),
    }
}
fn parse_boundary_type(s: &str) -> Option<i32> {
    match s {
        "BOUNDARY_TYPE_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoBoundaryType::Unspecified as i32),
        "BOUNDARY_TYPE_CROSS_BOUNDARY" | "CROSS_BOUNDARY" => {
            Some(ProtoBoundaryType::CrossBoundary as i32)
        }
        "BOUNDARY_TYPE_PERIMETER" | "PERIMETER" => Some(ProtoBoundaryType::Perimeter as i32),
        "BOUNDARY_TYPE_EXTERNAL" | "EXTERNAL" => Some(ProtoBoundaryType::External as i32),
        _ => None,
    }
}

fn port_direction_name(v: i32) -> Option<&'static str> {
    match ProtoPortDirection::try_from(v).ok()? {
        ProtoPortDirection::Unspecified => Some("PORT_DIRECTION_UNSPECIFIED"),
        ProtoPortDirection::Ingress => Some("PORT_DIRECTION_INGRESS"),
        ProtoPortDirection::Egress => Some("PORT_DIRECTION_EGRESS"),
        ProtoPortDirection::Bidirectional => Some("PORT_DIRECTION_BIDIRECTIONAL"),
    }
}
fn parse_port_direction(s: &str) -> Option<i32> {
    match s {
        "PORT_DIRECTION_UNSPECIFIED" | "UNSPECIFIED" => {
            Some(ProtoPortDirection::Unspecified as i32)
        }
        "PORT_DIRECTION_INGRESS" | "INGRESS" => Some(ProtoPortDirection::Ingress as i32),
        "PORT_DIRECTION_EGRESS" | "EGRESS" => Some(ProtoPortDirection::Egress as i32),
        "PORT_DIRECTION_BIDIRECTIONAL" | "BIDIRECTIONAL" => {
            Some(ProtoPortDirection::Bidirectional as i32)
        }
        _ => None,
    }
}

fn level_name(v: i32) -> Option<&'static str> {
    match ProtoLevel::try_from(v).ok()? {
        ProtoLevel::Unspecified => Some("LEVEL_UNSPECIFIED"),
        ProtoLevel::Context => Some("LEVEL_CONTEXT"),
        ProtoLevel::Component => Some("LEVEL_COMPONENT"),
        ProtoLevel::Process => Some("LEVEL_PROCESS"),
    }
}
fn parse_level(s: &str) -> Option<i32> {
    match s {
        "LEVEL_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoLevel::Unspecified as i32),
        "LEVEL_CONTEXT" | "CONTEXT" => Some(ProtoLevel::Context as i32),
        "LEVEL_COMPONENT" | "COMPONENT" => Some(ProtoLevel::Component as i32),
        "LEVEL_PROCESS" | "PROCESS" => Some(ProtoLevel::Process as i32),
        _ => None,
    }
}

fn rule_type_name(v: i32) -> Option<&'static str> {
    match ProtoRuleType::try_from(v).ok()? {
        ProtoRuleType::Unspecified => Some("RULE_TYPE_UNSPECIFIED"),
        ProtoRuleType::Confidentiality => Some("RULE_TYPE_CONFIDENTIALITY"),
        ProtoRuleType::Provenance => Some("RULE_TYPE_PROVENANCE"),
        ProtoRuleType::Context => Some("RULE_TYPE_CONTEXT"),
        ProtoRuleType::Flow => Some("RULE_TYPE_FLOW"),
        ProtoRuleType::Boundary => Some("RULE_TYPE_BOUNDARY"),
    }
}
fn parse_rule_type(s: &str) -> Option<i32> {
    match s {
        "RULE_TYPE_UNSPECIFIED" | "UNSPECIFIED" => Some(ProtoRuleType::Unspecified as i32),
        "RULE_TYPE_CONFIDENTIALITY" | "CONFIDENTIALITY" => {
            Some(ProtoRuleType::Confidentiality as i32)
        }
        "RULE_TYPE_PROVENANCE" | "PROVENANCE" => Some(ProtoRuleType::Provenance as i32),
        "RULE_TYPE_CONTEXT" | "CONTEXT" => Some(ProtoRuleType::Context as i32),
        "RULE_TYPE_FLOW" | "FLOW" => Some(ProtoRuleType::Flow as i32),
        "RULE_TYPE_BOUNDARY" | "BOUNDARY" => Some(ProtoRuleType::Boundary as i32),
        _ => None,
    }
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
        // Insert nodes in reverse order to verify canonical ID sorting!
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
        assert_eq!(txt1, txt2, "canonical textproto must sort entities deterministically");
        assert!(txt1.contains("sensitivity: SENSITIVITY_RESTRICTED"));
        assert!(txt1.contains("ttl: TTL_UNKNOWN"));
        assert!(txt1.contains("caveats: \"financial_pci\""));
        assert!(txt1.contains("caveats: \"gdpr\""));

        let parsed = model_from_textproto(&txt1).expect("parse canonical textproto");
        let wire = encode_model(&parsed);
        let decoded = decode_model(&wire).expect("decode proto");
        let txt_roundtrip = model_to_textproto(&decoded);
        assert_eq!(txt1, txt_roundtrip, "proto -> textproto -> proto -> textproto must be byte-identical");

        // Verify comments, optional colons, angle brackets, and bracketed list syntax on parse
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
