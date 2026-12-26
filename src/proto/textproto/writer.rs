//! Canonical deterministic Google Protobuf TextFormat (`textproto`) writer.

use std::collections::BTreeMap;

use crate::core::classification::normalize_slug;
use crate::proto::{
    ProtoBoundaryType, ProtoClassification, ProtoDiagram, ProtoDirection, ProtoEntityProvenance,
    ProtoFlowType, ProtoImpact, ProtoIntegrity, ProtoLevel, ProtoModel, ProtoNodeType, ProtoOrigin,
    ProtoPortDirection, ProtoRuleTarget, ProtoRuleType, ProtoSensitivity, ProtoTlp, ProtoTtl,
};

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
            self.str_field_always(name, val);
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

fn sorted_by_key<'a, T, K, F>(items: &'a [T], key_fn: F) -> Vec<&'a T>
where
    K: Ord,
    F: Fn(&'a T) -> K,
{
    let mut refs: Vec<&'a T> = items.iter().collect();
    refs.sort_by_key(|item| key_fn(item));
    refs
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

fn has_classification(legacy: u32, cls: &Option<ProtoClassification>) -> bool {
    legacy != 0 || cls.as_ref().is_some_and(|c| !is_classification_empty(c))
}

fn write_classification(
    w: &mut TextWriter,
    field: &str,
    legacy: u32,
    cls: &Option<ProtoClassification>,
) {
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

    if let Some(c) = effective.filter(|c| !is_classification_empty(c)) {
        w.block(field, |w| {
            w.enum_field(
                "sensitivity",
                c.sensitivity,
                ProtoSensitivity::name_from_i32,
            );
            w.enum_field("integrity", c.integrity, ProtoIntegrity::name_from_i32);
            w.enum_field("impact", c.impact, ProtoImpact::name_from_i32);
            w.enum_field("origin", c.origin, ProtoOrigin::name_from_i32);
            w.enum_field("tlp", c.tlp, ProtoTlp::name_from_i32);
            w.enum_field("ttl", c.ttl, ProtoTtl::name_from_i32);
            w.sorted_str_slice("caveats", &c.caveats, true);
            w.sorted_str_slice("jurisdictions", &c.jurisdictions, true);
        });
    }
}

fn write_diagram_fields(w: &mut TextWriter, d: &ProtoDiagram) {
    w.str_field("id", &d.id);
    w.str_field("name", &d.name);
    w.str_field("description", &d.description);
    write_classification(
        w,
        "classification",
        d.legacy_classification,
        &d.classification,
    );

    for n in sorted_by_key(&d.nodes, |n| (&n.id, &n.name)) {
        w.block("nodes", |w| {
            w.str_field("id", &n.id);
            w.str_field("name", &n.name);
            w.enum_field("node_type", n.node_type, ProtoNodeType::name_from_i32);
            w.str_field("other_node_type", &n.other_node_type);
            w.enum_field(
                "provenance",
                n.provenance,
                ProtoEntityProvenance::name_from_i32,
            );
            w.sorted_str_slice("external_resource_ids", &n.external_resource_ids, false);
            w.sorted_str_slice("boundary_ids", &n.boundary_ids, false);
            if let Some(attr) = &n.attributes {
                if has_classification(attr.legacy_classification, &attr.classification)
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

    for f in sorted_by_key(&d.flows, |f| (&f.id, &f.name)) {
        w.block("flows", |w| {
            w.str_field("id", &f.id);
            w.str_field("name", &f.name);
            w.enum_field("flow_type", f.flow_type, ProtoFlowType::name_from_i32);
            w.str_field("source", &f.source);
            w.str_field("target", &f.target);
            w.enum_field(
                "provenance",
                f.provenance,
                ProtoEntityProvenance::name_from_i32,
            );
            w.sorted_str_slice("external_resource_ids", &f.external_resource_ids, false);
            if let Some(attr) = &f.attributes {
                let non_default_dir =
                    attr.direction != 0 && attr.direction != ProtoDirection::Inbound as i32;
                if non_default_dir
                    || attr.auth_required
                    || !attr.authorized_users.is_empty()
                    || has_classification(attr.legacy_classification, &attr.classification)
                    || !attr.categories.is_empty()
                    || !attr.description.is_empty()
                    || !attr.custom.is_empty()
                {
                    w.block("attributes", |w| {
                        if non_default_dir {
                            w.enum_field(
                                "direction",
                                attr.direction,
                                ProtoDirection::name_from_i32,
                            );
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

    for b in sorted_by_key(&d.boundaries, |b| (&b.id, &b.name)) {
        w.block("boundaries", |w| {
            w.str_field("id", &b.id);
            w.str_field("name", &b.name);
            w.enum_field(
                "boundary_type",
                b.boundary_type,
                ProtoBoundaryType::name_from_i32,
            );
            w.str_field("parent_boundary_id", &b.parent_boundary_id);
            w.enum_field(
                "provenance",
                b.provenance,
                ProtoEntityProvenance::name_from_i32,
            );
            w.sorted_str_slice("external_resource_ids", &b.external_resource_ids, false);
            if let Some(attr) = &b.attributes {
                if has_classification(attr.legacy_classification, &attr.classification)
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
                        w.str_field("description", &attr.description);
                        w.map_str_str("custom", &attr.custom);
                    });
                }
            }
        });
    }

    for c in sorted_by_key(&d.container_stencils, |c| (&c.id, &c.name)) {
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
            w.enum_field(
                "provenance",
                c.provenance,
                ProtoEntityProvenance::name_from_i32,
            );
            w.sorted_str_slice("external_resource_ids", &c.external_resource_ids, false);
            w.sorted_str_slice("boundary_ids", &c.boundary_ids, false);
            for pb in sorted_by_key(&c.port_bindings, |pb| {
                (&pb.container_port_id, &pb.parent_flow_id)
            }) {
                w.block("port_bindings", |w| {
                    w.str_field("container_port_id", &pb.container_port_id);
                    w.str_field("parent_flow_id", &pb.parent_flow_id);
                });
            }
            w.map_str_str("custom", &c.custom);
        });
    }

    for p in sorted_by_key(&d.ports, |p| (&p.id, &p.name)) {
        w.block("ports", |w| {
            w.str_field("id", &p.id);
            w.str_field("name", &p.name);
            w.enum_field("direction", p.direction, ProtoPortDirection::name_from_i32);
            w.str_field("internal_node_id", &p.internal_node_id);
        });
    }

    w.map_str_str("policies", &d.policies);

    for gov in &d.governance {
        w.block("governance", |w| {
            w.enum_field("level", gov.level, ProtoLevel::name_from_i32);
            for rule in &gov.rules {
                w.block("rules", |w| {
                    w.enum_field("rule_type", rule.rule_type, ProtoRuleType::name_from_i32);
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
                            w.enum_field("flow_type", *ft, ProtoFlowType::name_from_i32);
                        }
                        Some(ProtoRuleTarget::FlowCategory(cat)) => {
                            w.write_indent();
                            w.buf.push_str(&format!("flow_category: {cat}\n"));
                        }
                        Some(ProtoRuleTarget::BoundaryType(bt)) => {
                            w.enum_field("boundary_type", *bt, ProtoBoundaryType::name_from_i32);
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

    for d in sorted_by_key(&model.diagrams, |d| (&d.id, &d.name)) {
        w.block("diagrams", |w| write_diagram_fields(w, d));
    }

    w.map_str_str("entry_points", &model.entry_points);
    w.map_str_str("policies", &model.policies);
    w.buf
}
