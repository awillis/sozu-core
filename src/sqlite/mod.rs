//! Portable single-model `.sozu` SQLite 3 container (`user_version = 1`, `application_id = 0x534F5A55`).
//!
//! Strictly generic `LGPL-3.0-only` storage primitives: UI coordinates and product-specific
//! extensions are stored strictly as opaque namespaced entries in `client_blobs`.

#![allow(deprecated)]

pub mod schema;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use rusqlite::{params, Connection, OpenFlags};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::graph::validate_model;
use crate::proto::engine::{
    encode_graph_issues, ProtoSaveSozuRequest, ProtoSozuClientBlob, ProtoSozuDocument,
    ProtoSozuFileSummary, ProtoSozuStencilDefinition, ProtoSozuStencilLibrary,
};
use crate::proto::{
    model_to_textproto, ProtoBoundary, ProtoBoundaryAttributes, ProtoClassification,
    ProtoContainerPortBinding, ProtoContainerStencil, ProtoDiagram, ProtoDiagramPort, ProtoError,
    ProtoFlow, ProtoFlowAttributes, ProtoFlowCategory, ProtoGovernance, ProtoModel, ProtoNode,
    ProtoNodeAttributes,
};
use schema::{
    PRAGMAS_SQL, READ_PRAGMAS_SQL, SCHEMA_V1_SQL, SOZU_APPLICATION_ID, SOZU_CONTAINER_VERSION,
    SOZU_FORMAT_ID, SQLITE_HEADER_MAGIC,
};

#[derive(Debug, Error)]
pub enum SozuSqliteError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protobuf error: {0}")]
    Proto(#[from] ProtoError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not a valid SQLite 3 file (bad header magic)")]
    InvalidSqliteMagic,
    #[error("not a .sozu document (application_id = 0x{0:08X}, expected 0x534F5A55)")]
    InvalidApplicationId(i32),
    #[error("unsupported .sozu container version {0} (expected 1)")]
    UnsupportedContainerVersion(u32),
    #[error("foreign key check failed with {0} violation(s)")]
    ForeignKeyViolation(usize),
    #[error("missing required field: {0}")]
    MissingField(&'static str),
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Verifies the 16-byte `"SQLite format 3\0"` header magic on raw bytes.
pub fn verify_sqlite_magic_bytes(bytes: &[u8]) -> Result<(), SozuSqliteError> {
    if bytes.len() < 16 || &bytes[..16] != SQLITE_HEADER_MAGIC {
        return Err(SozuSqliteError::InvalidSqliteMagic);
    }
    Ok(())
}

/// Verifies the 16-byte `"SQLite format 3\0"` header magic on a file path.
pub fn verify_sqlite_magic_file(path: &Path) -> Result<(), SozuSqliteError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    file.read_exact(&mut header)
        .map_err(|_| SozuSqliteError::InvalidSqliteMagic)?;
    verify_sqlite_magic_bytes(&header)
}

fn open_verified_read_only(path: &Path) -> Result<Connection, SozuSqliteError> {
    verify_sqlite_magic_file(path)?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch(READ_PRAGMAS_SQL)?;

    let app_id: i32 = conn.query_row("PRAGMA application_id;", [], |r| r.get(0))?;
    if app_id != SOZU_APPLICATION_ID {
        return Err(SozuSqliteError::InvalidApplicationId(app_id));
    }
    let user_ver: u32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0))?;
    if user_ver != 1 && user_ver != SOZU_CONTAINER_VERSION {
        return Err(SozuSqliteError::UnsupportedContainerVersion(user_ver));
    }
    Ok(conn)
}

fn encode_opt_msg<M: Message>(opt: &Option<M>) -> Vec<u8> {
    match opt {
        Some(m) => m.encode_to_vec(),
        None => Vec::new(),
    }
}

fn decode_opt_classification(bytes: &[u8]) -> Result<Option<ProtoClassification>, SozuSqliteError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        ProtoClassification::decode(bytes).map_err(ProtoError::Decode)?,
    ))
}

fn encode_governance_list(items: &[ProtoGovernance]) -> Vec<u8> {
    if items.is_empty() {
        return Vec::new();
    }
    let wrapper = ProtoDiagram {
        governance: items.to_vec(),
        ..Default::default()
    };
    wrapper.encode_to_vec()
}

fn decode_governance_list(bytes: &[u8]) -> Result<Vec<ProtoGovernance>, SozuSqliteError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let wrapper = ProtoDiagram::decode(bytes).map_err(ProtoError::Decode)?;
    Ok(wrapper.governance)
}

fn write_document_to_path(
    doc: &ProtoSozuDocument,
    target_path: &Path,
) -> Result<ProtoSozuFileSummary, SozuSqliteError> {
    let proto_model = doc
        .model
        .as_ref()
        .ok_or(SozuSqliteError::MissingField("document.model"))?;
    let domain_model = crate::model::Model::try_from(proto_model.clone())?;
    let canonical_txt = model_to_textproto(&domain_model);
    let content_sha256 = sha256_hex(canonical_txt.as_bytes());

    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let tmp = NamedTempFile::new_in(parent)?;
    let tmp_path = tmp.path().to_path_buf();

    let created_at_ms = if doc.created_at_ms > 0 {
        doc.created_at_ms
    } else {
        now_ms()
    };
    let updated_at_ms = if doc.updated_at_ms > 0 {
        doc.updated_at_ms
    } else {
        now_ms()
    };
    let producer = if doc.producer.is_empty() {
        format!("sozu-core/{}", env!("CARGO_PKG_VERSION"))
    } else {
        doc.producer.clone()
    };

    {
        let mut conn = Connection::open(&tmp_path)?;
        conn.execute_batch(PRAGMAS_SQL)?;
        conn.execute_batch(SCHEMA_V1_SQL)?;

        let tx = conn.transaction()?;

        tx.execute(
            "INSERT INTO file_meta (singleton, format_id, container_version, model_proto_pkg, content_sha256, producer, created_at_ms, updated_at_ms)
             VALUES (1, ?1, ?2, 'model', ?3, ?4, ?5, ?6)",
            params![
                SOZU_FORMAT_ID,
                SOZU_CONTAINER_VERSION,
                content_sha256,
                producer,
                created_at_ms,
                updated_at_ms,
            ],
        )?;

        tx.execute(
            "INSERT INTO model (singleton, id, name, description, classification_pb)
             VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                proto_model.id,
                proto_model.name,
                proto_model.description,
                encode_opt_msg(&proto_model.classification),
            ],
        )?;

        // Stencil libraries & definitions
        for lib in &doc.stencil_libraries {
            tx.execute(
                "INSERT INTO stencil_libraries (id, name, version, source_uri, description, is_builtin, sha256, manifest_pb, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    lib.id,
                    lib.name,
                    lib.version,
                    lib.source_uri,
                    lib.description,
                    i32::from(lib.is_builtin),
                    (!lib.sha256.is_empty()).then_some(lib.sha256.as_str()),
                    (!lib.manifest_pb.is_empty()).then_some(lib.manifest_pb.as_slice()),
                    if lib.created_at_ms > 0 { lib.created_at_ms } else { created_at_ms },
                ],
            )?;
            tx.execute(
                "INSERT INTO model_stencil_libraries (model_id, library_id, alias, enabled, sort_order)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    proto_model.id,
                    lib.id,
                    lib.alias,
                    i32::from(lib.enabled),
                    lib.sort_order,
                ],
            )?;
            for def in &lib.definitions {
                tx.execute(
                    "INSERT INTO stencil_definitions (library_id, stencil_id, kind, name, description, default_node_type, default_classification_pb, icon_ref, metadata_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        lib.id,
                        def.stencil_id,
                        def.kind,
                        def.name,
                        def.description,
                        (!def.default_node_type.is_empty()).then_some(def.default_node_type.as_str()),
                        (!def.default_classification_pb.is_empty()).then_some(def.default_classification_pb.as_slice()),
                        (!def.icon_ref.is_empty()).then_some(def.icon_ref.as_str()),
                        if def.metadata_json.is_empty() { "{}" } else { def.metadata_json.as_str() },
                    ],
                )?;
            }
        }

        // Model-scoped policies
        for (pid, rego) in &proto_model.policies {
            tx.execute(
                "INSERT INTO policies (scope_kind, diagram_id, policy_id, rego_source)
                 VALUES ('model', '', ?1, ?2)",
                params![pid, rego],
            )?;
        }

        // Diagrams and all child entities
        for (sort_idx, d) in proto_model.diagrams.iter().enumerate() {
            tx.execute(
                "INSERT INTO diagrams (id, name, description, classification_pb, governance_pb, custom_json, sort_order)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    d.id,
                    d.name,
                    d.description,
                    encode_opt_msg(&d.classification),
                    encode_governance_list(&d.governance),
                    serde_json::to_string(&d.custom)?,
                    sort_idx as i32,
                ],
            )?;

            for p in &d.ports {
                tx.execute(
                    "INSERT INTO diagram_ports (diagram_id, id, name, direction, internal_node_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        d.id,
                        p.id,
                        p.name,
                        p.direction.to_string(),
                        p.internal_node_id
                    ],
                )?;
            }

            for b in &d.boundaries {
                let attrs = b.attributes.as_ref();
                tx.execute(
                    "INSERT INTO boundaries (diagram_id, id, name, boundary_type, parent_boundary_id, description, provenance, classification_pb, custom_json, external_resource_ids)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        d.id,
                        b.id,
                        b.name,
                        b.boundary_type.to_string(),
                        b.parent_boundary_id,
                        attrs.map(|a| a.description.as_str()).unwrap_or(""),
                        b.provenance.to_string(),
                        attrs.map(|a| encode_opt_msg(&a.classification)).unwrap_or_default(),
                        attrs.map(|a| serde_json::to_string(&a.custom)).transpose()?.unwrap_or_else(|| "{}".into()),
                        serde_json::to_string(&b.external_resource_ids)?,
                    ],
                )?;
            }

            for n in &d.nodes {
                let attrs = n.attributes.as_ref();
                tx.execute(
                    "INSERT INTO nodes (diagram_id, id, name, node_type, other_node_type, description, authorized_users_json, provenance, classification_pb, custom_json, external_resource_ids)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        d.id,
                        n.id,
                        n.name,
                        n.node_type.to_string(),
                        n.other_node_type,
                        attrs.map(|a| a.description.as_str()).unwrap_or(""),
                        attrs.map(|a| serde_json::to_string(&a.authorized_users)).transpose()?.unwrap_or_else(|| "[]".into()),
                        n.provenance.to_string(),
                        attrs.map(|a| encode_opt_msg(&a.classification)).unwrap_or_default(),
                        attrs.map(|a| serde_json::to_string(&a.custom)).transpose()?.unwrap_or_else(|| "{}".into()),
                        serde_json::to_string(&n.external_resource_ids)?,
                    ],
                )?;
                for bid in &n.boundary_ids {
                    tx.execute(
                        "INSERT INTO entity_boundaries (diagram_id, entity_kind, entity_id, boundary_id)
                         VALUES (?1, 'node', ?2, ?3)",
                        params![d.id, n.id, bid],
                    )?;
                }
            }

            for c in &d.container_stencils {
                tx.execute(
                    "INSERT INTO container_stencils (diagram_id, id, name, description, target_diagram_id, provenance, classification_pb, custom_json, external_resource_ids)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        d.id,
                        c.id,
                        c.name,
                        c.description,
                        c.target_diagram_id,
                        c.provenance.to_string(),
                        encode_opt_msg(&c.classification),
                        serde_json::to_string(&c.custom)?,
                        serde_json::to_string(&c.external_resource_ids)?,
                    ],
                )?;
                for pb in &c.port_bindings {
                    tx.execute(
                        "INSERT INTO container_port_bindings (diagram_id, container_id, container_port_id, parent_flow_id)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![d.id, c.id, pb.container_port_id, pb.parent_flow_id],
                    )?;
                }
                for bid in &c.boundary_ids {
                    tx.execute(
                        "INSERT INTO entity_boundaries (diagram_id, entity_kind, entity_id, boundary_id)
                         VALUES (?1, 'container', ?2, ?3)",
                        params![d.id, c.id, bid],
                    )?;
                }
            }

            for f in &d.flows {
                let attrs = f.attributes.as_ref();
                let categories: Vec<(i32, &str)> = attrs
                    .map(|a| {
                        a.categories
                            .iter()
                            .map(|c| (c.value, c.label.as_str()))
                            .collect()
                    })
                    .unwrap_or_default();
                tx.execute(
                    "INSERT INTO flows (diagram_id, id, name, flow_type, source_id, target_id, direction, auth_required, authorized_users_json, categories_json, description, provenance, classification_pb, custom_json, external_resource_ids)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        d.id,
                        f.id,
                        f.name,
                        f.flow_type.to_string(),
                        f.source,
                        f.target,
                        attrs.map(|a| a.direction).unwrap_or(0).to_string(),
                        i32::from(attrs.map(|a| a.auth_required).unwrap_or(false)),
                        attrs.map(|a| serde_json::to_string(&a.authorized_users)).transpose()?.unwrap_or_else(|| "[]".into()),
                        serde_json::to_string(&categories)?,
                        attrs.map(|a| a.description.as_str()).unwrap_or(""),
                        f.provenance.to_string(),
                        attrs.map(|a| encode_opt_msg(&a.classification)).unwrap_or_default(),
                        attrs.map(|a| serde_json::to_string(&a.custom)).transpose()?.unwrap_or_else(|| "{}".into()),
                        serde_json::to_string(&f.external_resource_ids)?,
                    ],
                )?;
            }

            for (pid, rego) in &d.policies {
                tx.execute(
                    "INSERT INTO policies (scope_kind, diagram_id, policy_id, rego_source)
                     VALUES ('diagram', ?1, ?2, ?3)",
                    params![d.id, pid, rego],
                )?;
            }
        }

        // Entry points (deferrable FK to diagrams)
        for (group, d_id) in &proto_model.entry_points {
            tx.execute(
                "INSERT INTO model_entry_points (group_name, diagram_id) VALUES (?1, ?2)",
                params![group, d_id],
            )?;
        }

        // Opaque client_blobs (ZERO UI coordinates in sozu-core)
        for blob in &doc.client_blobs {
            tx.execute(
                "INSERT INTO client_blobs (namespace, scope_kind, scope_id, key, content_type, encoding, payload, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    blob.namespace,
                    blob.scope_kind,
                    blob.scope_id,
                    blob.key,
                    blob.content_type,
                    if blob.encoding.is_empty() { "utf8" } else { blob.encoding.as_str() },
                    blob.payload,
                    if blob.updated_at_ms > 0 { blob.updated_at_ms } else { updated_at_ms },
                ],
            )?;
        }

        tx.commit()?;

        // Verify foreign key integrity before closing
        let mut stmt = conn.prepare("PRAGMA foreign_key_check;")?;
        let fk_violations = stmt.query_map([], |_| Ok(()))?.count();
        drop(stmt);
        if fk_violations > 0 {
            return Err(SozuSqliteError::ForeignKeyViolation(fk_violations));
        }
    }

    // Ensure full durability before atomic rename
    tmp.as_file().sync_all()?;
    tmp.persist(target_path)
        .map_err(|e| SozuSqliteError::Io(e.error))?;

    Ok(ProtoSozuFileSummary {
        format_id: SOZU_FORMAT_ID.to_string(),
        container_version: SOZU_CONTAINER_VERSION,
        model_id: proto_model.id.clone(),
        model_name: proto_model.name.clone(),
        content_sha256,
        producer,
        diagram_count: proto_model.diagrams.len() as u32,
        stencil_library_count: doc.stencil_libraries.len() as u32,
        client_blob_count: doc.client_blobs.len() as u32,
        created_at_ms,
        updated_at_ms,
    })
}

fn read_document_from_conn(conn: &Connection) -> Result<ProtoSozuDocument, SozuSqliteError> {
    let (content_sha256, producer, created_at_ms, updated_at_ms): (String, String, i64, i64) =
        conn.query_row(
            "SELECT content_sha256, producer, created_at_ms, updated_at_ms FROM file_meta WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

    let (model_id, model_name, model_desc, model_cls_pb): (String, String, String, Vec<u8>) = conn
        .query_row(
            "SELECT id, name, description, classification_pb FROM model WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

    let mut entry_points = BTreeMap::new();
    {
        let mut stmt = conn.prepare("SELECT group_name, diagram_id FROM model_entry_points")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            entry_points.insert(k, v);
        }
    }

    let mut model_policies = BTreeMap::new();
    let mut diag_policies: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT scope_kind, diagram_id, policy_id, rego_source FROM policies")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (scope, d_id, pid, src) = row?;
            if scope == "model" {
                model_policies.insert(pid, src);
            } else {
                diag_policies.entry(d_id).or_default().insert(pid, src);
            }
        }
    }

    let mut diagrams = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, name, description, classification_pb, governance_pb, custom_json
             FROM diagrams ORDER BY sort_order, id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (d_id, name, description, cls_pb, gov_pb, custom_json) = row?;
            let custom: BTreeMap<String, String> = serde_json::from_str(&custom_json)?;

            // Ports
            let mut ports = Vec::new();
            {
                let mut ps = conn.prepare(
                    "SELECT id, name, direction, internal_node_id FROM diagram_ports WHERE diagram_id = ?1 ORDER BY id",
                )?;
                let prows = ps.query_map([&d_id], |r| {
                    let dir_s: String = r.get(2)?;
                    Ok(ProtoDiagramPort {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        direction: dir_s.parse::<i32>().unwrap_or(0),
                        internal_node_id: r.get(3)?,
                    })
                })?;
                for pr in prows {
                    ports.push(pr?);
                }
            }

            // Entity boundary memberships
            let mut node_boundaries: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut container_boundaries: BTreeMap<String, Vec<String>> = BTreeMap::new();
            {
                let mut bs = conn.prepare(
                    "SELECT entity_kind, entity_id, boundary_id FROM entity_boundaries WHERE diagram_id = ?1 ORDER BY boundary_id",
                )?;
                let brows = bs.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for br in brows {
                    let (kind, eid, bid) = br?;
                    if kind == "node" {
                        node_boundaries.entry(eid).or_default().push(bid);
                    } else {
                        container_boundaries.entry(eid).or_default().push(bid);
                    }
                }
            }

            // Boundaries
            let mut boundaries = Vec::new();
            {
                let mut bs = conn.prepare(
                    "SELECT id, name, boundary_type, parent_boundary_id, description, provenance, classification_pb, custom_json, external_resource_ids
                     FROM boundaries WHERE diagram_id = ?1 ORDER BY id",
                )?;
                let brows = bs.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })?;
                for br in brows {
                    let (id, bname, btype, parent_id, desc, prov, bcls_pb, bcust, ext_ids_s) = br?;
                    boundaries.push(ProtoBoundary {
                        id,
                        name: bname,
                        boundary_type: btype.parse::<i32>().unwrap_or(0),
                        parent_boundary_id: parent_id,
                        provenance: prov.parse::<i32>().unwrap_or(0),
                        external_resource_ids: serde_json::from_str(&ext_ids_s)?,
                        attributes: Some(ProtoBoundaryAttributes {
                            description: desc,
                            custom: serde_json::from_str(&bcust)?,
                            classification: decode_opt_classification(&bcls_pb)?,
                            ..Default::default()
                        }),
                        stencil_ref: None,
                    });
                }
            }

            // Nodes
            let mut nodes = Vec::new();
            {
                let mut ns = conn.prepare(
                    "SELECT id, name, node_type, other_node_type, description, authorized_users_json, provenance, classification_pb, custom_json, external_resource_ids
                     FROM nodes WHERE diagram_id = ?1 ORDER BY id",
                )?;
                let nrows = ns.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })?;
                for nr in nrows {
                    let (
                        id,
                        nname,
                        ntype,
                        other_type,
                        desc,
                        auth_users_s,
                        prov,
                        ncls_pb,
                        ncust,
                        ext_ids_s,
                    ) = nr?;
                    let boundary_ids = node_boundaries.remove(&id).unwrap_or_default();
                    nodes.push(ProtoNode {
                        id,
                        name: nname,
                        node_type: ntype.parse::<i32>().unwrap_or(0),
                        other_node_type: other_type,
                        provenance: prov.parse::<i32>().unwrap_or(0),
                        external_resource_ids: serde_json::from_str(&ext_ids_s)?,
                        boundary_ids,
                        attributes: Some(ProtoNodeAttributes {
                            authorized_users: serde_json::from_str(&auth_users_s)?,
                            description: desc,
                            custom: serde_json::from_str(&ncust)?,
                            classification: decode_opt_classification(&ncls_pb)?,
                            ..Default::default()
                        }),
                        stencil_ref: None,
                    });
                }
            }

            // Container port bindings
            let mut port_bindings: BTreeMap<String, Vec<ProtoContainerPortBinding>> =
                BTreeMap::new();
            {
                let mut pbs = conn.prepare(
                    "SELECT container_id, container_port_id, parent_flow_id FROM container_port_bindings WHERE diagram_id = ?1 ORDER BY container_port_id, parent_flow_id",
                )?;
                let pbrows = pbs.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        ProtoContainerPortBinding {
                            container_port_id: r.get(1)?,
                            parent_flow_id: r.get(2)?,
                        },
                    ))
                })?;
                for pbr in pbrows {
                    let (cid, binding) = pbr?;
                    port_bindings.entry(cid).or_default().push(binding);
                }
            }

            // Container stencils
            let mut container_stencils = Vec::new();
            {
                let mut cs = conn.prepare(
                    "SELECT id, name, description, target_diagram_id, provenance, classification_pb, custom_json, external_resource_ids
                     FROM container_stencils WHERE diagram_id = ?1 ORDER BY id",
                )?;
                let crows = cs.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })?;
                for cr in crows {
                    let (id, cname, desc, target_d, prov, ccls_pb, ccust, ext_ids_s) = cr?;
                    let boundary_ids = container_boundaries.remove(&id).unwrap_or_default();
                    let bindings = port_bindings.remove(&id).unwrap_or_default();
                    container_stencils.push(ProtoContainerStencil {
                        id,
                        name: cname,
                        description: desc,
                        target_diagram_id: target_d,
                        provenance: prov.parse::<i32>().unwrap_or(0),
                        classification: decode_opt_classification(&ccls_pb)?,
                        custom: serde_json::from_str(&ccust)?,
                        external_resource_ids: serde_json::from_str(&ext_ids_s)?,
                        port_bindings: bindings,
                        boundary_ids,
                        ..Default::default()
                    });
                }
            }

            // Flows
            let mut flows = Vec::new();
            {
                let mut fs = conn.prepare(
                    "SELECT id, name, flow_type, source_id, target_id, direction, auth_required, authorized_users_json, categories_json, description, provenance, classification_pb, custom_json, external_resource_ids
                     FROM flows WHERE diagram_id = ?1 ORDER BY id",
                )?;
                let frows = fs.query_map([&d_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, Vec<u8>>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                    ))
                })?;
                for fr in frows {
                    let (
                        id,
                        fname,
                        ftype,
                        source,
                        target,
                        dir,
                        auth_req,
                        auth_users_s,
                        cats_s,
                        desc,
                        prov,
                        fcls_pb,
                        fcust,
                        ext_ids_s,
                    ) = fr?;
                    let raw_cats: Vec<(i32, String)> = serde_json::from_str(&cats_s)?;
                    let categories = raw_cats
                        .into_iter()
                        .map(|(value, label)| ProtoFlowCategory { value, label })
                        .collect();
                    flows.push(ProtoFlow {
                        id,
                        name: fname,
                        flow_type: ftype.parse::<i32>().unwrap_or(0),
                        source,
                        target,
                        provenance: prov.parse::<i32>().unwrap_or(0),
                        external_resource_ids: serde_json::from_str(&ext_ids_s)?,
                        attributes: Some(ProtoFlowAttributes {
                            direction: dir.parse::<i32>().unwrap_or(0),
                            auth_required: auth_req != 0,
                            authorized_users: serde_json::from_str(&auth_users_s)?,
                            categories,
                            description: desc,
                            custom: serde_json::from_str(&fcust)?,
                            classification: decode_opt_classification(&fcls_pb)?,
                            ..Default::default()
                        }),
                        stencil_ref: None,
                    });
                }
            }

            let policies = diag_policies.remove(&d_id).unwrap_or_default();
            diagrams.push(ProtoDiagram {
                id: d_id,
                name,
                description,
                nodes,
                flows,
                boundaries,
                container_stencils,
                policies,
                governance: decode_governance_list(&gov_pb)?,
                custom,
                classification: decode_opt_classification(&cls_pb)?,
                ports,
                ..Default::default()
            });
        }
    }

    // Stencil libraries
    let mut stencil_libraries = Vec::new();
    {
        let mut ls = conn.prepare(
            "SELECT l.id, l.name, l.version, l.source_uri, l.description, l.is_builtin,
                    COALESCE(l.sha256, ''), COALESCE(l.manifest_pb, X''), l.created_at_ms,
                    m.alias, m.enabled, m.sort_order
             FROM stencil_libraries l
             JOIN model_stencil_libraries m ON m.library_id = l.id
             ORDER BY m.sort_order, l.id",
        )?;
        let lrows = ls.query_map([], |r| {
            Ok(ProtoSozuStencilLibrary {
                id: r.get(0)?,
                name: r.get(1)?,
                version: r.get(2)?,
                source_uri: r.get(3)?,
                description: r.get(4)?,
                is_builtin: r.get::<_, i32>(5)? != 0,
                sha256: r.get(6)?,
                manifest_pb: r.get(7)?,
                created_at_ms: r.get(8)?,
                alias: r.get(9)?,
                enabled: r.get::<_, i32>(10)? != 0,
                sort_order: r.get(11)?,
                definitions: Vec::new(),
            })
        })?;
        for lr in lrows {
            let mut lib = lr?;
            let mut ds = conn.prepare(
                "SELECT library_id, stencil_id, kind, name, description,
                        COALESCE(default_node_type, ''), COALESCE(default_classification_pb, X''),
                        COALESCE(icon_ref, ''), metadata_json
                 FROM stencil_definitions WHERE library_id = ?1 ORDER BY stencil_id",
            )?;
            let drows = ds.query_map([&lib.id], |r| {
                Ok(ProtoSozuStencilDefinition {
                    library_id: r.get(0)?,
                    stencil_id: r.get(1)?,
                    kind: r.get(2)?,
                    name: r.get(3)?,
                    description: r.get(4)?,
                    default_node_type: r.get(5)?,
                    default_classification_pb: r.get(6)?,
                    icon_ref: r.get(7)?,
                    metadata_json: r.get(8)?,
                    required_isolation_capabilities: Vec::new(),
                })
            })?;
            for dr in drows {
                lib.definitions.push(dr?);
            }
            stencil_libraries.push(lib);
        }
    }

    // Opaque client_blobs
    let mut client_blobs = Vec::new();
    {
        let mut bs = conn.prepare(
            "SELECT namespace, scope_kind, scope_id, key, content_type, encoding, payload, updated_at_ms
             FROM client_blobs ORDER BY namespace, scope_kind, scope_id, key",
        )?;
        let brows = bs.query_map([], |r| {
            Ok(ProtoSozuClientBlob {
                namespace: r.get(0)?,
                scope_kind: r.get(1)?,
                scope_id: r.get(2)?,
                key: r.get(3)?,
                content_type: r.get(4)?,
                encoding: r.get(5)?,
                payload: r.get(6)?,
                updated_at_ms: r.get(7)?,
            })
        })?;
        for br in brows {
            client_blobs.push(br?);
        }
    }

    Ok(ProtoSozuDocument {
        model: Some(ProtoModel {
            id: model_id,
            name: model_name,
            description: model_desc,
            diagrams,
            entry_points,
            policies: model_policies,
            classification: decode_opt_classification(&model_cls_pb)?,
            ..Default::default()
        }),
        stencil_libraries,
        client_blobs,
        producer,
        content_sha256,
        created_at_ms,
        updated_at_ms,
    })
}

/// Atomically saves a `SaveSozuRequest` Protobuf envelope to `path`, returning `SozuFileSummary` bytes.
pub fn save_sozu_file_pb(path: &Path, req_bytes: &[u8]) -> Result<Vec<u8>, SozuSqliteError> {
    let req = ProtoSaveSozuRequest::decode(req_bytes).map_err(ProtoError::Decode)?;
    let doc = req
        .document
        .ok_or(SozuSqliteError::MissingField("document"))?;
    let summary = write_document_to_path(&doc, path)?;
    Ok(summary.encode_to_vec())
}

/// Loads a `.sozu` file at `path` and returns `SozuDocument` Protobuf wire bytes.
pub fn load_sozu_file_pb(path: &Path) -> Result<Vec<u8>, SozuSqliteError> {
    let conn = open_verified_read_only(path)?;
    let doc = read_document_from_conn(&conn)?;
    Ok(doc.encode_to_vec())
}

/// Inspects a `.sozu` file header/metadata without deserializing full graph bodies.
pub fn inspect_sozu_file_pb(path: &Path) -> Result<Vec<u8>, SozuSqliteError> {
    let conn = open_verified_read_only(path)?;
    let (format_id, container_version, content_sha256, producer, created_at_ms, updated_at_ms): (
        String,
        u32,
        String,
        String,
        i64,
        i64,
    ) = conn.query_row(
        "SELECT format_id, container_version, content_sha256, producer, created_at_ms, updated_at_ms FROM file_meta WHERE singleton = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    )?;
    let (model_id, model_name): (String, String) =
        conn.query_row("SELECT id, name FROM model WHERE singleton = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let diagram_count: u32 = conn.query_row("SELECT COUNT(*) FROM diagrams", [], |r| r.get(0))?;
    let stencil_library_count: u32 =
        conn.query_row("SELECT COUNT(*) FROM stencil_libraries", [], |r| r.get(0))?;
    let client_blob_count: u32 =
        conn.query_row("SELECT COUNT(*) FROM client_blobs", [], |r| r.get(0))?;

    Ok(ProtoSozuFileSummary {
        format_id,
        container_version,
        model_id,
        model_name,
        content_sha256,
        producer,
        diagram_count,
        stencil_library_count,
        client_blob_count,
        created_at_ms,
        updated_at_ms,
    }
    .encode_to_vec())
}

/// Validates container magic, `application_id`, `user_version`, foreign keys, and model graph integrity.
pub fn validate_sozu_file_pb(path: &Path) -> Result<Vec<u8>, SozuSqliteError> {
    let conn = open_verified_read_only(path)?;
    let mut stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let fk_violations = stmt.query_map([], |_| Ok(()))?.count();
    drop(stmt);
    if fk_violations > 0 {
        return Err(SozuSqliteError::ForeignKeyViolation(fk_violations));
    }

    let doc = read_document_from_conn(&conn)?;
    let proto_model = doc
        .model
        .as_ref()
        .ok_or(SozuSqliteError::MissingField("document.model"))?;
    let model = crate::model::Model::try_from(proto_model.clone())?;
    let issues = validate_model(&model);
    Ok(encode_graph_issues(&issues))
}

/// Exports a `SaveSozuRequest` Protobuf envelope directly into raw `.sozu` SQLite bytes.
pub fn export_sozu_bytes_pb(req_bytes: &[u8]) -> Result<Vec<u8>, SozuSqliteError> {
    let req = ProtoSaveSozuRequest::decode(req_bytes).map_err(ProtoError::Decode)?;
    let doc = req
        .document
        .ok_or(SozuSqliteError::MissingField("document"))?;
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("export.sozu");
    write_document_to_path(&doc, &target)?;
    Ok(fs::read(&target)?)
}

/// Imports raw `.sozu` SQLite bytes (verifying magic & `application_id`), returning `SozuDocument` bytes.
pub fn import_sozu_bytes_pb(sqlite_bytes: &[u8]) -> Result<Vec<u8>, SozuSqliteError> {
    verify_sqlite_magic_bytes(sqlite_bytes)?;
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("import.sozu");
    fs::write(&target, sqlite_bytes)?;
    load_sozu_file_pb(&target)
}

/// Compacts a `.sozu` file into `dst_path` using SQLite `VACUUM INTO`.
pub fn vacuum_sozu_file(src_path: &Path, dst_path: &Path) -> Result<(), SozuSqliteError> {
    let conn = open_verified_read_only(src_path)?;
    conn.execute("VACUUM INTO ?1;", params![dst_path.to_string_lossy()])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classification::{Caveat, Classification, Sensitivity};
    use crate::core::flow::Flow;
    use crate::core::node::Node;
    use crate::model::{Diagram, Model};

    fn sample_document() -> ProtoSozuDocument {
        let pii = Classification::new()
            .with_sensitivity(Sensitivity::Restricted)
            .with_caveat(Caveat::Pii);

        let mut d1 = Diagram::new("d-root", "Root Architecture");
        d1.add_node(Node::database("db", "Customer DB").with_classification(pii.clone()));
        d1.add_node(Node::server("api", "API Gateway"));
        d1.add_flow(Flow::data("f1", "Query", "api", "db").with_auth_required(true));

        let mut d2 = Diagram::new("d-sub", "Billing Sub-Diagram");
        d2.add_node(Node::service("svc", "Billing Service"));

        let mut model = Model::new("m-demo", "Demo Multi-Diagram Model");
        model.add_diagram(d1);
        model.add_diagram(d2);
        model.set_entry_point("default", "d-root");
        model.add_policy("custom", "package sozu.custom\n");

        ProtoSozuDocument {
            model: Some(ProtoModel::from(&model)),
            stencil_libraries: vec![
                ProtoSozuStencilLibrary {
                    id: "lib-core".into(),
                    name: "Core Stencils".into(),
                    version: "1.0.0".into(),
                    is_builtin: true,
                    enabled: true,
                    sort_order: 0,
                    definitions: vec![ProtoSozuStencilDefinition {
                        library_id: "lib-core".into(),
                        stencil_id: "db".into(),
                        kind: "node".into(),
                        name: "Database".into(),
                        default_node_type: "7".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ProtoSozuStencilLibrary {
                    id: "lib-cloud".into(),
                    name: "Cloud Stencils".into(),
                    version: "2.1.0".into(),
                    alias: "cloud".into(),
                    enabled: true,
                    sort_order: 1,
                    ..Default::default()
                },
            ],
            client_blobs: vec![ProtoSozuClientBlob {
                namespace: "dev.sozu.studio".into(),
                scope_kind: "model".into(),
                scope_id: String::new(),
                key: "layout.textproto".into(),
                content_type: "text/x-protobuf-text".into(),
                encoding: "utf8".into(),
                payload: b"nodes { id: \"db\" x: 100 y: 200 }".to_vec(),
                updated_at_ms: 1_700_000_000_000,
            }],
            producer: "sozu-core-test/0.1.1".into(),
            content_sha256: String::new(),
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_000_123,
        }
    }

    #[test]
    fn roundtrip_multi_diagram_multi_library_client_blobs_and_no_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("demo.sozu");
        let doc = sample_document();
        let req_pb = ProtoSaveSozuRequest {
            document: Some(doc.clone()),
        }
        .encode_to_vec();

        let summary_pb = save_sozu_file_pb(&path, &req_pb).expect("save .sozu");
        let summary = ProtoSozuFileSummary::decode(summary_pb.as_slice()).unwrap();
        assert_eq!(summary.format_id, SOZU_FORMAT_ID);
        assert_eq!(summary.container_version, 2);
        assert_eq!(summary.diagram_count, 2);
        assert_eq!(summary.stencil_library_count, 2);
        assert_eq!(summary.client_blob_count, 1);
        assert_eq!(summary.content_sha256.len(), 64);

        // Zero -wal / -shm sidecar files at rest
        assert!(!dir.path().join("demo.sozu-wal").exists());
        assert!(!dir.path().join("demo.sozu-shm").exists());

        // Inspect matches summary
        let inspected =
            ProtoSozuFileSummary::decode(inspect_sozu_file_pb(&path).expect("inspect").as_slice())
                .unwrap();
        assert_eq!(inspected, summary);

        // Load preserves diagrams, libraries, and opaque client_blobs
        let loaded =
            ProtoSozuDocument::decode(load_sozu_file_pb(&path).expect("load").as_slice()).unwrap();
        assert_eq!(loaded.stencil_libraries.len(), 2);
        assert_eq!(loaded.client_blobs.len(), 1);
        assert_eq!(loaded.client_blobs[0].namespace, "dev.sozu.studio");
        assert_eq!(
            loaded.client_blobs[0].payload,
            b"nodes { id: \"db\" x: 100 y: 200 }"
        );
        let loaded_model = loaded.model.unwrap();
        assert_eq!(loaded_model.diagrams.len(), 2);
        assert_eq!(
            loaded_model.policies.get("custom").map(String::as_str),
            Some("package sozu.custom\n")
        );

        // Validate reports zero graph issues
        let issues_pb = validate_sozu_file_pb(&path).expect("validate");
        assert!(crate::proto::engine::decode_graph_issues(&issues_pb)
            .unwrap()
            .is_empty());

        // VACUUM INTO compaction succeeds and remains readable
        let compacted = dir.path().join("compacted.sozu");
        vacuum_sozu_file(&path, &compacted).expect("vacuum");
        assert!(compacted.exists());
        assert!(inspect_sozu_file_pb(&compacted).is_ok());

        // Bytes export / import roundtrip
        let raw_bytes = export_sozu_bytes_pb(&req_pb).expect("export bytes");
        assert_eq!(&raw_bytes[..16], SQLITE_HEADER_MAGIC);
        let imported = ProtoSozuDocument::decode(
            import_sozu_bytes_pb(&raw_bytes)
                .expect("import bytes")
                .as_slice(),
        )
        .unwrap();
        assert_eq!(imported.client_blobs.len(), 1);
    }

    #[test]
    fn rejects_corrupt_and_non_sozu_sqlite_files() {
        let dir = tempfile::tempdir().unwrap();

        // Bad magic bytes
        let junk_path = dir.path().join("junk.sozu");
        fs::write(&junk_path, b"not a sqlite file at all").unwrap();
        assert!(matches!(
            load_sozu_file_pb(&junk_path),
            Err(SozuSqliteError::InvalidSqliteMagic)
        ));
        assert!(matches!(
            import_sozu_bytes_pb(b"short"),
            Err(SozuSqliteError::InvalidSqliteMagic)
        ));

        // Valid SQLite file with wrong application_id
        let other_path = dir.path().join("other.db");
        {
            let conn = Connection::open(&other_path).unwrap();
            conn.execute_batch("PRAGMA application_id = 12345; CREATE TABLE t (x INT);")
                .unwrap();
        }
        assert!(matches!(
            load_sozu_file_pb(&other_path),
            Err(SozuSqliteError::InvalidApplicationId(12345))
        ));
    }
}
