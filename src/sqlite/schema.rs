//! `.sozu` SQLite 3 container schema v2 DDL and pragmas (backward-compatible with v1 reads).
//!
//! Strictly matches `Sozu Document Format.md`:
//! - `application_id = 0x534F5A55` (ASCII `"SOZU"`)
//! - `user_version = 2` (accepts `container_version IN (1, 2)` on read)
//! - `journal_mode = DELETE` (single portable file at rest, zero `-wal`/`-shm` sidecars)
//! - `synchronous = FULL`, `foreign_keys = ON`, `trusted_schema = OFF`
//! - Draft-safe omitted FKs on `flows.source_id`/`target_id`, `diagram_ports.internal_node_id`,
//!   `container_stencils.target_diagram_id`, and `boundaries.parent_boundary_id`.

pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
pub const SOZU_APPLICATION_ID: i32 = 0x534F_5A55; // 1397709397 ("SOZU")
pub const SOZU_CONTAINER_VERSION: u32 = 2;
pub const SOZU_FORMAT_ID: &str = "sozu-document";

pub const PRAGMAS_SQL: &str = "\
PRAGMA application_id = 1397709397;
PRAGMA user_version = 2;
PRAGMA page_size = 4096;
PRAGMA journal_mode = DELETE;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA trusted_schema = OFF;
";

pub const READ_PRAGMAS_SQL: &str = "\
PRAGMA foreign_keys = ON;
PRAGMA trusted_schema = OFF;
";

pub const SCHEMA_V1_SQL: &str = "\
CREATE TABLE file_meta (
  singleton          INTEGER PRIMARY KEY CHECK (singleton = 1),
  format_id          TEXT    NOT NULL CHECK (format_id = 'sozu-document'),
  container_version  INTEGER NOT NULL CHECK (container_version IN (1, 2)),
  model_proto_pkg    TEXT    NOT NULL DEFAULT 'model',
  content_sha256     TEXT    NOT NULL,
  producer           TEXT    NOT NULL,
  created_at_ms      INTEGER NOT NULL,
  updated_at_ms      INTEGER NOT NULL
);

CREATE TABLE model (
  singleton          INTEGER PRIMARY KEY CHECK (singleton = 1),
  id                 TEXT    NOT NULL UNIQUE,
  name               TEXT    NOT NULL,
  description        TEXT    NOT NULL DEFAULT '',
  classification_pb  BLOB    NOT NULL DEFAULT X''
);

CREATE TABLE model_entry_points (
  group_name  TEXT PRIMARY KEY,
  diagram_id  TEXT NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE stencil_libraries (
  id             TEXT    PRIMARY KEY,
  name           TEXT    NOT NULL,
  version        TEXT    NOT NULL,
  source_uri     TEXT    NOT NULL DEFAULT '',
  description    TEXT    NOT NULL DEFAULT '',
  is_builtin     INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
  sha256         TEXT,
  manifest_pb    BLOB,
  created_at_ms  INTEGER NOT NULL
);

CREATE TABLE model_stencil_libraries (
  model_id    TEXT    NOT NULL REFERENCES model(id) ON DELETE CASCADE,
  library_id  TEXT    NOT NULL REFERENCES stencil_libraries(id) ON DELETE RESTRICT,
  alias       TEXT    NOT NULL DEFAULT '',
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  sort_order  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (model_id, library_id)
);

CREATE TABLE stencil_definitions (
  library_id                 TEXT NOT NULL REFERENCES stencil_libraries(id) ON DELETE CASCADE,
  stencil_id                 TEXT NOT NULL,
  kind                       TEXT NOT NULL CHECK (kind IN ('node', 'flow', 'boundary', 'container')),
  name                       TEXT NOT NULL,
  description                TEXT NOT NULL DEFAULT '',
  default_node_type          TEXT,
  default_classification_pb  BLOB,
  icon_ref                   TEXT,
  metadata_json              TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (library_id, stencil_id)
);

CREATE TABLE diagrams (
  id                 TEXT    PRIMARY KEY,
  name               TEXT    NOT NULL,
  description        TEXT    NOT NULL DEFAULT '',
  classification_pb  BLOB    NOT NULL DEFAULT X'',
  governance_pb      BLOB    NOT NULL DEFAULT X'',
  custom_json        TEXT    NOT NULL DEFAULT '{}',
  sort_order         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE diagram_ports (
  diagram_id        TEXT NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE,
  id                TEXT NOT NULL,
  name              TEXT NOT NULL,
  direction         TEXT NOT NULL,
  internal_node_id  TEXT NOT NULL,
  PRIMARY KEY (diagram_id, id)
);

CREATE TABLE boundaries (
  diagram_id             TEXT NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE,
  id                     TEXT NOT NULL,
  name                   TEXT NOT NULL,
  boundary_type          TEXT NOT NULL,
  parent_boundary_id     TEXT NOT NULL DEFAULT '',
  description            TEXT NOT NULL DEFAULT '',
  provenance             TEXT NOT NULL,
  classification_pb      BLOB NOT NULL DEFAULT X'',
  custom_json            TEXT NOT NULL DEFAULT '{}',
  external_resource_ids  TEXT NOT NULL DEFAULT '[]',
  stencil_library_id     TEXT,
  stencil_id             TEXT,
  PRIMARY KEY (diagram_id, id),
  CHECK ((stencil_library_id IS NULL) = (stencil_id IS NULL)),
  FOREIGN KEY (stencil_library_id, stencil_id)
    REFERENCES stencil_definitions(library_id, stencil_id) ON DELETE SET NULL
);

CREATE TABLE nodes (
  diagram_id             TEXT NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE,
  id                     TEXT NOT NULL,
  name                   TEXT NOT NULL,
  node_type              TEXT NOT NULL,
  other_node_type        TEXT NOT NULL DEFAULT '',
  description            TEXT NOT NULL DEFAULT '',
  authorized_users_json  TEXT NOT NULL DEFAULT '[]',
  provenance             TEXT NOT NULL,
  classification_pb      BLOB NOT NULL DEFAULT X'',
  custom_json            TEXT NOT NULL DEFAULT '{}',
  external_resource_ids  TEXT NOT NULL DEFAULT '[]',
  stencil_library_id     TEXT,
  stencil_id             TEXT,
  PRIMARY KEY (diagram_id, id),
  CHECK ((stencil_library_id IS NULL) = (stencil_id IS NULL)),
  FOREIGN KEY (stencil_library_id, stencil_id)
    REFERENCES stencil_definitions(library_id, stencil_id) ON DELETE SET NULL
);

CREATE TABLE container_stencils (
  diagram_id             TEXT NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE,
  id                     TEXT NOT NULL,
  name                   TEXT NOT NULL,
  description            TEXT NOT NULL DEFAULT '',
  target_diagram_id      TEXT NOT NULL,
  provenance             TEXT NOT NULL,
  classification_pb      BLOB NOT NULL DEFAULT X'',
  custom_json            TEXT NOT NULL DEFAULT '{}',
  external_resource_ids  TEXT NOT NULL DEFAULT '[]',
  stencil_library_id     TEXT,
  stencil_id             TEXT,
  PRIMARY KEY (diagram_id, id),
  CHECK ((stencil_library_id IS NULL) = (stencil_id IS NULL)),
  FOREIGN KEY (stencil_library_id, stencil_id)
    REFERENCES stencil_definitions(library_id, stencil_id) ON DELETE SET NULL
);

CREATE TABLE container_port_bindings (
  diagram_id         TEXT NOT NULL,
  container_id       TEXT NOT NULL,
  container_port_id  TEXT NOT NULL,
  parent_flow_id     TEXT NOT NULL,
  PRIMARY KEY (diagram_id, container_id, container_port_id, parent_flow_id),
  FOREIGN KEY (diagram_id, container_id)
    REFERENCES container_stencils(diagram_id, id) ON DELETE CASCADE
);

CREATE TABLE entity_boundaries (
  diagram_id   TEXT NOT NULL,
  entity_kind  TEXT NOT NULL CHECK (entity_kind IN ('node', 'container')),
  entity_id    TEXT NOT NULL,
  boundary_id  TEXT NOT NULL,
  PRIMARY KEY (diagram_id, entity_kind, entity_id, boundary_id),
  FOREIGN KEY (diagram_id, boundary_id)
    REFERENCES boundaries(diagram_id, id) ON DELETE CASCADE
);

CREATE TABLE flows (
  diagram_id             TEXT    NOT NULL REFERENCES diagrams(id) ON DELETE CASCADE,
  id                     TEXT    NOT NULL,
  name                   TEXT    NOT NULL,
  flow_type              TEXT    NOT NULL,
  source_id              TEXT    NOT NULL,
  target_id              TEXT    NOT NULL,
  direction              TEXT    NOT NULL,
  auth_required          INTEGER NOT NULL DEFAULT 0 CHECK (auth_required IN (0, 1)),
  authorized_users_json  TEXT    NOT NULL DEFAULT '[]',
  categories_json        TEXT    NOT NULL DEFAULT '[]',
  description            TEXT    NOT NULL DEFAULT '',
  provenance             TEXT    NOT NULL,
  classification_pb      BLOB    NOT NULL DEFAULT X'',
  custom_json            TEXT    NOT NULL DEFAULT '{}',
  external_resource_ids  TEXT    NOT NULL DEFAULT '[]',
  stencil_library_id     TEXT,
  stencil_id             TEXT,
  PRIMARY KEY (diagram_id, id),
  CHECK ((stencil_library_id IS NULL) = (stencil_id IS NULL)),
  FOREIGN KEY (stencil_library_id, stencil_id)
    REFERENCES stencil_definitions(library_id, stencil_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS interactions (
  id                       TEXT    PRIMARY KEY,
  name                     TEXT    NOT NULL,
  description              TEXT    NOT NULL DEFAULT '',
  suppress_size_warning    INTEGER NOT NULL DEFAULT 0 CHECK (suppress_size_warning IN (0, 1)),
  review_status            TEXT    NOT NULL DEFAULT 'UNREVIEWED',
  reviewed_content_sha256  TEXT    NOT NULL DEFAULT '',
  classification_pb        BLOB    NOT NULL DEFAULT X'',
  governance_pb            BLOB    NOT NULL DEFAULT X'',
  custom_json              TEXT    NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS interaction_nodes (
  interaction_id  TEXT NOT NULL REFERENCES interactions(id) ON DELETE CASCADE,
  node_id         TEXT NOT NULL,
  PRIMARY KEY (interaction_id, node_id)
);

CREATE TABLE IF NOT EXISTS interaction_flows (
  interaction_id  TEXT NOT NULL REFERENCES interactions(id) ON DELETE CASCADE,
  flow_id         TEXT NOT NULL,
  PRIMARY KEY (interaction_id, flow_id)
);

CREATE TABLE IF NOT EXISTS intended_paths (
  interaction_id  TEXT NOT NULL REFERENCES interactions(id) ON DELETE CASCADE,
  id              TEXT NOT NULL,
  name            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (interaction_id, id)
);

CREATE TABLE IF NOT EXISTS intended_steps (
  interaction_id    TEXT    NOT NULL,
  intended_path_id  TEXT    NOT NULL,
  step_order        INTEGER NOT NULL,
  flow_id           TEXT    NOT NULL,
  annotation        TEXT    NOT NULL DEFAULT '',
  provenance        TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (interaction_id, intended_path_id, step_order),
  FOREIGN KEY (interaction_id, intended_path_id)
    REFERENCES intended_paths(interaction_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS interaction_links (
  id                     TEXT PRIMARY KEY,
  source_interaction_id  TEXT NOT NULL,
  target_interaction_id  TEXT NOT NULL,
  shared_entity_ids      TEXT NOT NULL DEFAULT '[]',
  description            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE policies (
  scope_kind   TEXT NOT NULL CHECK (scope_kind IN ('model', 'diagram')),
  diagram_id   TEXT NOT NULL DEFAULT '',
  policy_id    TEXT NOT NULL,
  rego_source  TEXT NOT NULL,
  PRIMARY KEY (scope_kind, diagram_id, policy_id),
  CHECK ((scope_kind = 'model' AND diagram_id = '') OR (scope_kind = 'diagram' AND diagram_id <> ''))
);

CREATE TABLE client_blobs (
  namespace     TEXT    NOT NULL,
  scope_kind    TEXT    NOT NULL CHECK (scope_kind IN ('model', 'diagram', 'entity', 'library')),
  scope_id      TEXT    NOT NULL DEFAULT '',
  key           TEXT    NOT NULL,
  content_type  TEXT    NOT NULL,
  encoding      TEXT    NOT NULL DEFAULT 'utf8' CHECK (encoding IN ('raw', 'utf8')),
  payload       BLOB    NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (namespace, scope_kind, scope_id, key)
);

CREATE INDEX idx_flows_endpoints ON flows(diagram_id, source_id, target_id);
CREATE INDEX idx_entity_boundaries_bid ON entity_boundaries(diagram_id, boundary_id);
CREATE INDEX idx_container_target ON container_stencils(target_diagram_id);
CREATE INDEX idx_stencil_defs_kind ON stencil_definitions(kind);
";
