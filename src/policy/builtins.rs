//! Built-in starter Rego v1 policies.

pub const CONNECTION_INTEGRITY_ID: &str = "connection_integrity.rego";
pub const CONNECTION_INTEGRITY_REGO: &str =
    include_str!("../../policies/connection_integrity.rego");

pub const CLASSIFICATION_SECURITY_ID: &str = "classification_security.rego";
pub const CLASSIFICATION_SECURITY_REGO: &str =
    include_str!("../../policies/classification_security.rego");

pub const BOUNDARY_INTEGRITY_ID: &str = "boundary_integrity.rego";
pub const BOUNDARY_INTEGRITY_REGO: &str = include_str!("../../policies/boundary_integrity.rego");

pub const INTERACTION_INTEGRITY_ID: &str = "interaction_integrity.rego";
pub const INTERACTION_INTEGRITY_REGO: &str =
    include_str!("../../policies/interaction_integrity.rego");

/// Returns all built-in starter policies as `(id, rego_source)` pairs.
pub fn builtin_policies() -> [(&'static str, &'static str); 4] {
    [
        (CONNECTION_INTEGRITY_ID, CONNECTION_INTEGRITY_REGO),
        (CLASSIFICATION_SECURITY_ID, CLASSIFICATION_SECURITY_REGO),
        (BOUNDARY_INTEGRITY_ID, BOUNDARY_INTEGRITY_REGO),
        (INTERACTION_INTEGRITY_ID, INTERACTION_INTEGRITY_REGO),
    ]
}
