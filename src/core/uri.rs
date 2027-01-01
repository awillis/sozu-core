//! Storage-agnostic `sozu://` URI parser and formatter (`no_std`/`wasm32`-safe).
//!
//! Grammar:
//! ```text
//! sozu://<authority>/<model-id>[/<kind>/<entity-id>][?rev=<sha256|semver|latest>]
//! ```
//! Example authorities: `self`, `local`, or an Enterprise host/tenant slug.

use core::fmt;
use thiserror::Error;

/// Parsed `sozu://` model or entity URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SozuUri {
    pub authority: String,
    pub model_id: String,
    pub entity_kind: Option<String>,
    pub entity_id: Option<String>,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SozuUriError {
    #[error("URI must start with 'sozu://'")]
    InvalidScheme,
    #[error("URI authority must not be empty")]
    EmptyAuthority,
    #[error("URI model_id must not be empty")]
    EmptyModelId,
    #[error("entity path must have both kind and id: '/<kind>/<entity-id>'")]
    IncompleteEntityPath,
    #[error("unsupported query parameter '{0}' (expected 'rev')")]
    UnsupportedQueryParam(String),
}

impl SozuUri {
    /// Parses a `sozu://` URI string.
    pub fn parse(raw: &str) -> Result<Self, SozuUriError> {
        let rest = raw
            .trim()
            .strip_prefix("sozu://")
            .ok_or(SozuUriError::InvalidScheme)?;

        let (path_part, query_part) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };

        let mut segments = path_part.split('/').filter(|s| !s.is_empty());
        let authority = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(SozuUriError::EmptyAuthority)?
            .to_string();
        let model_id = segments
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(SozuUriError::EmptyModelId)?
            .to_string();

        let (entity_kind, entity_id) = match (segments.next(), segments.next()) {
            (None, None) => (None, None),
            (Some(kind), Some(id)) => (Some(kind.to_string()), Some(id.to_string())),
            _ => return Err(SozuUriError::IncompleteEntityPath),
        };

        let mut revision = None;
        if let Some(q) = query_part {
            for pair in q.split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k == "rev" {
                    if !v.is_empty() {
                        revision = Some(v.to_string());
                    }
                } else {
                    return Err(SozuUriError::UnsupportedQueryParam(k.to_string()));
                }
            }
        }

        Ok(Self {
            authority,
            model_id,
            entity_kind,
            entity_id,
            revision,
        })
    }
}

impl fmt::Display for SozuUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sozu://{}/{}", self.authority, self.model_id)?;
        if let (Some(kind), Some(id)) = (&self.entity_kind, &self.entity_id) {
            write!(f, "/{kind}/{id}")?;
        }
        if let Some(rev) = &self.revision {
            write!(f, "?rev={rev}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_sozu_uris() {
        let model_uri = SozuUri::parse("sozu://self/m-payments").unwrap();
        assert_eq!(model_uri.authority, "self");
        assert_eq!(model_uri.model_id, "m-payments");
        assert_eq!(model_uri.entity_kind, None);
        assert_eq!(model_uri.revision, None);
        assert_eq!(model_uri.to_string(), "sozu://self/m-payments");

        let ent_uri =
            SozuUri::parse("sozu://local/m-payments/interaction/checkout?rev=latest").unwrap();
        assert_eq!(ent_uri.authority, "local");
        assert_eq!(ent_uri.model_id, "m-payments");
        assert_eq!(ent_uri.entity_kind.as_deref(), Some("interaction"));
        assert_eq!(ent_uri.entity_id.as_deref(), Some("checkout"));
        assert_eq!(ent_uri.revision.as_deref(), Some("latest"));
        assert_eq!(
            ent_uri.to_string(),
            "sozu://local/m-payments/interaction/checkout?rev=latest"
        );
    }

    #[test]
    fn rejects_invalid_sozu_uris() {
        assert_eq!(
            SozuUri::parse("https://self/m1"),
            Err(SozuUriError::InvalidScheme)
        );
        assert_eq!(
            SozuUri::parse("sozu:///m1"),
            Err(SozuUriError::EmptyModelId)
        );
        assert_eq!(
            SozuUri::parse("sozu://self/m1/node"),
            Err(SozuUriError::IncompleteEntityPath)
        );
        assert_eq!(
            SozuUri::parse("sozu://self/m1?foo=bar"),
            Err(SozuUriError::UnsupportedQueryParam("foo".into()))
        );
    }
}
