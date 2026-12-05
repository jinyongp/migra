//! Fixed native-catalog assets for trusted host composition. These bytes are
//! not a signed release attestation, native open or live retention proof.
use migra_contracts::{
    ArtifactRef, OpaqueId, SchemaRef, UInt64Decimal, codec,
    codec::JsonBoundaryError,
    commands::{CanonicalDocument, CodecErrorCode},
    domain::{ArtifactEntry, Name, SchemaClosure},
    storage::CatalogProfile,
};

pub const ENGINE_VERSION: &str = "3.54.1";
pub const ENGINE_SOURCE_ID: &str =
    "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76";

// Bump this contract if a writer can produce catalog records that an earlier
// v1 implementation cannot read or interpret. Build provenance stays separate.
#[cfg(feature = "sqlite")]
pub(crate) const STORAGE_CONTRACT: &str = "migra.sqlite.catalog/v1";

#[cfg(feature = "sqlite")]
pub(crate) fn legacy_provenance(reference: &ArtifactRef) -> bool {
    reference.kind == "migra.data"
        && reference.format_revision == 1
        && reference.byte_length.0 == "1335"
        && reference.digest.0
            == "sha256:d908f51e86a36f406d06c643605cebed23cba44b6daf4b7f5e1ad3a15a8dcf58"
}

// The native creator executes these same bytes. Do not duplicate the layout in
// the descriptor or derive a schema from a handwritten substitute.
pub(crate) const DDL: &str = "
CREATE TABLE catalog_meta (name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE catalog_rows (key BLOB PRIMARY KEY, namespace TEXT NOT NULL, record BLOB NOT NULL) STRICT, WITHOUT ROWID;
CREATE INDEX catalog_namespace ON catalog_rows(namespace,key);
CREATE TABLE catalog_edges (owner BLOB NOT NULL, subject BLOB NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(owner,subject,kind)) STRICT, WITHOUT ROWID;
CREATE INDEX catalog_subject ON catalog_edges(kind,subject,owner);
";

pub struct CatalogProfileAsset {
    reference: ArtifactRef,
    bytes: Vec<u8>,
}
impl CatalogProfileAsset {
    pub fn reference(&self) -> &ArtifactRef {
        &self.reference
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub struct BuiltinCatalogProfile {
    profile: CatalogProfile,
    schemas: SchemaClosure,
    assets: Vec<CatalogProfileAsset>,
}
fn asset(kind: &str, document: CanonicalDocument) -> CatalogProfileAsset {
    CatalogProfileAsset {
        reference: ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: UInt64Decimal(document.bytes.len().to_string()),
        },
        bytes: document.bytes,
    }
}
impl BuiltinCatalogProfile {
    /// `observed_fs_profile` must come from the admitted native directory. This
    /// function validates a label only; the native opener rechecks the real root.
    pub fn new(observed_fs_profile: &str) -> Result<Self, JsonBoundaryError> {
        if observed_fs_profile.is_empty()
            || observed_fs_profile.len() > 4096
            || observed_fs_profile.chars().any(char::is_control)
        {
            return Err(JsonBoundaryError {
                code: CodecErrorCode::InvalidValue,
                line: 0,
                column: 0,
            });
        }
        let schema = asset(
            "migra.schema",
            migra_contracts::storage_codec::catalog_record_schema()?,
        );
        let reader = SchemaRef {
            id: "migra.catalog.record".into(),
            revision: 1,
            digest: schema.reference.digest.clone(),
        };
        let sources: Vec<_> = [
            ("catalog.engine", include_bytes!("sqlite/mod.rs").as_slice()),
            ("catalog.rows", include_bytes!("sqlite/rows.rs").as_slice()),
            (
                "catalog.transaction",
                include_bytes!("sqlite/transaction.rs").as_slice(),
            ),
            (
                "catalog.native",
                include_bytes!("sqlite/native.rs").as_slice(),
            ),
            ("catalog.profile", include_bytes!("profile.rs").as_slice()),
            (
                "catalog.package",
                include_bytes!("../Cargo.toml").as_slice(),
            ),
        ]
        .into_iter()
        .map(|(name, bytes)| {
            serde_json::json!({
                "name": name, "raw_sha256": codec::sha256(bytes),
                "byte_length": bytes.len().to_string()
            })
        })
        .collect();
        let manifest = asset(
            "migra.data",
            codec::canonical_json(
                "migra/data/1/jcs-rfc8785-v1",
                &serde_json::json!({
                    "implementation": "migra/native-sqlite-catalog",
                    "package_version": env!("CARGO_PKG_VERSION"),
                    "format": "1", "sqlite_version": ENGINE_VERSION,
                    "sqlite_source_id": ENGINE_SOURCE_ID,
                    "ddl_raw_sha256": codec::sha256(DDL.as_bytes()),
                    "record_schema_digest": schema.reference.digest,
                    "provenance": "embedded-source-manifest",
                    "release_signature_verified": false,
                    "source_tree_verified": false,
                    "sources": sources
                }),
            )?,
        );
        Ok(Self {
            profile: CatalogProfile {
                id: OpaqueId("migra.sqlite.catalog".into()),
                format_revision: 1,
                reader_schema: reader.clone(),
                writer_schema: Some(reader.clone()),
                engine_version: ENGINE_VERSION.into(),
                engine_source_id: ENGINE_SOURCE_ID.into(),
                build_provenance: manifest.reference.clone(),
                fs_profile: OpaqueId(observed_fs_profile.into()),
            },
            schemas: SchemaClosure {
                roots: vec![reader],
                documents: vec![ArtifactEntry {
                    name: Name("catalog.record.schema".into()),
                    artifact: schema.reference.clone(),
                }],
                supported_vocabularies: [
                    "core",
                    "applicator",
                    "validation",
                    "unevaluated",
                    "meta-data",
                    "format-annotation",
                    "format-assertion",
                    "content",
                ]
                .into_iter()
                .map(|name| format!("https://json-schema.org/draft/2020-12/vocab/{name}"))
                .collect(),
            },
            assets: vec![schema, manifest],
        })
    }
    pub fn profile(&self) -> &CatalogProfile {
        &self.profile
    }
    pub fn schemas(&self) -> &SchemaClosure {
        &self.schemas
    }
    pub fn assets(&self) -> &[CatalogProfileAsset] {
        &self.assets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{
        commands::{CodecError, CodecLimits},
        protocol::ProtocolCodec,
        registry::BuiltinRegistry,
    };
    #[test]
    fn fixed_assets_match_actual_protocol_schema_and_source_layout_without_native_io() {
        let fixed = BuiltinCatalogProfile::new("observed-local-profile").unwrap();
        let registry = BuiltinRegistry::load(|cause: codec::CodecFailure| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
        let protocol = ProtocolCodec::new(&registry);
        for asset in fixed.assets() {
            protocol
                .verify_artifact(
                    asset.reference(),
                    asset.bytes(),
                    CodecLimits {
                        max_bytes: UInt64Decimal("1048576".into()),
                        max_depth: 64,
                        max_items: UInt64Decimal("65536".into()),
                    },
                )
                .unwrap();
        }
        let schema = &fixed.assets()[0];
        assert_eq!(schema.reference.digest, fixed.profile.reader_schema.digest);
        assert_eq!(
            schema.bytes,
            migra_contracts::storage_codec::catalog_record_schema()
                .unwrap()
                .bytes
        );
        assert_eq!(fixed.schemas.documents[0].artifact, schema.reference);
        let manifest: serde_json::Value =
            serde_json::from_slice(fixed.assets()[1].bytes()).unwrap();
        assert_eq!(
            manifest["ddl_raw_sha256"],
            serde_json::json!(codec::sha256(DDL.as_bytes()))
        );
        assert_eq!(manifest["release_signature_verified"], false);
        assert_eq!(manifest["source_tree_verified"], false);
        assert_eq!(fixed.profile.build_provenance, fixed.assets()[1].reference);
        assert_eq!(fixed.profile.engine_source_id, ENGINE_SOURCE_ID);
    }
    #[test]
    fn observed_filesystem_label_is_required_and_does_not_change_fixed_asset_bytes() {
        for label in ["", "bad\nprofile", &"a".repeat(4097)] {
            assert!(BuiltinCatalogProfile::new(label).is_err());
        }
        let a = BuiltinCatalogProfile::new("first").unwrap();
        let b = BuiltinCatalogProfile::new("second").unwrap();
        assert_ne!(a.profile.fs_profile, b.profile.fs_profile);
        assert_eq!(a.profile.build_provenance, b.profile.build_provenance);
        assert_eq!(a.profile.reader_schema, b.profile.reader_schema);
    }
}
