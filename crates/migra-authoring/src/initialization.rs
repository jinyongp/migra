//! Deterministic initial source bytes from the shipped reader/compiler profile.
//! No IDs, files, runtime selection or verified release metadata are invented.
use crate::{SchemaValidationBytes, frontend::BuiltinTomlFrontend, toml};
use migra_app::management::InitialSourceFile;
use migra_contracts::{
    self as w, codec,
    commands::{LockDocument, LockDocumentKind, ProjectConfigPins},
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};

#[derive(Debug)]
pub enum InitialProjectFailure {
    InvalidInput,
    Boundary(codec::JsonBoundaryError),
    Semantic(w::semantic_json::SemanticBridgeError),
    Source(toml::ReadFailure),
    Codec(w::commands::CodecError),
}
pub struct BuiltinProjectTemplate {
    frontend: BuiltinTomlFrontend<()>,
    compiler: c::PinnedComponent,
    compiler_bytes: SchemaValidationBytes,
    profile: SchemaValidationBytes,
}
pub struct PreparedInitialProject {
    files: Vec<InitialSourceFile>,
    lock: LockDocument,
    lock_artifact: c::ArtifactRef,
}
impl PreparedInitialProject {
    pub fn files(&self) -> &[InitialSourceFile] {
        &self.files
    }
    pub fn into_files(self) -> Vec<InitialSourceFile> {
        self.files
    }
    pub fn lock(&self) -> &LockDocument {
        &self.lock
    }
    pub fn lock_artifact(&self) -> &c::ArtifactRef {
        &self.lock_artifact
    }
    /// A source build/builtin descriptor is not a verified CLI release pin.
    pub fn execution_eligible(&self) -> bool {
        false
    }
    pub fn missing_pins(&self) -> Vec<c::Name> {
        vec![
            StandardScalars
                .name("cli.release".into())
                .expect("fixed pin role"),
        ]
    }
}
impl BuiltinProjectTemplate {
    pub fn new() -> Result<Self, InitialProjectFailure> {
        use InitialProjectFailure as F;
        let frontend = BuiltinTomlFrontend::new(()).map_err(F::Boundary)?;
        let (compiler, compiler_bytes) = crate::compiler::builtin_descriptor();
        let reader = w::semantic_json::reader_profile(frontend.reader()).map_err(F::Semantic)?;
        let document=codec::canonical_json("migra/data/1/jcs-rfc8785-v1",&serde_json::json!({
            "implementation":"migra/builtin-project-template","package_version":env!("CARGO_PKG_VERSION"),
            "profile":"initial-empty-project-v1","source_format":"toml-1.0","config":"migra.toml","lock":"migra.lock.json",
            "config_version":"absent","project_id":"native-reservation","store_ref":"host-registered-alias",
            "name":"escaped-comment","publication":"absent-only","cli_release":"not-selected",
            "reader":reader,"compiler":w::semantic_json::component(&compiler).map_err(F::Semantic)?,
            "schemas":w::semantic_json::schema_closure(frontend.schemas()).map_err(F::Semantic)?,
        })).map_err(F::Boundary)?;
        let reference = w::raw_core::artifact(&w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
        })
        .map_err(|_| F::InvalidInput)?;
        Ok(Self {
            frontend,
            compiler,
            compiler_bytes,
            profile: SchemaValidationBytes {
                reference,
                bytes: document.bytes,
            },
        })
    }
    pub fn profile(&self) -> &c::ArtifactRef {
        &self.profile.reference
    }
    /// Host composition must publish/retain these exact bytes. Their existence
    /// in memory alone proves neither live retention nor execution authority.
    pub fn fixed_bytes(&self) -> Vec<SchemaValidationBytes> {
        let mut bytes = self.frontend.fixed_bytes();
        bytes.push(SchemaValidationBytes {
            reference: self.compiler_bytes.reference.clone(),
            bytes: self.compiler_bytes.bytes.clone(),
        });
        bytes.push(SchemaValidationBytes {
            reference: self.profile.reference.clone(),
            bytes: self.profile.bytes.clone(),
        });
        bytes
    }
    pub fn prepare(
        &self,
        project_id: &c::ProjectId,
        store_ref: &str,
        name: Option<&str>,
    ) -> Result<PreparedInitialProject, InitialProjectFailure> {
        use InitialProjectFailure as F;
        if project_id.as_str().len() > 4096
            || store_ref.is_empty()
            || store_ref.len() > 4096
            || store_ref.chars().any(char::is_control)
            || name.is_some_and(|name| name.is_empty() || name.len() > 4096 || name.contains('\0'))
        {
            return Err(F::InvalidInput);
        }
        // JSON string quoting is a subset of TOML 1.0 basic-string syntax for
        // these admitted strings. A name remains one escaped comment line.
        let quoted = |value: &str| serde_json::to_string(value).map_err(|_| F::InvalidInput);
        let mut config = match name {
            Some(name) => format!("# Migra project {}\n", quoted(name)?),
            None => "# Migra project\n".into(),
        };
        config.push_str(&format!("kind = \"migra.project\"\nproject_id = {}\nstore_ref = {}\nsources = []\nscopes = []\ngraphs = []\nenvironments = []\n",quoted(project_id.as_str())?,quoted(store_ref)?));
        let checked = toml::read(config.as_bytes(), Default::default()).map_err(F::Source)?;
        let w::documents::AuthoredDocument::Project(project) = checked.document else {
            return Err(F::InvalidInput);
        };
        if project.project_id.0 != project_id.as_str()
            || project.store_ref.0 != store_ref
            || !crate::project::check(&project).is_empty()
        {
            return Err(F::InvalidInput);
        }
        let reader =
            w::semantic_json::reader_profile(self.frontend.reader()).map_err(F::Semantic)?;
        let lock = LockDocument {
            kind: LockDocumentKind::Lock,
            lock_version: 1,
            project_id: w::OpaqueId(project_id.as_str().into()),
            project_config: ProjectConfigPins {
                schema_ref: reader.project_config.schema,
                normalizer_ref: reader.project_config.normalizer,
            },
            document_profiles: reader.documents,
            compiler: w::semantic_json::component(&self.compiler).map_err(F::Semantic)?,
            writers: vec![],
            profiles: vec![],
            schemas: w::semantic_json::schema_closure(self.frontend.schemas())
                .map_err(F::Semantic)?,
            operations: vec![],
            cli: None,
        };
        let encoded = codec::canonical_json(
            "migra/lock/1/jcs-rfc8785-v1",
            &serde_json::to_value(&lock).map_err(|_| F::InvalidInput)?,
        )
        .map_err(F::Boundary)?;
        let reference = w::ArtifactRef {
            kind: "migra.lock".into(),
            format_revision: 1,
            digest: encoded.digest,
            byte_length: w::UInt64Decimal(encoded.bytes.len().to_string()),
        };
        let registry = w::registry::BuiltinRegistry::load(|cause: codec::CodecFailure| {
            w::commands::CodecError {
                code: cause.code,
                diagnostics: vec![],
            }
        })
        .map_err(|_| F::InvalidInput)?;
        w::protocol::ProtocolCodec::new(&registry)
            .verify_artifact(
                &reference,
                &encoded.bytes,
                w::commands::CodecLimits {
                    max_bytes: w::UInt64Decimal("1048576".into()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .map_err(F::Codec)?;
        let lock_artifact = w::raw_core::artifact(&reference).map_err(|_| F::InvalidInput)?;
        let file =
            |name: &str, bytes: Vec<u8>| -> Result<InitialSourceFile, InitialProjectFailure> {
                let content = w::raw_core::blob(&w::BlobRef {
                    digest: codec::sha256(&bytes),
                    byte_length: w::UInt64Decimal(bytes.len().to_string()),
                })
                .map_err(|_| F::InvalidInput)?;
                Ok(InitialSourceFile {
                    path: w::storage::SourcePath {
                        segments: vec![name.into()],
                    },
                    content,
                    bytes,
                })
            };
        Ok(PreparedInitialProject {
            files: vec![
                file("migra.toml", config.into_bytes())?,
                file("migra.lock.json", encoded.bytes)?,
            ],
            lock,
            lock_artifact,
        })
    }
}

#[cfg(test)]
mod tests;
