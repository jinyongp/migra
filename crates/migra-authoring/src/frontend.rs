//! Exact builtin reader/formatter profiles over supplied source bytes. Host
//! composition verifies releases/locks and publishes the returned fixed assets.
use crate::{
    AuthoringBoundaryFailure as Failure, FormatProvider, NormalizationInput, NormalizationOutcome,
    SchemaValidationBytes, TomlFrontend, format, lowering,
    schema::{artifact, digest, name},
    toml,
};
use migra_app::{
    authoring::{FormatReport, FormatRequest},
    foundation::PortError,
};
use migra_contracts::{
    self as w, codec,
    commands::{CodecError, ContractId},
    documents::AuthoredDocument,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};

#[derive(Clone, Debug)]
pub struct FrontendDiagnostic {
    pub kind: Failure,
    pub source: c::VirtualPath,
    pub read_failure: Option<Box<toml::ReadFailure>>,
    pub expected_digest: Option<Box<c::Digest>>,
    pub observed_digest: Option<Box<c::Digest>>,
}
pub struct BuiltinTomlFrontend<D> {
    reader: c::ReaderProfile,
    schemas: c::SchemaClosure,
    formatter: c::PinnedComponent,
    assets: Vec<SchemaValidationBytes>,
    errors: D,
}
fn data(value: &serde_json::Value) -> Result<SchemaValidationBytes, codec::JsonBoundaryError> {
    let document = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", value)?;
    Ok(SchemaValidationBytes {
        reference: artifact("migra.data", &document),
        bytes: document.bytes,
    })
}
fn limit(budget: &c::ResourceBudget, key: &str) -> u64 {
    budget.limits.get(&name(key)).copied().unwrap_or(0)
}
fn kind(document: &AuthoredDocument) -> c::DocumentKind {
    match document {
        AuthoredDocument::Project(_) => c::DocumentKind::Project,
        AuthoredDocument::Change(_) => c::DocumentKind::Change,
        AuthoredDocument::Fragment(_) => c::DocumentKind::Fragment,
        AuthoredDocument::Values(_) => c::DocumentKind::Values,
        AuthoredDocument::Targets(_) => c::DocumentKind::Targets,
        AuthoredDocument::TestSuite(_) => c::DocumentKind::TestSuite,
    }
}
fn location(path: &c::VirtualPath, range: &toml::SourceRange) -> c::SourceLocation {
    c::SourceLocation {
        path: path.clone(),
        raw_start: range.raw_start as u64,
        raw_end: range.raw_end as u64,
        line: range.line as u64,
        column: range.column as u64,
    }
}
impl<D> BuiltinTomlFrontend<D> {
    pub fn new(errors: D) -> Result<Self, codec::JsonBoundaryError> {
        Self::for_version(env!("CARGO_PKG_VERSION"), errors)
    }

    /// Reconstruct the descriptor of the same reader contract for a lock made
    /// by another release. Admission still compares the complete schema and
    /// normalizer references before processing source.
    pub fn for_version(version: &str, errors: D) -> Result<Self, codec::JsonBoundaryError> {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })?;
        let mut schemas = c::SchemaClosure {
            roots: vec![],
            documents: vec![],
            supported_vocabularies: crate::schema::VOCABULARIES
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let mut assets = vec![];
        let mut profiles = vec![];
        for (id, kind) in [
            ("migra.project", c::DocumentKind::Project),
            ("migra.change", c::DocumentKind::Change),
            ("migra.fragment", c::DocumentKind::Fragment),
            ("migra.values", c::DocumentKind::Values),
            ("migra.targets", c::DocumentKind::Targets),
            ("migra.test_suite", c::DocumentKind::TestSuite),
        ] {
            let reference = registry.contract(&ContractId {
                kind: id.into(),
                revision: 1,
            })?;
            let value = registry.schema_value(reference)?;
            let document = codec::canonical_json("migra/schema/1/jcs-rfc8785-v1", &value)?;
            let schema = c::SchemaRef {
                id: name(id),
                revision: StandardScalars.positive_int(1).unwrap(),
                digest: digest(&document.digest, "migra/schema/1/jcs-rfc8785-v1"),
            };
            let entry = c::ArtifactEntry {
                name: name(&format!("{id}.schema")),
                artifact: artifact("migra.schema", &document),
            };
            assets.push(SchemaValidationBytes {
                reference: entry.artifact.clone(),
                bytes: document.bytes,
            });
            schemas.roots.push(schema.clone());
            schemas.documents.push(entry);
            profiles.push((kind, schema));
        }
        let defaults = data(
            &serde_json::json!({"profile":"typed-structural-empty-v1","missing_option":"absent","empty_optional_list":"omitted"}),
        )?;
        let mut normalizer_assets = schemas.documents.clone();
        normalizer_assets.push(c::ArtifactEntry {
            name: name("normalization.defaults"),
            artifact: defaults.reference.clone(),
        });
        let manifest = data(&serde_json::json!({
            "implementation": "migra/builtin-toml",
            "package_version": version,
            "backend": "taplo", "backend_version": "0.14.0",
            "profile": "toml-1.0-integer-jcs-v1",
            "physical_newlines": "crlf-to-lf-before-parse",
            "escaped_newlines": "preserve", "raw_bytes": "preserve",
            "default_policy": "typed-structural-empty-v1",
            "defaults": w::semantic_json::artifact_ref(&defaults.reference).expect("fixed defaults"),
            "schemas": schemas.roots.iter().map(|s| w::semantic_json::schema_ref(s).expect("fixed schema")).collect::<Vec<_>>()
        }))?;
        let normalizer = c::PinnedComponent {
            id: name("migra/builtin-toml"),
            version: version.into(),
            manifest: manifest.reference.clone(),
            assets: normalizer_assets.clone(),
        };
        let project_schema = profiles
            .iter()
            .find(|(kind, _)| *kind == c::DocumentKind::Project)
            .unwrap()
            .1
            .clone();
        let reader = c::ReaderProfile {
            project_config: c::ProjectConfigProfile {
                schema: project_schema,
                normalizer: normalizer.clone(),
                defaults: defaults.reference.clone(),
            },
            documents: profiles
                .into_iter()
                .filter(|(kind, _)| *kind != c::DocumentKind::Project)
                .map(|(kind, schema)| c::DocumentProfile {
                    kind,
                    dsl_version: Some(StandardScalars.positive_int(1).unwrap()),
                    schema,
                    normalizer: normalizer.clone(),
                    defaults: defaults.reference.clone(),
                })
                .collect(),
        };
        normalizer_assets.push(c::ArtifactEntry {
            name: name("normalizer.manifest"),
            artifact: manifest.reference.clone(),
        });
        let format_manifest = data(
            &serde_json::json!({"implementation":"migra/builtin-toml-formatter","package_version":version,"backend":"taplo","backend_version":"0.14.0","profile":"taplo-default-order-preserving-v1","semantic_check":"normalized-equality","comments":"text-order-scalar-attachment","normalizer":w::semantic_json::component(&normalizer).expect("fixed component")}),
        )?;
        let formatter = c::PinnedComponent {
            id: name("migra/builtin-toml-formatter"),
            version: version.into(),
            manifest: format_manifest.reference.clone(),
            assets: normalizer_assets,
        };
        assets.extend([defaults, manifest, format_manifest]);
        Ok(Self {
            reader,
            schemas,
            formatter,
            assets,
            errors,
        })
    }
    pub fn reader(&self) -> &c::ReaderProfile {
        &self.reader
    }
    pub fn schemas(&self) -> &c::SchemaClosure {
        &self.schemas
    }
    pub fn formatter(&self) -> &c::PinnedComponent {
        &self.formatter
    }
    pub fn fixed_bytes(&self) -> Vec<SchemaValidationBytes> {
        self.assets
            .iter()
            .map(|asset| SchemaValidationBytes {
                reference: asset.reference.clone(),
                bytes: asset.bytes.clone(),
            })
            .collect()
    }
    fn failure(input: &NormalizationInput, kind: Failure) -> FrontendDiagnostic {
        FrontendDiagnostic {
            kind,
            source: input.source.path.clone(),
            read_failure: None,
            expected_digest: None,
            observed_digest: None,
        }
    }
    fn checked(&self, input: NormalizationInput) -> Result<c::ParsedDocument, FrontendDiagnostic> {
        let profile = match &input.reader {
            c::ReaderSelection::Locked { profile, .. }
            | c::ReaderSelection::BuiltinBaseline { profile, .. } => profile,
        };
        if profile != &self.reader {
            return Err(Self::failure(&input, Failure::UnsupportedReader));
        }
        if input.source.role != c::SourceRole::Document {
            return Err(Self::failure(&input, Failure::UnknownDocumentKind));
        }
        if input.schemas.documents.len() > 256 || input.schemas.roots.len() > 256 {
            return Err(Self::failure(&input, Failure::BudgetExceeded));
        }
        if self
            .schemas
            .roots
            .iter()
            .any(|root| !input.schemas.roots.contains(root))
            || self.schemas.documents.iter().any(|entry| {
                !input
                    .schemas
                    .documents
                    .iter()
                    .any(|provided| provided.artifact == entry.artifact)
            })
        {
            return Err(Self::failure(&input, Failure::MissingPinnedBytes));
        }
        let limits = toml::ReadLimits {
            max_bytes: limit(&input.budget, "source.bytes")
                .min(limit(&input.budget, "source.file_bytes"))
                .min(1024 * 1024) as usize,
            max_nodes: limit(&input.budget, "authoring.nodes").min(65_536) as usize,
            max_depth: limit(&input.budget, "authoring.depth").min(64) as usize,
            max_string_bytes: limit(&input.budget, "authoring.string_bytes").min(262_144) as usize,
        };
        if limit(&input.budget, "source.files") == 0
            || input.source.bytes.len() > limits.max_bytes
            || limits.max_nodes == 0
            || limits.max_depth == 0
            || limits.max_string_bytes == 0
        {
            return Err(Self::failure(&input, Failure::BudgetExceeded));
        }
        let hash = codec::domain_digest(input.source.digest.domain().as_str(), &input.source.bytes)
            .map_err(|_| Self::failure(&input, Failure::GeneratedBlobMismatch))?;
        let observed = digest(&hash, input.source.digest.domain().as_str());
        if observed != input.source.digest {
            let mut error = Self::failure(&input, Failure::GeneratedBlobMismatch);
            error.expected_digest = Some(Box::new(input.source.digest.clone()));
            error.observed_digest = Some(Box::new(observed));
            return Err(error);
        }
        let parsed = toml::read(&input.source.bytes, limits).map_err(|failure| {
            let mut error = Self::failure(&input, failure.kind);
            error.read_failure = Some(Box::new(failure));
            error
        })?;
        if kind(&parsed.document) != input.kind {
            return Err(Self::failure(&input, Failure::UnknownDocumentKind));
        }
        let normalized: w::domain::PublicValue = serde_json::from_value(parsed.normalized.clone())
            .map_err(|_| Self::failure(&input, Failure::TypeMismatch))?;
        let normalized = lowering::literal(&normalized)
            .map_err(|_| Self::failure(&input, Failure::TypeMismatch))?;
        let mut source_map = vec![c::SourceMapEntry {
            pointer: StandardScalars.pointer(String::new()).unwrap(),
            primary: c::SourceLocation {
                path: input.source.path.clone(),
                raw_start: 0,
                raw_end: input.source.bytes.len() as u64,
                line: 1,
                column: 1,
            },
            related: vec![],
        }];
        for entry in parsed.source_map {
            if parsed.normalized.pointer(&entry.pointer).is_none() {
                continue;
            }
            let Some(primary) = entry.ranges.first() else {
                continue;
            };
            source_map.push(c::SourceMapEntry {
                pointer: StandardScalars
                    .pointer(entry.pointer)
                    .expect("escaped DOM keys"),
                primary: location(&input.source.path, primary),
                related: entry
                    .ranges
                    .iter()
                    .skip(1)
                    .map(|range| location(&input.source.path, range))
                    .collect(),
            });
        }
        Ok(c::ParsedDocument {
            kind: input.kind,
            source: input.source,
            reader: input.reader,
            normalized,
            normalized_digest: digest(&parsed.canonical.digest, toml::NORMALIZED_DOMAIN),
            source_map,
            diagnostics: vec![],
        })
    }
}
impl<D: Fn(FrontendDiagnostic) -> PortError + Send + Sync> TomlFrontend for BuiltinTomlFrontend<D> {
    fn identify(
        &self,
        source: &c::SourceFile,
        budget: &c::ResourceBudget,
    ) -> Result<c::DocumentKind, PortError> {
        let limits = toml::ReadLimits {
            max_bytes: limit(budget, "source.bytes")
                .min(limit(budget, "source.file_bytes"))
                .min(1024 * 1024) as usize,
            max_nodes: limit(budget, "authoring.nodes").min(65536) as usize,
            max_depth: limit(budget, "authoring.depth").min(64) as usize,
            max_string_bytes: limit(budget, "authoring.string_bytes").min(262144) as usize,
        };
        if source.role != c::SourceRole::Document || limit(budget, "source.files") == 0 {
            return Err((self.errors)(FrontendDiagnostic {
                kind: Failure::UnknownDocumentKind,
                source: source.path.clone(),
                read_failure: None,
                expected_digest: None,
                observed_digest: None,
            }));
        }
        toml::read(&source.bytes, limits)
            .map(|document| kind(&document.document))
            .map_err(|failure| {
                (self.errors)(FrontendDiagnostic {
                    kind: failure.kind,
                    source: source.path.clone(),
                    read_failure: Some(Box::new(failure)),
                    expected_digest: None,
                    observed_digest: None,
                })
            })
    }
    fn normalize(&self, input: NormalizationInput) -> NormalizationOutcome {
        match self.checked(input) {
            Ok(document) => NormalizationOutcome::Normalized {
                document: Box::new(document),
            },
            Err(error) => NormalizationOutcome::Rejected {
                error: (self.errors)(error),
            },
        }
    }
}
impl<D: Fn(FrontendDiagnostic) -> PortError + Send + Sync> FormatProvider
    for BuiltinTomlFrontend<D>
{
    fn format(&self, request: FormatRequest) -> Result<FormatReport, PortError> {
        let input = NormalizationInput {
            source: request.document.source.clone(),
            kind: request.document.kind,
            reader: request.document.reader.clone(),
            schemas: request.schemas.clone(),
            budget: request.context.budget.clone(),
        };
        let failure = |kind| Self::failure(&input, kind);
        if request.formatter != self.formatter {
            return Err((self.errors)(failure(Failure::UnsupportedReader)));
        }
        let original = self.checked(input.clone()).map_err(&self.errors)?;
        if original.normalized_digest != request.document.normalized_digest
            || original.normalized != request.document.normalized
        {
            return Err((self.errors)(failure(Failure::LockProjectionMismatch)));
        }
        let formatted = format::source(
            &original.source.bytes,
            toml::ReadLimits {
                max_bytes: limit(&input.budget, "source.bytes")
                    .min(limit(&input.budget, "source.file_bytes"))
                    .min(1024 * 1024) as usize,
                max_nodes: limit(&input.budget, "authoring.nodes").min(65_536) as usize,
                max_depth: limit(&input.budget, "authoring.depth").min(64) as usize,
                max_string_bytes: limit(&input.budget, "authoring.string_bytes").min(262_144)
                    as usize,
            },
        )
        .map_err(|read| {
            let mut error = failure(read.kind);
            error.read_failure = Some(Box::new(read));
            (self.errors)(error)
        })?;
        let hash = codec::domain_digest(original.source.digest.domain().as_str(), &formatted.bytes)
            .map_err(|_| (self.errors)(failure(Failure::FormatSemanticChange)))?;
        let formatted_digest = digest(&hash, original.source.digest.domain().as_str());
        let mut after_input = input.clone();
        after_input.source.bytes = formatted.bytes.clone();
        after_input.source.digest = formatted_digest.clone();
        let after = self.checked(after_input).map_err(&self.errors)?;
        if original.normalized_digest != after.normalized_digest {
            return Err((self.errors)(failure(Failure::FormatSemanticChange)));
        }
        Ok(FormatReport {
            source: original.source.path,
            expected_source_revision: request.source_revision,
            original_digest: original.source.digest,
            formatted: formatted.bytes,
            formatted_digest,
            changed: formatted.changed,
            normalized_before: original.normalized_digest,
            normalized_after: after.normalized_digest,
            preserved_comments: true,
            diagnostics: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn issue(_: FrontendDiagnostic) -> PortError {
        PortError {
            code: c::ErrorCode::InvalidInput,
            diagnostics: vec![],
            retry: c::Retry::Never,
            phase: c::Phase::BeforeDispatch,
        }
    }
    fn frontend() -> BuiltinTomlFrontend<fn(FrontendDiagnostic) -> PortError> {
        BuiltinTomlFrontend::new(issue as fn(FrontendDiagnostic) -> PortError).unwrap()
    }
    fn budget() -> c::ResourceBudget {
        c::ResourceBudget {
            limits: [
                ("source.files", 64),
                ("source.bytes", 1024 * 1024),
                ("source.file_bytes", 1024 * 1024),
                ("authoring.nodes", 65_536),
                ("authoring.depth", 64),
                ("authoring.string_bytes", 262_144),
            ]
            .into_iter()
            .map(|(key, value)| (name(key), value))
            .collect(),
        }
    }
    fn input<D>(
        frontend: &BuiltinTomlFrontend<D>,
        bytes: &[u8],
        kind: c::DocumentKind,
    ) -> NormalizationInput {
        // Selection refs are not release/lock attestations. Host verification
        // remains outside this byte-only frontend's authority.
        let release = c::ArtifactRef {
            kind: name("migra.release"),
            format_revision: StandardScalars.positive_int(1).unwrap(),
            digest: digest(
                &codec::domain_digest("migra/release/1/jcs-rfc8785-v1", b"fixture reference")
                    .unwrap(),
                "migra/release/1/jcs-rfc8785-v1",
            ),
            byte_length: 17,
        };
        NormalizationInput {
            source: c::SourceFile {
                path: StandardScalars.virtual_path("source.toml".into()).unwrap(),
                role: c::SourceRole::Document,
                bytes: bytes.to_vec(),
                digest: digest(
                    &codec::domain_digest("migra/source/document/1", bytes).unwrap(),
                    "migra/source/document/1",
                ),
            },
            kind,
            reader: c::ReaderSelection::BuiltinBaseline {
                profile: frontend.reader().clone(),
                release,
            },
            schemas: frontend.schemas().clone(),
            budget: budget(),
        }
    }
    #[test]
    fn builtin_profiles_normalize_all_kinds_and_preserve_raw_source_bytes() {
        let frontend = frontend();
        for (bytes, kind) in [
            (
                include_bytes!("../fixtures/project.toml").as_slice(),
                c::DocumentKind::Project,
            ),
            (
                include_bytes!("../fixtures/change.toml").as_slice(),
                c::DocumentKind::Change,
            ),
            (
                include_bytes!("../fixtures/fragment.toml").as_slice(),
                c::DocumentKind::Fragment,
            ),
            (
                include_bytes!("../fixtures/values.toml").as_slice(),
                c::DocumentKind::Values,
            ),
            (
                include_bytes!("../fixtures/rollout.targets.toml").as_slice(),
                c::DocumentKind::Targets,
            ),
            (
                include_bytes!("../fixtures/labels.migra-test.toml").as_slice(),
                c::DocumentKind::TestSuite,
            ),
        ] {
            let NormalizationOutcome::Normalized { document } =
                frontend.normalize(input(&frontend, bytes, kind))
            else {
                panic!("normalize {kind:?}")
            };
            assert_eq!(document.kind, kind);
            assert_eq!(document.source.bytes, bytes);
            assert_eq!(document.source_map[0].pointer.as_str(), "");
            assert_eq!(document.source_map[0].primary.raw_end, bytes.len() as u64);
        }
        assert_eq!(frontend.fixed_bytes().len(), 9);
        assert!(
            frontend
                .reader()
                .documents
                .iter()
                .all(|profile| profile.normalizer == frontend.reader().project_config.normalizer)
        );
    }
    #[test]
    fn changed_profiles_missing_schemas_wrong_kinds_and_modified_sources_fail_closed() {
        let frontend = frontend();
        let mut value = input(
            &frontend,
            include_bytes!("../fixtures/project.toml"),
            c::DocumentKind::Project,
        );
        let c::ReaderSelection::BuiltinBaseline { profile, .. } = &mut value.reader else {
            panic!("baseline")
        };
        profile.project_config.normalizer.version = "999.0.0".into();
        assert_eq!(
            frontend.checked(value).unwrap_err().kind,
            Failure::UnsupportedReader
        );
        let mut value = input(
            &frontend,
            include_bytes!("../fixtures/project.toml"),
            c::DocumentKind::Project,
        );
        value.schemas.documents.pop();
        assert_eq!(
            frontend.checked(value).unwrap_err().kind,
            Failure::MissingPinnedBytes
        );
        let mut value = input(
            &frontend,
            include_bytes!("../fixtures/project.toml"),
            c::DocumentKind::Project,
        );
        value.source.bytes.push(b'\n');
        let error = frontend.checked(value).unwrap_err();
        assert_eq!(error.kind, Failure::GeneratedBlobMismatch);
        assert_ne!(error.expected_digest, error.observed_digest);
        assert_eq!(
            frontend
                .checked(input(
                    &frontend,
                    include_bytes!("../fixtures/project.toml"),
                    c::DocumentKind::Change
                ))
                .unwrap_err()
                .kind,
            Failure::UnknownDocumentKind
        );
        let mut value = input(
            &frontend,
            include_bytes!("../fixtures/project.toml"),
            c::DocumentKind::Project,
        );
        value.budget.limits.clear();
        assert_eq!(
            frontend.checked(value).unwrap_err().kind,
            Failure::BudgetExceeded
        );
    }
    #[test]
    fn format_port_rechecks_normalization_and_returns_cas_ready_replacement_bytes() {
        let frontend = frontend();
        let raw = b"# keep\r\nkind='migra.values'\r\ndsl_version=1\r\n[values]\r\nname={kind='literal',value='${unchanged}'} # tail\r\n";
        let document = frontend
            .checked(input(&frontend, raw, c::DocumentKind::Values))
            .unwrap();
        let request = |document| FormatRequest {
            context: migra_app::foundation::CallContext {
                correlation_id: StandardScalars
                    .identity("format-invocation".into())
                    .unwrap(),
                deadline: None,
                budget: budget(),
            },
            document,
            source_revision: StandardScalars
                .revision("source-original-revision".into())
                .unwrap(),
            formatter: frontend.formatter().clone(),
            schemas: frontend.schemas().clone(),
        };
        let report = frontend.format(request(document.clone())).unwrap();
        assert!(report.changed);
        assert!(report.preserved_comments);
        assert_eq!(report.normalized_before, report.normalized_after);
        assert_eq!(
            report.expected_source_revision.as_str(),
            "source-original-revision"
        );
        let mut stale = document;
        stale.normalized_digest = report.formatted_digest;
        assert!(frontend.format(request(stale)).is_err());
    }
    #[test]
    fn builtin_normalizer_tracks_the_reviewed_backend_pin() {
        let manifest =
            toml::parse(include_bytes!("../../../Cargo.toml"), Default::default()).unwrap();
        assert_eq!(
            manifest.value["workspace"]["dependencies"]["taplo"]["version"],
            "=0.14.0"
        );
    }
}
