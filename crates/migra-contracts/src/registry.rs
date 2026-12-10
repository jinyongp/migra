//! Builtin discovery over embedded generated data. No filesystem/provider access.
use crate::{
    cli::{COMMAND_PATHS, CommandId},
    codec::*,
    commands::*,
    *,
};
use serde::Deserialize;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

impl crate::text::TextPolicy {
    pub fn builtin() -> Self {
        serde_json::from_str(include_str!("../catalog/text-policy.json"))
            .expect("generated text presentation policy")
    }

    pub fn profile(&self, path: &[&str]) -> Option<crate::text::TextProfile> {
        let id = if path == ["--help"] {
            "help".into()
        } else {
            path.join("_").replace('-', "_")
        };
        self.command_profiles
            .iter()
            .find(|profile| profile.commands.contains(&id))
            .map(|profile| profile.profile)
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SchemaIndex {
    Cli,
    Artifact,
    Installer,
    Documents,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaSource {
    reference: SchemaRef,
    domain: String,
    definition: String,
    source: SchemaIndex,
}
impl SchemaSource {
    fn checked(&self, document: CanonicalDocument) -> Result<CanonicalDocument, JsonBoundaryError> {
        if document.digest != self.reference.digest {
            return Err(native(CodecErrorCode::NoncanonicalValue));
        }
        Ok(document)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    id: CommandId,
    request: SchemaRef,
    result: SchemaRef,
    event: Option<SchemaRef>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    source: CommandRegistrySource,
    schemas: Vec<SchemaSource>,
    bindings: Vec<Binding>,
    assessment: AssessmentPolicy,
    output: crate::OutputPolicy,
}

/// The error publisher is composed with the invocation's actual diagnostic facts.
/// Static metadata must not invent an invocation, dispatch or provider identity.
struct RegistryMetadata {
    specs: Vec<CommandSpec>,
    source: CommandRegistrySource,
    schemas: Vec<SchemaSource>,
    roots: [OnceLock<Result<Value, JsonBoundaryError>>; 4],
    output: crate::OutputPolicy,
}
pub struct BuiltinRegistry<E> {
    metadata: Arc<RegistryMetadata>,
    errors: E,
}

fn native(code: CodecErrorCode) -> JsonBoundaryError {
    JsonBoundaryError {
        code,
        line: 0,
        column: 0,
    }
}

impl<E: Fn(CodecFailure) -> CodecError> BuiltinRegistry<E> {
    pub fn load(errors: E) -> Result<Self, JsonBoundaryError> {
        let bundle: Bundle = serde_json::from_str(include_str!("../catalog/registry.json"))
            .map_err(|_| native(CodecErrorCode::InvalidValue))?;
        if bundle.source.api_version != 1
            || bundle.source.commands.len() != COMMAND_PATHS.len()
            || bundle.bindings.len() != COMMAND_PATHS.len()
        {
            return Err(native(CodecErrorCode::UnsupportedContract));
        }
        let mut specs = vec![];
        let mut paths = std::collections::BTreeSet::new();
        for declaration in &bundle.source.commands {
            let expected = COMMAND_PATHS
                .iter()
                .find(|(id, _)| *id == declaration.id)
                .ok_or_else(|| native(CodecErrorCode::UnsupportedContract))?;
            if declaration
                .path
                .iter()
                .map(String::as_str)
                .ne(expected.1.iter().copied())
                || !paths.insert(declaration.path.clone())
            {
                return Err(native(CodecErrorCode::InvalidValue));
            }
            let profile = bundle
                .source
                .profiles
                .get(&declaration.profile)
                .ok_or_else(|| native(CodecErrorCode::InvalidValue))?;
            let bindings: Vec<_> = bundle
                .bindings
                .iter()
                .filter(|b| b.id == declaration.id)
                .collect();
            if bindings.len() != 1 {
                return Err(native(CodecErrorCode::InvalidValue));
            }
            let binding = bindings[0];
            let mut parameters = bundle.source.common_parameters.clone();
            for name in &declaration.parameter_sets {
                parameters.extend(
                    bundle
                        .source
                        .parameter_sets
                        .get(name)
                        .ok_or_else(|| native(CodecErrorCode::InvalidValue))?
                        .clone(),
                );
            }
            parameters.extend(declaration.parameters.clone());
            let parameters: Vec<_> = parameters
                .into_iter()
                .filter(|p| p.when.as_deref() != Some("/profile/mutation") || profile.mutation)
                .map(|p| {
                    let scalar = ScalarType {
                        kind: p.kind,
                        enum_values: p.enum_values.clone(),
                    };
                    ParameterSpec {
                        field_path: p.field_path,
                        semantic_path: p.semantic_path,
                        alternatives: p.alternatives,
                        binding: p.binding,
                        when: p.when,
                        spelling: p.spelling,
                        value: if p.repeated {
                            ParameterValue::Repeated { item: scalar }
                        } else {
                            ParameterValue::Scalar { scalar }
                        },
                        required: p.required,
                        default: p.default,
                        source: p.source,
                        secret: p.secret,
                    }
                })
                .collect();
            let completion = parameters
                .iter()
                .filter_map(|p| {
                    let scalar = match &p.value {
                        ParameterValue::Scalar { scalar } => scalar,
                        ParameterValue::Repeated { item } => item,
                        _ => return None,
                    };
                    (!scalar.enum_values.is_empty()).then(|| CompletionSpec {
                        parameter: p.field_path.clone(),
                        values: scalar.enum_values.clone(),
                        source: CompletionSource::StaticOnly,
                    })
                })
                .collect();
            let exits = bundle
                .assessment
                .rules
                .iter()
                .map(|r| ExitCase {
                    code: r.exit_code,
                    reason_codes: vec![
                        serde_json::to_value(r.reason)
                            .unwrap()
                            .as_str()
                            .unwrap()
                            .into(),
                    ],
                    retry: match r.retry_policy {
                        RetryAssessmentPolicy::AfterInput => Retry::AfterInput,
                        RetryAssessmentPolicy::AfterDependency => Retry::AfterDependency,
                        RetryAssessmentPolicy::ReconcileOriginal => Retry::ReconcileFirst,
                        _ => Retry::Never,
                    },
                })
                .collect();
            specs.push(CommandSpec {
                key: CommandKey {
                    executable: Program::Migra,
                    path: declaration.path.clone(),
                },
                api_version: 1,
                summary: declaration.summary.clone(),
                input: binding.request.clone(),
                output: binding.result.clone(),
                event: binding.event.clone(),
                parameters,
                default_variants: declaration.default_variants.clone(),
                constraints: declaration.constraints.clone(),
                effects: profile.effects.clone(),
                required_permissions: profile.permissions.clone(),
                required_capabilities: vec![],
                services: profile.services.clone(),
                output_modes: declaration.output_modes.clone(),
                completion,
                exits,
                examples: vec![],
                support: bundle.source.support.clone(),
            });
        }
        Ok(Self {
            metadata: Arc::new(RegistryMetadata {
                specs,
                source: bundle.source,
                schemas: bundle.schemas,
                roots: std::array::from_fn(|_| OnceLock::new()),
                output: bundle.output,
            }),
            errors,
        })
    }
    /// Share only immutable embedded metadata/schema roots. The new publisher
    /// retains its own actual invocation/subject facts; none are cached here.
    pub fn with_errors<F: Fn(CodecFailure) -> CodecError>(&self, errors: F) -> BuiltinRegistry<F> {
        BuiltinRegistry {
            metadata: Arc::clone(&self.metadata),
            errors,
        }
    }
    pub fn output_policy(&self) -> &crate::OutputPolicy {
        &self.metadata.output
    }

    pub fn source(&self) -> &CommandRegistrySource {
        &self.metadata.source
    }

    fn schema_source(&self, reference: &SchemaRef) -> Result<&SchemaSource, JsonBoundaryError> {
        self.metadata
            .schemas
            .iter()
            .find(|s| s.reference == *reference)
            .ok_or_else(|| native(CodecErrorCode::UnresolvedSchema))
    }

    fn schema_root(&self, source: &SchemaSource) -> Result<&Value, JsonBoundaryError> {
        let (slot, bytes) = match source.source {
            SchemaIndex::Cli => (0, include_str!("../schemas/cli-v1.schema.json")),
            SchemaIndex::Artifact => (1, include_str!("../schemas/commands-v1.schema.json")),
            SchemaIndex::Installer => (2, include_str!("../schemas/installer-v1.schema.json")),
            SchemaIndex::Documents => (3, include_str!("../schemas/documents-v1.schema.json")),
        };
        self.metadata.roots[slot]
            .get_or_init(|| {
                serde_json::from_str(bytes).map_err(|_| native(CodecErrorCode::InvalidJson))
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn schema_value(&self, reference: &SchemaRef) -> Result<Value, JsonBoundaryError> {
        let source = self.schema_source(reference)?;
        let schema = schema_slice(self.schema_root(source)?, &source.definition)?;
        source.checked(canonical_json(&source.domain, &schema)?)?;
        Ok(schema)
    }

    pub fn schema_document(
        &self,
        reference: &SchemaRef,
    ) -> Result<SchemaDocument, JsonBoundaryError> {
        self.document_from_source(self.schema_source(reference)?)
    }

    fn document_from_source(
        &self,
        source: &SchemaSource,
    ) -> Result<SchemaDocument, JsonBoundaryError> {
        let document = canonical_schema_slice(
            &source.domain,
            self.schema_root(source)?,
            &source.definition,
        )?;
        let bytes = source.checked(document)?.bytes;
        Ok(SchemaDocument {
            schema: source.reference.clone(),
            dialect: SchemaDialect::Draft202012,
            bytes: crate::domain::Base64Bytes(base64(&bytes)),
            dependencies: vec![],
            digest_domain: source.domain.clone(),
        })
    }

    pub fn rejection(&self, code: CodecErrorCode) -> CodecError {
        (self.errors)(code.into())
    }

    pub fn rejection_detail(&self, failure: CodecFailure) -> CodecError {
        (self.errors)(failure)
    }

    pub fn contract(&self, id: &ContractId) -> Result<&SchemaRef, JsonBoundaryError> {
        self.metadata
            .schemas
            .iter()
            .find(|s| s.reference.id == id.kind && s.reference.revision == id.revision)
            .map(|s| &s.reference)
            .ok_or_else(|| native(CodecErrorCode::UnsupportedContract))
    }
}

impl<E: Fn(CodecFailure) -> CodecError> CommandRegistry for BuiltinRegistry<E> {
    fn lookup(&self, key: &CommandKey, api_version: u32) -> Result<&CommandSpec, CodecError> {
        if api_version != 1 {
            return Err(self.rejection(CodecErrorCode::UnsupportedContract));
        }
        self.metadata
            .specs
            .iter()
            .find(|spec| spec.key == *key)
            .ok_or_else(|| self.rejection(CodecErrorCode::UnsupportedContract))
    }
    fn index(&self) -> &[CommandSpec] {
        &self.metadata.specs
    }
    fn schemas(&self) -> Result<Vec<SchemaDocument>, CodecError> {
        self.metadata
            .schemas
            .iter()
            .map(|s| {
                self.document_from_source(s)
                    .map_err(|e| (self.errors)(e.into()))
            })
            .collect()
    }
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    let (triples, tail) = bytes.as_chunks::<3>();
    let encode = |[a, b, c]: [u8; 3]| {
        [
            ALPHABET[(a >> 2) as usize],
            ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize],
            ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize],
            ALPHABET[(c & 63) as usize],
        ]
    };
    for triple in triples {
        output.extend_from_slice(&encode(*triple));
    }
    match tail {
        [] => {}
        [a] => {
            let [a, b, ..] = encode([*a, 0, 0]);
            output.extend_from_slice(&[a, b, b'=', b'=']);
        }
        [a, b] => {
            let [a, b, c, _] = encode([*a, *b, 0]);
            output.extend_from_slice(&[a, b, c, b'=']);
        }
        _ => unreachable!("remainder of triplets"),
    }
    String::from_utf8(output).expect("base64 alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    #[test]
    fn adding_artifact_kinds_does_not_rename_existing_schema_definitions() {
        let registry = super::BuiltinRegistry::load(|failure| crate::commands::CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        // Assigned exact schema identities are independent of enum traversal
        // order in a generator. New alternatives cannot churn existing pins.
        for (kind, digest) in [
            (
                "migra.source_snapshot",
                // Source roles gained history manifests, table maps and the
                // migration files a history reader compares.
                "81d759d7e86e2ba5fb6782de64f2608e365430d171d3de832afd19cca5099d7e",
            ),
            (
                "migra.project_request",
                // Plan intents gained the fixed file of an adopted tool.
                "71efc3e93a30d03119565a22563a6a76be07fe25b9e515aa91a0e24ce36543af",
            ),
            (
                "migra.ir",
                // The domain schema bundle gained the external-file plan intent.
                "38a9475759473893dc34cd26c890126f528f319a6780a4b1a03e7a7e3f4665fd",
            ),
            (
                "migra.candidate",
                "cd9eae8ce84bd9b9c4717b7c82d3be785cd78acacbc4ca189126298a6319dea3",
            ),
        ] {
            let reference = registry
                .contract(&crate::commands::ContractId {
                    kind: kind.into(),
                    revision: 1,
                })
                .unwrap();
            assert_eq!(reference.digest.0, format!("sha256:{digest}"), "{kind}");
        }
    }
    use super::*;
    #[test]
    fn generated_registry_covers_all_typed_commands_without_schema_compilation() {
        let registry = BuiltinRegistry::load(|failure| CodecError {
            code: failure.code,
            diagnostics: vec![],
        })
        .unwrap();
        assert_eq!(registry.index().len(), COMMAND_PATHS.len());
        for (_, path) in COMMAND_PATHS {
            let key = CommandKey {
                executable: Program::Migra,
                path: path.iter().map(|p| (*p).into()).collect(),
            };
            let spec = registry.lookup(&key, 1).unwrap();
            assert_eq!(spec.support, CommandSupport::Specified);
        }
        let version = registry
            .lookup(
                &CommandKey {
                    executable: Program::Migra,
                    path: vec!["version".into()],
                },
                1,
            )
            .unwrap();
        assert!(version.services.is_empty());
        let schema = registry.schema_value(&version.input).unwrap();
        assert!(
            offline_validator(&schema)
                .unwrap()
                .is_valid(&serde_json::json!({"api_version":1,"command":["version"],"body":{}}))
        );
    }
    #[test]
    fn base64_padding_matches_published_vectors() {
        for (bytes, expected) in [
            (b"".as_slice(), ""),
            (b"f".as_slice(), "Zg=="),
            (b"fo".as_slice(), "Zm8="),
            (b"foo".as_slice(), "Zm9v"),
        ] {
            assert_eq!(base64(bytes), expected);
        }
    }
}
