//! Explicit local document checks use the shipped reader without initializing
//! a target, fetching schemas or claiming project-lock/live validation.
use crate::{
    ParsedInvocation,
    diagnostics::InvocationDiagnostics,
    inputs::InputIssue,
    parse::{AdmissionCause, ParseFailure},
    pipeline, text,
};
use migra_contracts::{
    self as w, cli::*, codec::CodecFailure, commands::*, registry::BuiltinRegistry, *,
};
use std::{io::Read, path::Path, sync::Arc};

#[cfg(migra_native_local)]
pub(crate) mod mutation;
#[cfg(test)]
mod tests;

pub enum DocumentFailure {
    Admission(ParseFailure),
    Reporting(Box<pipeline::ApplicationReportFailure>),
}
impl From<ParseFailure> for DocumentFailure {
    fn from(value: ParseFailure) -> Self {
        Self::Admission(value)
    }
}
impl From<CodecError> for DocumentFailure {
    fn from(value: CodecError) -> Self {
        Self::Admission(value.into())
    }
}
impl From<w::classifier::AssessmentError> for DocumentFailure {
    fn from(value: w::classifier::AssessmentError) -> Self {
        Self::Admission(value.into())
    }
}

fn invalid(code: CodecErrorCode) -> ParseFailure {
    CodecFailure::from(code).into()
}

/// Check an already captured file. `source_revision` belongs to the native
/// capture, not the parsed/normalized TOML, so comments remain revision-relevant.
pub fn check<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    bytes: &[u8],
    source_revision: Revision,
) -> Result<DocumentCheckData, ParseFailure> {
    let document =
        migra_authoring::toml::read(bytes, Default::default()).map_err(|cause| ParseFailure {
            cause: AdmissionCause::Input(InputIssue::Document(cause)),
            diagnostics: vec![],
        })?;
    let kind = document
        .normalized
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid(CodecErrorCode::InvalidValue))?;
    let schema = registry
        .contract(&ContractId {
            kind: kind.into(),
            revision: 1,
        })
        .map_err(|cause| invalid(cause.code))?
        .clone();
    let frontend = migra_authoring::frontend::BuiltinTomlFrontend::new(())
        .map_err(|cause| invalid(cause.code))?;
    let reader = w::semantic_json::reader_profile(frontend.reader())
        .map_err(|_| invalid(CodecErrorCode::InvalidValue))?;
    let profile = w::codec::canonical_json(
        "migra/local-document-reader/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "syntax":migra_authoring::TOML_SYNTAX_PROFILE,
            "canonical":migra_authoring::CANONICAL_PROFILE,
            "reader":reader,
        }),
    )
    .map_err(|cause| invalid(cause.code))?;
    let checked_layers = vec![
        "toml.syntax".into(),
        "document.schema".into(),
        "document.normalization".into(),
    ];
    Ok(DocumentCheckData {
        kind: kind.into(), source_revision,
        source_profile: w::release::ProfileRef { id: OpaqueId("migra.local-document-reader".into()), revision:1, digest: profile.digest },
        schema, locked: false,
        gate: GateResult {
            checks: checked_layers.iter().map(|layer: &String| CheckResult {
                code:layer.clone(),status:ConditionStatus::Satisfied,subject_ref:document.raw_digest.0.clone(),evidence_refs:vec![],diagnostics:vec![],
            }).collect(), checked_layers,
            unchecked_layers: [
                ("project.lock", "No project reader closure was selected."),
                ("core.static", "Cross-document resolution and payload semantics require the compilation closure."),
                ("target.live", "This command does not observe a target."),
                ("writer.analysis", "This command does not run external writers."),
            ].into_iter().map(|(layer,reason)| UncheckedLayer { layer:layer.into(),reason:reason.into() }).collect(),
        },
    })
}

/// Formatting is a projection of captured bytes. Replacing a file requires the
/// original request/source-write journal and is not implemented by this reader.
pub fn format(
    bytes: &[u8],
    source_revision: Revision,
    mode: &DocumentFormatMode,
) -> Result<DocumentFormatData, ParseFailure> {
    if matches!(mode, DocumentFormatMode::Write { .. }) {
        return Err(invalid(CodecErrorCode::UnresolvedSchema));
    }
    let read_error = |cause| ParseFailure {
        cause: AdmissionCause::Input(InputIssue::Document(cause)),
        diagnostics: vec![],
    };
    let before = migra_authoring::toml::read(bytes, Default::default()).map_err(&read_error)?;
    let formatted =
        migra_authoring::format::source(bytes, Default::default()).map_err(&read_error)?;
    let after =
        migra_authoring::toml::read(&formatted.bytes, Default::default()).map_err(read_error)?;
    if before.canonical.digest != after.canonical.digest {
        return Err(invalid(CodecErrorCode::InvalidValue));
    }
    let frontend = migra_authoring::frontend::BuiltinTomlFrontend::new(())
        .map_err(|cause| invalid(cause.code))?;
    let manifest = w::semantic_json::artifact_ref(&frontend.formatter().manifest)
        .map_err(|_| invalid(CodecErrorCode::InvalidValue))?;
    Ok(DocumentFormatData {
        source_revision,
        formatter_profile: w::release::ProfileRef {
            id: OpaqueId(frontend.formatter().id.as_str().into()),
            revision: 1,
            digest: manifest.digest,
        },
        changed: formatted.changed,
        content: if matches!(mode, DocumentFormatMode::Return) {
            Nullable::Value(
                String::from_utf8(formatted.bytes)
                    .map_err(|_| invalid(CodecErrorCode::InvalidUtf8))?,
            )
        } else {
            Nullable::Null
        },
        written_revision: Nullable::Null,
        semantic_digest_before: before.canonical.digest,
        semantic_digest_after: after.canonical.digest,
    })
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, migra_native_local)
))]
fn capture<R: Read + Send>(
    input: &migra_platform::input::ExplicitInputs<R>,
    path: &str,
    invocation: &OpaqueId,
) -> Result<(Vec<u8>, Revision, [u8; 32]), ParseFailure> {
    use migra_platform::{
        self as p,
        local::{Directory, source::SourceDirectory},
        paths::native_path,
        *,
    };
    let failed = |cause: p::PlatformError| ParseFailure {
        cause: AdmissionCause::Input(InputIssue::Native(p::input::InputFailure {
            code: cause.code,
            os_code: cause.os_code,
        })),
        diagnostics: vec![],
    };
    let path = input.path(Path::new(path)).map_err(|cause| ParseFailure {
        cause: AdmissionCause::Input(InputIssue::Native(cause)),
        diagnostics: vec![],
    })?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid(CodecErrorCode::InvalidValue))?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid(CodecErrorCode::InvalidValue))?;
    let deadline = p::startup::monotonic_ns().saturating_add(5_000_000_000);
    let native = || PlatformContext {
        operation_id: NativeOperationId(invocation.0.as_bytes().to_vec()),
        deadline_monotonic_ns: Some(deadline),
        max_read_bytes: 4 * 1_048_576,
        max_write_bytes: 0,
        max_entries: 32,
        max_processes: 0,
    };
    let root = Directory::open(RootOpen {
        path: native_path(parent.as_os_str()),
        mode: RootMode::ExistingReadOnly,
        ctx: native(),
    })
    .map_err(&failed)?;
    let root = SourceDirectory::admit(root, &native()).map_err(&failed)?;
    let file = root
        .read(
            RelativePath {
                segments: vec![native_path(name)],
            },
            1_048_576,
            native(),
        )
        .map_err(&failed)?;
    let digest = file.digest().map_err(&failed)?;
    let before = file
        .observe(&root.root_identity(), digest)
        .map_err(&failed)?;
    let mut bytes = Vec::with_capacity(file.byte_length() as usize);
    loop {
        let chunk = file
            .read_chunk(NativeReadRange {
                offset: bytes.len() as u64,
                max_bytes: 65_536,
            })
            .map_err(&failed)?;
        if chunk.offset != bytes.len() as u64
            || chunk.bytes.len() > 1_048_576usize.saturating_sub(bytes.len())
            || (chunk.bytes.is_empty() && !chunk.end)
        {
            return Err(invalid(CodecErrorCode::InvalidValue));
        }
        bytes.extend_from_slice(&chunk.bytes);
        if chunk.end {
            break;
        }
    }
    let after = file
        .observe(&root.root_identity(), digest)
        .map_err(failed)?;
    if before.revision != after.revision
        || after.byte_length != bytes.len() as u64
        || w::codec::sha256(&bytes).0
            != format!(
                "sha256:{}",
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            )
    {
        return Err(ParseFailure {
            cause: AdmissionCause::Input(InputIssue::Native(p::input::InputFailure {
                code: PlatformErrorCode::IdentityChanged,
                os_code: None,
            })),
            diagnostics: vec![],
        });
    }
    Ok((
        bytes,
        Revision(format!(
            "source:{}",
            after
                .revision
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )),
        after.object_identity,
    ))
}

#[cfg(windows)]
fn capture_read<R: Read + Send>(
    input: &migra_platform::input::ExplicitInputs<R>,
    path: &str,
    _: &OpaqueId,
) -> Result<(Vec<u8>, Revision), ParseFailure> {
    let bytes = input
        .file(Path::new(path), 1_048_576)
        .map_err(|cause| ParseFailure {
            cause: AdmissionCause::Input(InputIssue::Native(cause)),
            diagnostics: vec![],
        })?;
    let digest = w::codec::sha256(&bytes);
    // Standalone read revisions have no write authority.
    Ok((bytes, Revision(format!("document:{}", &digest.0[7..]))))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn execute<E: Fn(CodecFailure) -> CodecError, R: Read + Send>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    inputs: &migra_platform::input::ExplicitInputs<R>,
    invocation: &ParsedInvocation,
    invocation_id: OpaqueId,
    catalog: Arc<w::diagnostics::DiagnosticCatalog>,
    presentation: &w::text::TextPresentationContext,
) -> Result<Option<pipeline::StaticResult>, DocumentFailure> {
    #[cfg(migra_native_local)]
    if matches!(&invocation.request, CommandInput::DocumentFormat(request) if matches!(request.body.mode, DocumentFormatMode::Write { .. }))
    {
        return Ok(None);
    }
    let source_file = match &invocation.request {
        CommandInput::DocumentCheck(request) => &request.body.source_file,
        CommandInput::DocumentFormat(request) => &request.body.source_file,
        _ => return Ok(None),
    };
    let spec = registry.lookup(
        &CommandKey {
            executable: Program::Migra,
            path: invocation.request.header().command.to_vec(),
        },
        1,
    )?;
    let publisher = InvocationDiagnostics::new(catalog, invocation_id.clone(), Some(spec))
        .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?;
    if invocation.options.project.is_some() || invocation.options.config.is_some() {
        return Err(ParseFailure {
            cause: AdmissionCause::Codec(CodecErrorCode::UnresolvedSchema.into()),
            diagnostics: vec![
                publisher
                    .dependency("project.locked-document-reader")
                    .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?,
            ],
        }
        .into());
    }
    #[cfg(not(migra_native_local))]
    if matches!(&invocation.request,CommandInput::DocumentFormat(request) if matches!(request.body.mode,DocumentFormatMode::Write { .. }))
    {
        return Err(ParseFailure {
            cause: AdmissionCause::Codec(CodecErrorCode::UnresolvedSchema.into()),
            diagnostics: vec![
                publisher
                    .dependency("project.source-write-journal")
                    .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?,
            ],
        }
        .into());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let (bytes, revision, _) = capture(inputs, &source_file.0, &invocation_id)?;
    #[cfg(all(windows, not(migra_native_local)))]
    let (bytes, revision) = capture_read(inputs, &source_file.0, &invocation_id)?;
    #[cfg(all(windows, migra_native_local))]
    let (bytes, revision) = match capture(inputs, &source_file.0, &invocation_id) {
        Ok((bytes, revision, _)) => (bytes, revision),
        Err(ParseFailure {
            cause:
                AdmissionCause::Input(InputIssue::Native(migra_platform::input::InputFailure {
                    code: migra_platform::PlatformErrorCode::Unsupported,
                    ..
                })),
            ..
        }) => capture_read(inputs, &source_file.0, &invocation_id)?,
        Err(cause) => return Err(cause.into()),
    };
    match &invocation.request {
        CommandInput::DocumentCheck(_) => {
            let data = check(registry, &bytes, revision)?;
            prepare(
                registry,
                codec,
                invocation,
                invocation_id,
                data,
                presentation,
            )
            .map(Some)
        }
        CommandInput::DocumentFormat(request) => {
            let data = format(&bytes, revision, &request.body.mode)?;
            prepare_format(
                registry,
                codec,
                invocation,
                invocation_id,
                data,
                &request.body.mode,
                presentation,
            )
            .map(Some)
        }
        _ => unreachable!("document command was selected above"),
    }
}

fn prepare_format<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: &ParsedInvocation,
    invocation_id: OpaqueId,
    data: DocumentFormatData,
    mode: &DocumentFormatMode,
    presentation: &w::text::TextPresentationContext,
) -> Result<pipeline::StaticResult, DocumentFailure> {
    let engine = w::classifier::AssessmentEngine::builtin()?;
    let is_check = matches!(mode, DocumentFormatMode::Check);
    let failed = is_check && data.changed;
    let diagnostics = if failed {
        let catalog = w::diagnostics::DiagnosticCatalog::builtin()
            .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?;
        let spec = registry.lookup(
            &CommandKey {
                executable: Program::Migra,
                path: invocation.request.header().command.to_vec(),
            },
            1,
        )?;
        let publisher =
            InvocationDiagnostics::new(Arc::new(catalog), invocation_id.clone(), Some(spec))
                .map_err(|_| invalid(CodecErrorCode::UnresolvedSchema))?;
        vec![
            publisher
                .format_required(&data)
                .map_err(|_| invalid(CodecErrorCode::InvalidValue))?,
        ]
    } else {
        vec![]
    };
    let facts = TypedFailureFacts {
        contract: if is_check {
            w::CompletionContract::Gate
        } else {
            w::CompletionContract::Query
        },
        completion: if failed {
            CompletionFact::NotReached
        } else {
            CompletionFact::Met
        },
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: if !is_check {
            ConditionStatus::NotChecked
        } else if failed {
            ConditionStatus::Unsatisfied
        } else {
            ConditionStatus::Satisfied
        },
        output: OutputKnowledge::Available,
        required_effect: false,
        required_condition: is_check,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: if failed {
            vec![TypedFailureFact {
                basis: FailureBasis::UnsatisfiedCondition,
                category: FailureCategory::Execution,
                phase: Phase::Observation,
                causal_rank: 0,
                obligation: FailureObligation::Contract,
            }]
        } else {
            vec![]
        },
        queried_subject_effect: None,
    };
    let transcript = if let Nullable::Value(content) = &data.content {
        text::Transcript {
            stdout: content.clone(),
            stderr: String::new(),
        }
    } else {
        text::summary(
            &text::Summary {
                profile: w::text::TextProfile::Summary,
                status: if failed {
                    w::text::TextStatus::Failed
                } else {
                    w::text::TextStatus::Ok
                },
                headline: if failed {
                    "Document needs formatting"
                } else {
                    "Document is formatted"
                },
                context: None,
                consequences: &[],
                diagnostics: &[],
                action: None,
            },
            &invocation.options,
            presentation,
        )
    };
    let outcome = migra_app::UseCaseResult::assess(
        &engine,
        facts,
        Some(CommandData::DocumentFormat(Box::new(data))),
        diagnostics,
        vec![],
    )?;
    pipeline::prepare_application(
        registry,
        codec,
        invocation,
        outcome,
        pipeline::ApplicationPresentation {
            transcript: Some(transcript),
            result_receipt: None,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(DocumentFailure::Reporting)
}

fn prepare<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: &ParsedInvocation,
    invocation_id: OpaqueId,
    data: DocumentCheckData,
    presentation: &w::text::TextPresentationContext,
) -> Result<pipeline::StaticResult, DocumentFailure> {
    // Fixed policy loading/assessment failure precedes output construction; use
    // the same established classification policy as the rest of the CLI.
    let engine = w::classifier::AssessmentEngine::builtin()?;
    let facts = TypedFailureFacts {
        contract: w::CompletionContract::Gate,
        completion: CompletionFact::Met,
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: ConditionStatus::Satisfied,
        output: OutputKnowledge::Available,
        required_effect: false,
        required_condition: true,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: vec![],
        queried_subject_effect: None,
    };
    let transcript = text::summary(
        &text::Summary {
            profile: w::text::TextProfile::Summary,
            status: w::text::TextStatus::Ok,
            headline: "Document checked",
            context: Some(&data.kind),
            consequences: &[
                "TOML, schema and normalization passed.".into(),
                "Using the built-in reader; project and live checks remain unchecked.".into(),
            ],
            diagnostics: &[],
            action: None,
        },
        &invocation.options,
        presentation,
    );
    let outcome = migra_app::UseCaseResult::assess(
        &engine,
        facts,
        Some(CommandData::DocumentCheck(Box::new(data))),
        vec![],
        vec![],
    )?;
    // Reporting after a successful read is handled by the common application
    // pipeline. No producer is called again if output construction fails.
    pipeline::prepare_application(
        registry,
        codec,
        invocation,
        outcome,
        pipeline::ApplicationPresentation {
            transcript: Some(transcript),
            result_receipt: None,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(DocumentFailure::Reporting)
}
