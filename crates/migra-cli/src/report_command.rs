//! Render saved plan or run evidence into an explicitly named absent file.
use crate::{
    build_command, environment_outcome::Progress, initialization_command::Publications,
    local_project::LocalProjectOwner, plan_command, run_store,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    storage::{Absent, ExplicitOutputPort, ExplicitOutputRequest},
};
use migra_contracts::{
    self as w, BlobRef, EffectStatus, Nullable, OpaqueId, UInt64Decimal,
    cli::{AlwaysFalse, FileResult, ReportData, ReportInput, ReportRender, ReportSubject},
    codec::CodecFailure,
    commands::CodecError,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_platform::{
    RootMode, RootOpen,
    local::{Directory, source::SourceDirectory},
};
use migra_store::management::LocalManagementStore;
use std::{path::Path, sync::Arc};

pub(crate) async fn create<E, S, P>(
    command_project: &crate::local_project_session::ProjectCommand<'_, E, S, P>,
    input: &ReportInput,
    destination: &Path,
    request_id: &mut Option<OpaqueId>,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<ReportData, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let crate::local_project_session::ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *command_project;
    let call = &context.call;
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "report.saved-evidence");
    let request_id = request_id
        .get_or_insert_with(|| OpaqueId(format!("report:{}", call.correlation_id.as_str())))
        .clone();
    let op = w::codec::canonical_json(
        "migra/report-output/1/jcs-rfc8785-v1",
        &serde_json::json!({"project":stores.project_id().as_str(), "request_id":request_id}),
    )
    .map_err(|_| invalid())?;
    let operation = StandardScalars
        .identity(format!("report:{}", &op.digest.0[7..]))
        .map_err(|_| invalid())?;
    let (subject_ref, evidence_refs, description, snapshot) = match &input.subject {
        ReportSubject::Plan { plan_id } => {
            let value = plan_command::show(registry, stores, call, plan_id, publications).await?;
            let (Nullable::Value(summary), Nullable::Value(core)) = (&value.summary, &value.core)
            else {
                return Err(invalid());
            };
            let evidence = vec![core.policy.clone(), core.execution.clone()];
            let description = format!(
                "Plan {}\nIntent: {}\nReady at planning: {}",
                summary.id.0, summary.intent, summary.ready
            );
            let snapshot = serde_json::to_value(&value).map_err(|_| invalid())?;
            (summary.r#ref.clone(), evidence, description, snapshot)
        }
        ReportSubject::Run { run_id } => {
            let original = run_store::read(registry, stores, run_id, call, publications)
                .await?
                .ok_or_else(|| publications.error(c::ErrorCode::NotFound, "report.run"))?;
            let value =
                run_store::project(registry, stores, &original, false, call, publications).await?;
            let Nullable::Value(summary) = &value.run else {
                return Err(invalid());
            };
            let mut evidence = vec![original.run.plan.clone(), original.run.runtime.clone()];
            if let Nullable::Value(receipt) = &value.receipt_ref {
                evidence.push(receipt.clone());
            }
            let description = format!(
                "Run {}\nStatus: {}",
                summary.id.0,
                run_store::status_label(summary.status)
            );
            let snapshot = serde_json::to_value(&value).map_err(|_| invalid())?;
            (original.row.payload, evidence, description, snapshot)
        }
    };
    let (kind, bytes) = render(
        input.render,
        &description,
        &subject_ref,
        &evidence_refs,
        &snapshot,
    )
    .map_err(|_| publications.error(c::ErrorCode::Internal, "report.render"))?;
    if bytes.len() > 1_048_576 {
        return Err(publications.error(c::ErrorCode::BudgetExceeded, "report.bytes"));
    }
    let output = write_output(
        host,
        stores,
        context,
        ExplicitOutput {
            destination,
            operation,
            kind,
            subject_ref: &subject_ref,
            bytes: &bytes,
        },
        publications,
        progress,
    )
    .await?;
    let generated_at = migra_host::clock::observe()
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "report.output-clock"))?;
    Ok(ReportData {
        subject_ref,
        output,
        evidence_refs,
        generated_at: w::domain::Timestamp(generated_at.utc.as_str().into()),
        new_checks_performed: AlwaysFalse(false),
    })
}

pub(crate) struct ExplicitOutput<'a> {
    pub destination: &'a Path,
    pub operation: c::OperationId,
    pub kind: &'a str,
    pub subject_ref: &'a w::ArtifactRef,
    pub bytes: &'a [u8],
}

pub(crate) async fn write_output<S, P>(
    host: &LocalProjectOwner<S, P>,
    stores: &LocalManagementStore,
    context: &UseCaseContext,
    output: ExplicitOutput<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<FileResult, PortError>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let ExplicitOutput {
        destination,
        operation,
        kind,
        subject_ref,
        bytes,
    } = output;
    let call = &context.call;
    let path_error = || publications.error(c::ErrorCode::InvalidInput, "output.path");
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "output.receipt");
    let destination_path = destination.to_str().ok_or_else(path_error)?;
    let parent = destination.parent().ok_or_else(path_error)?;
    let filename = destination
        .file_name()
        .and_then(|path| path.to_str())
        .ok_or_else(path_error)?;
    let native_context = crate::local_initialization::native(call);
    let registered = Arc::new(
        SourceDirectory::admit(
            Directory::open(RootOpen {
                path: crate::initialization_command::native(parent),
                mode: RootMode::ExistingReadWrite,
                ctx: crate::local_initialization::native(call),
            })
            .map_err(|error| {
                publications.error(crate::local_errors::native(&error.code), "output.root")
            })?,
            &native_context,
        )
        .map_err(|error| {
            publications.error(crate::local_errors::native(&error.code), "output.root")
        })?,
    );
    let locator = StandardScalars
        .identity(format!(
            "{}:{}",
            if kind == "migra.export_bundle" {
                "artifact"
            } else {
                "report"
            },
            &crate::lock_command::digest(&registered.root_identity()).0[7..]
        ))
        .map_err(|_| invalid())?;
    let outputs = host
        .explicit_outputs(
            publications.store(&context.actor.policy, call)?,
            locator.clone(),
            registered,
        )
        .await
        .map_err(|error| crate::local_project_session::failure(publications, error))?;
    let content = BlobRef {
        digest: w::codec::sha256(bytes),
        byte_length: UInt64Decimal(bytes.len().to_string()),
    };
    crate::documents::mutation::upload(
        stores,
        &operation,
        &content,
        bytes,
        call,
        publications,
        progress,
    )
    .await?;
    let report = build_command::effect(
        outputs
            .write_absent(ExplicitOutputRequest {
                operation_id: operation,
                root_locator: locator,
                path: w::storage::SourcePath {
                    segments: vec![filename.into()],
                },
                content: w::raw_core::blob(&content).map_err(|_| invalid())?,
                expected: Absent::Required,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    if report.content != content || report.path.segments != [filename] {
        return Err(invalid());
    }
    progress.completed = true;
    progress.effect = Some(EffectStatus::Complete);
    Ok(FileResult {
        path: w::cli::AbsolutePath(destination_path.into()),
        blob: content,
        kind: kind.into(),
        created: true,
        source_ref: Nullable::Value(subject_ref.clone()),
    })
}

fn render(
    mode: ReportRender,
    description: &str,
    subject: &w::ArtifactRef,
    evidence: &[w::ArtifactRef],
    snapshot: &serde_json::Value,
) -> Result<(&'static str, Vec<u8>), serde_json::Error> {
    let refs = evidence
        .iter()
        .map(|item| format!("{}  {}", item.kind, item.digest.0))
        .collect::<Vec<_>>()
        .join("\n");
    let report = format!(
        "{description}\n\nSubject\n{}\n\nEvidence\n{refs}\n",
        subject.digest.0
    );
    let text = match mode {
        ReportRender::Json => {
            return Ok((
                "json",
                serde_json::to_vec_pretty(
                    &serde_json::json!({"subject_ref":subject,"evidence_refs":evidence,"snapshot":snapshot,"new_checks_performed":false}),
                )?,
            ));
        }
        ReportRender::Markdown => {
            let text = report
                .lines()
                .map(|line| format!("    {}\n", crate::text::safe(line)))
                .collect::<String>();
            ("markdown", format!("# Migra report\n\n{text}"))
        }
        ReportRender::Html => {
            let escaped = report
                .lines()
                .map(crate::text::safe)
                .collect::<Vec<_>>()
                .join("\n")
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
            (
                "html",
                format!(
                    "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Migra report</title><h1>Migra report</h1><pre>{escaped}</pre></html>\n"
                ),
            )
        }
    };
    Ok((text.0, text.1.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inert_html_and_markdown_have_no_live_source_markup() {
        let subject = w::ArtifactRef {
            kind: "migra.plan".into(),
            format_revision: 1,
            digest: w::codec::sha256(b"plan"),
            byte_length: UInt64Decimal("4".into()),
        };
        let text =
            "<script>alert('x')</script>\n# New heading\n![load](https://example.invalid/test)";
        let (_, html) = render(
            ReportRender::Html,
            text,
            &subject,
            &[],
            &serde_json::Value::Null,
        )
        .unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script") && !html.contains("src="));
        let (_, markdown) = render(
            ReportRender::Markdown,
            text,
            &subject,
            &[],
            &serde_json::Value::Null,
        )
        .unwrap();
        let markdown = String::from_utf8(markdown).unwrap();
        assert!(
            markdown
                .lines()
                .skip(2)
                .all(|line| line.starts_with("    "))
        );
    }
}
