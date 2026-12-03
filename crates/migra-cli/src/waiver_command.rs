//! Project waiver requests and original-only, issuer-bound transitions.
use crate::{
    build_artifacts as objects, build_command, environment_outcome::Progress,
    initialization_command::Publications, local_initialization::native, plan_command,
};
use migra_app::{
    foundation::{CallContext, PortError, UseCaseContext},
    storage::{
        ProjectRecordRead, ProjectRecordScan, ProjectRecordWrite, StoreOperationObservation,
    },
};
use migra_contracts::{
    self as w, ArtifactRef, EffectStatus, Nullable, OpaqueId, Revision,
    cli::{
        CommandData, CommandInput, MutationDisposition, MutationResult, Page, ReadConsistency,
        ReadScope, WaiverStatus, WaiverView,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecLimits},
    registry::BuiltinRegistry,
    storage::{
        ProjectRecord, ProjectRecordFilter, ProjectRecordKey, ProjectRecordNamespace,
        ResourceSubject, StoreOperationResult,
    },
    waiver::{RetainedWaiver, WaiverApproval, WaiverKind},
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_platform::{
    NativePath, ReadOpen, RelativePath, RootMode, unix::catalog::ManagedDirectory,
};
use migra_store::management::LocalManagementStore;

pub(crate) fn mutation(command: &CommandInput) -> bool {
    matches!(
        command,
        CommandInput::WaiverRequest(_)
            | CommandInput::WaiverIssue(_)
            | CommandInput::WaiverRevoke(_)
    )
}

pub(crate) async fn run<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    state: &ManagedDirectory,
    context: &UseCaseContext,
    command: &mut CommandInput,
    publications: &mut Publications,
    progress: &mut Progress,
) -> Result<CommandData, PortError> {
    let call = &context.call;
    let now = time(publications)?;
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "waiver.retained-record");
    if let CommandInput::WaiverShow(request) = command {
        let (row, record) = lookup(
            registry,
            stores,
            &request.body.waiver_id,
            call,
            publications,
        )
        .await?;
        return Ok(CommandData::WaiverShow(Box::new(view(
            &record,
            row.revision,
            &now,
            publications,
        )?)));
    }
    if let CommandInput::WaiverList(request) = command {
        let page = stores
            .projects
            .scan(ProjectRecordScan {
                project_id: stores.project_id().clone(),
                filter: ProjectRecordFilter {
                    namespace: ProjectRecordNamespace::Waiver,
                    ids: vec![],
                    kind: None,
                },
                page_size: request.body.limit.as_ref().map_or(100, |value| value.0),
                cursor: request
                    .body
                    .cursor
                    .as_ref()
                    .map(w::raw_core::identity)
                    .transpose()
                    .map_err(|_| invalid())?,
                ctx: call.clone(),
            })
            .await?;
        let mut items = Vec::with_capacity(page.items.len());
        for row in page.items {
            let record = decode(registry, stores, &row, call, publications).await?;
            items.push(view(&record, row.revision, &now, publications)?);
        }
        return Ok(CommandData::WaiverList(Box::new(Page {
            items,
            scope: ReadScope {
                project_id: Nullable::Value(OpaqueId(stores.project_id().as_str().into())),
                target_ids: vec![],
                complete_for_requested_scope: page.next_cursor.is_none(),
                omitted: vec![],
            },
            next_cursor: nullable(page.next_cursor),
            observed_at: now,
            ordering: "catalog_key_ascending".into(),
            consistency: ReadConsistency::Snapshot {
                revision: page.generation,
            },
        })));
    }

    let (name, request_id, body) = match command {
        CommandInput::WaiverRequest(request) => (
            "request",
            &mut request.request_id,
            serde_json::to_value(&request.body),
        ),
        CommandInput::WaiverIssue(request) => (
            "issue",
            &mut request.request_id,
            serde_json::to_value(&request.body),
        ),
        CommandInput::WaiverRevoke(request) => (
            "revoke",
            &mut request.request_id,
            serde_json::to_value(&request.body),
        ),
        _ => return Err(publications.error(c::ErrorCode::InvalidInput, "waiver.command")),
    };
    let request_id = request_id
        .get_or_insert_with(|| OpaqueId(format!("waiver-request:{}", call.correlation_id.as_str())))
        .clone();
    let request_key = w::raw_core::identity(&request_id).map_err(|_| invalid())?;
    crate::environment_mutation::link(publications, &request_key, None, None);
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "waiver.retained-record");
    let body = body.map_err(|_| invalid())?;
    let key = w::codec::canonical_json(
        "migra/waiver-operation/1/jcs-rfc8785-v1",
        &serde_json::json!({"project":stores.project_id().as_str(),"request_id":request_id}),
    )
    .map_err(|_| invalid())?;
    let meaning = w::codec::canonical_json(
        "migra/waiver-meaning/1/jcs-rfc8785-v1",
        &serde_json::json!({"command":name,"body":body}),
    )
    .map_err(|_| invalid())?
    .digest;
    let operation = StandardScalars
        .identity(format!("waiver:{}", &key.digest.0[7..]))
        .map_err(|_| invalid())?;
    match stores
        .projects
        .resolve_operation(operation.clone(), call.clone())
        .await?
    {
        StoreOperationObservation::Committed {
            result: StoreOperationResult::ProjectWritten { record: row },
            ..
        } => {
            let record = decode(registry, stores, &row, call, publications).await?;
            if record.mutation_request_id != request_id || record.mutation_digest != meaning {
                return Err(publications.error(c::ErrorCode::Conflict, "waiver.original-meaning"));
            }
            progress.completed = true;
            progress.replayed = true;
            progress.effect = Some(EffectStatus::None);
            return publish_result(name, &record, row, true, publications);
        }
        StoreOperationObservation::NotRecorded { .. } => {}
        StoreOperationObservation::Unknown { .. } => {
            progress.effect = Some(EffectStatus::Unknown);
            return Err(publications.error(c::ErrorCode::Unavailable, "waiver.original-operation"));
        }
        _ => return Err(publications.error(c::ErrorCode::Conflict, "waiver.original-operation")),
    }
    let requester = OpaqueId(context.actor.principal.as_str().into());
    let (mut record, expected) = match command {
        CommandInput::WaiverRequest(request) => {
            let input = &request.body;
            if timestamp(&input.expires_at, publications)? <= timestamp(&now, publications)? {
                return Err(publications.error(c::ErrorCode::InvalidInput, "waiver.expiry"));
            }
            let plan =
                plan_command::show(registry, stores, call, &input.plan_id, publications).await?;
            let Nullable::Value(core) = plan.core else {
                return Err(invalid());
            };
            if input.findings.is_empty()
                || input.findings.len() > 128
                || input.findings.iter().any(|finding| {
                    !waivable(finding)
                        || !core.conditions.iter().any(|item| {
                            &item.id.0 == finding
                                && matches!(
                                    item.condition,
                                    w::domain::Condition::Unsatisfied { .. }
                                )
                        })
                })
            {
                return Err(publications.error(c::ErrorCode::InvalidInput, "waiver.finding"));
            }
            (
                RetainedWaiver {
                    kind: WaiverKind::Record,
                    revision: 1,
                    project_id: OpaqueId(stores.project_id().as_str().into()),
                    id: request_id.clone(),
                    request_id: request_id.clone(),
                    requester,
                    plan_id: input.plan_id.clone(),
                    plan_ref: core.plan,
                    policy_ref: core.policy,
                    findings: input.findings.clone(),
                    justification: input.justification.clone(),
                    expires_at: input.expires_at.clone(),
                    status: WaiverStatus::Requested,
                    issuer: None,
                    approval_ref: None,
                    original_request_ref: None,
                    evidence: vec![],
                    revocation_reason: None,
                    mutation_request_id: request_id.clone(),
                    mutation_digest: meaning.clone(),
                    updated_at: now.clone(),
                },
                c::ExpectedRevision::Absent,
            )
        }
        CommandInput::WaiverIssue(request) => {
            let input = &request.body;
            let (row, mut record) = lookup(
                registry,
                stores,
                &input.waiver_request_id,
                call,
                publications,
            )
            .await?;
            if row.revision != input.if_revision || record.status != WaiverStatus::Requested {
                return Err(publications.error(c::ErrorCode::Conflict, "waiver.expected-revision"));
            }
            let (approval, reference) = approval(state, &record, call, publications)?;
            if !issuer_matches(&record, &approval, &now, publications)?
                || approval.waiver_request != row.payload
                || approval.evidence != input.policy_evidence
                || approval.evidence.is_empty()
            {
                return Err(publications.error(c::ErrorCode::Denied, "waiver.issuer-approval"));
            }
            for evidence in &input.policy_evidence {
                objects::document(stores, registry, evidence, call, publications).await?;
            }
            let frozen_approval = objects::freeze(
                registry,
                "migra.data",
                serde_json::to_value(&approval).map_err(|_| invalid())?,
                publications,
            )?;
            if frozen_approval.artifact() != &reference {
                return Err(invalid());
            }
            objects::publish(
                stores,
                registry,
                &operation,
                &frozen_approval,
                call,
                publications,
                progress,
            )
            .await?;
            record.status = WaiverStatus::Issued;
            record.issuer = Some(approval.issuer);
            record.approval_ref = Some(reference);
            record.original_request_ref = Some(row.payload);
            record.evidence = input.policy_evidence.clone();
            (
                record,
                c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&row.revision).map_err(|_| invalid())?,
                },
            )
        }
        CommandInput::WaiverRevoke(request) => {
            let input = &request.body;
            let (row, mut record) =
                lookup(registry, stores, &input.waiver_id, call, publications).await?;
            if row.revision != input.if_revision || record.status != WaiverStatus::Issued {
                return Err(publications.error(c::ErrorCode::Conflict, "waiver.expected-revision"));
            }
            let (authority, reference) = approval(state, &record, call, publications)?;
            if !authority.revocation_allowed
                || record.approval_ref.as_ref() != Some(&reference)
                || record.issuer.as_ref() != Some(&authority.issuer)
            {
                return Err(publications.error(c::ErrorCode::Denied, "waiver.revocation-authority"));
            }
            record.status = WaiverStatus::Revoked;
            record.revocation_reason = Some(input.reason.clone());
            (
                record,
                c::ExpectedRevision::Exact {
                    revision: w::raw_core::revision(&row.revision).map_err(|_| invalid())?,
                },
            )
        }
        _ => unreachable!("admitted mutation"),
    };
    record.mutation_request_id = request_id;
    record.mutation_digest = meaning;
    record.updated_at = now;
    let frozen = objects::freeze(
        registry,
        "migra.data",
        serde_json::to_value(&record).map_err(|_| invalid())?,
        publications,
    )?;
    objects::publish(
        stores,
        registry,
        &operation,
        &frozen,
        call,
        publications,
        progress,
    )
    .await?;
    let mut references = vec![record.plan_ref.clone(), record.policy_ref.clone()];
    references.extend(record.approval_ref.clone());
    references.extend(record.original_request_ref.clone());
    for item in &record.evidence {
        if !references.contains(item) {
            references.push(item.clone());
        }
    }
    let mut runtime_pin_ids = vec![
        build_command::retain(
            stores,
            &operation,
            frozen.artifact(),
            call,
            publications,
            progress,
        )
        .await?,
    ];
    for item in &references {
        runtime_pin_ids.push(
            build_command::retain(stores, &operation, item, call, publications, progress).await?,
        );
    }
    let row = build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: operation,
                project_id: stores.project_id().clone(),
                key: ProjectRecordKey::Waiver {
                    id: record.id.clone(),
                },
                schema: w::raw_core::schema(frozen.schema()).map_err(|_| invalid())?,
                payload: w::raw_core::artifact(frozen.artifact()).map_err(|_| invalid())?,
                references: references
                    .into_iter()
                    .map(|artifact| ResourceSubject::Artifact { artifact })
                    .collect(),
                expected,
                runtime_pin_ids,
                ctx: call.clone(),
            })
            .await,
        publications,
        progress,
    )?;
    progress.completed = true;
    progress.effect = Some(EffectStatus::Complete);
    publish_result(name, &record, row, false, publications)
}

async fn lookup<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    id: &OpaqueId,
    call: &CallContext,
    publications: &Publications,
) -> Result<(ProjectRecord, RetainedWaiver), PortError> {
    let row = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: ProjectRecordKey::Waiver { id: id.clone() },
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(c::ErrorCode::NotFound, "waiver.id"))?;
    let record = decode(registry, stores, &row, call, publications).await?;
    Ok((row, record))
}

async fn decode<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    row: &ProjectRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<RetainedWaiver, PortError> {
    let invalid = || publications.error(c::ErrorCode::IntegrityFailed, "waiver.record");
    let ArtifactDocument::Data(data) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(invalid());
    };
    let record: RetainedWaiver =
        serde_json::from_value(serde_json::to_value(data).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
    if row.key
        != (ProjectRecordKey::Waiver {
            id: record.id.clone(),
        })
        || record.project_id.0 != stores.project_id().as_str()
        || record.revision != 1
        || record.id != record.request_id
        || record.findings.is_empty()
    {
        return Err(invalid());
    }
    Ok(record)
}

pub(crate) async fn active_findings<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    state: &ManagedDirectory,
    plan: &ArtifactRef,
    policy: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<std::collections::BTreeMap<String, Vec<ArtifactRef>>, PortError> {
    let page = stores
        .projects
        .scan(ProjectRecordScan {
            project_id: stores.project_id().clone(),
            filter: ProjectRecordFilter {
                namespace: ProjectRecordNamespace::Waiver,
                ids: vec![],
                kind: None,
            },
            page_size: 1024,
            cursor: None,
            ctx: call.clone(),
        })
        .await?;
    if page.next_cursor.is_some() {
        return Err(publications.error(c::ErrorCode::BudgetExceeded, "waiver.coverage"));
    }
    let now = time(publications)?;
    let mut findings = std::collections::BTreeMap::new();
    for row in page.items {
        let record = decode(registry, stores, &row, call, publications).await?;
        if record.status != WaiverStatus::Issued
            || &record.plan_ref != plan
            || &record.policy_ref != policy
        {
            continue;
        }
        let Ok((issuer, reference)) = approval(state, &record, call, publications) else {
            continue;
        };
        if record.approval_ref.as_ref() != Some(&reference)
            || record.original_request_ref.as_ref() != Some(&issuer.waiver_request)
            || record.evidence != issuer.evidence
            || !issuer_matches(&record, &issuer, &now, publications)?
        {
            continue;
        }
        for finding in record
            .findings
            .into_iter()
            .filter(|finding| waivable(finding))
        {
            let evidence = findings.entry(finding).or_insert_with(Vec::new);
            for item in [&row.payload, &reference] {
                if !evidence.contains(item) {
                    evidence.push(item.clone());
                }
            }
        }
    }
    Ok(findings)
}

fn approval(
    state: &ManagedDirectory,
    record: &RetainedWaiver,
    call: &CallContext,
    publications: &Publications,
) -> Result<(WaiverApproval, ArtifactRef), PortError> {
    let denied = || publications.error(c::ErrorCode::Denied, "waiver.issuer-policy");
    let mut ctx = native(call);
    ctx.max_read_bytes = 65_536;
    let directory = state
        .open_private_child("waiver-approvals", RootMode::ExistingReadOnly, &ctx)
        .map_err(|_| denied())?;
    let selector = w::codec::canonical_json(
        "migra/waiver-approval-locator/1/jcs-rfc8785-v1",
        &serde_json::json!({"project":record.project_id, "waiver":record.id}),
    )
    .map_err(|_| denied())?;
    let name = format!("{}.json", &selector.digest.0[7..]);
    let mut source = directory
        .private_input(ReadOpen {
            relative: RelativePath {
                segments: vec![NativePath::Unix {
                    bytes: name.into_bytes(),
                }],
            },
            expected_identity: None,
            max_bytes: 65_536,
            ctx,
        })
        .map_err(|_| denied())?;
    let mut bytes = vec![0; source.byte_length() as usize];
    let mut offset = 0;
    while offset < bytes.len() {
        let count = source
            .read_into(&mut bytes[offset..])
            .map_err(|_| denied())?;
        if count == 0 {
            return Err(denied());
        }
        offset += count;
    }
    source.finish().map_err(|_| denied())?;
    let value = w::codec::parse_json(
        &bytes,
        &CodecLimits {
            max_bytes: w::UInt64Decimal("65536".into()),
            max_depth: 24,
            max_items: w::UInt64Decimal("1024".into()),
        },
    )
    .map_err(|_| denied())?;
    let document =
        w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value).map_err(|_| denied())?;
    let issuer: WaiverApproval = serde_json::from_value(value).map_err(|_| denied())?;
    Ok((
        issuer,
        ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
        },
    ))
}

fn issuer_matches(
    waiver: &RetainedWaiver,
    approval: &WaiverApproval,
    now: &w::domain::Timestamp,
    publications: &Publications,
) -> Result<bool, PortError> {
    let now = timestamp(now, publications)?;
    Ok(approval.format_revision == 1
        && approval.project_id == waiver.project_id
        && approval.plan_ref == waiver.plan_ref
        && approval.policy_ref == waiver.policy_ref
        && approval.finding_ids == waiver.findings
        && approval.issuer != waiver.requester
        && w::raw_core::identity::<c::identity::Principal>(&approval.issuer).is_ok()
        && !approval.revision.0.is_empty()
        && timestamp(&approval.expires_at, publications)?
            >= timestamp(&waiver.expires_at, publications)?
        && timestamp(&waiver.expires_at, publications)? > now)
}

fn waivable(finding: &str) -> bool {
    !finding.is_empty()
        && !["target.", "runtime.", "policy.", "guard.", "authority."]
            .iter()
            .any(|prefix| finding.starts_with(prefix))
}

fn timestamp(
    value: &w::domain::Timestamp,
    publications: &Publications,
) -> Result<c::Timestamp, PortError> {
    StandardScalars
        .timestamp(value.0.clone())
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "waiver.timestamp"))
}

fn time(publications: &Publications) -> Result<w::domain::Timestamp, PortError> {
    migra_host::clock::observe()
        .map(|stamp| w::domain::Timestamp(stamp.utc.as_str().into()))
        .map_err(|_| publications.error(c::ErrorCode::Unavailable, "waiver.clock"))
}

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    value.map_or(Nullable::Null, Nullable::Value)
}

fn view(
    record: &RetainedWaiver,
    revision: Revision,
    now: &w::domain::Timestamp,
    publications: &Publications,
) -> Result<WaiverView, PortError> {
    let status = if record.status != WaiverStatus::Revoked
        && timestamp(&record.expires_at, publications)? <= timestamp(now, publications)?
    {
        WaiverStatus::Expired
    } else {
        record.status
    };
    Ok(WaiverView {
        id: record.id.clone(),
        request_id: record.request_id.clone(),
        plan_ref: record.plan_ref.clone(),
        finding_ids: record.findings.clone(),
        issuer: nullable(record.issuer.clone()),
        status,
        expires_at: record.expires_at.clone(),
        revision,
        evidence_refs: record.evidence.clone(),
    })
}

fn publish_result(
    name: &str,
    record: &RetainedWaiver,
    row: ProjectRecord,
    replayed: bool,
    publications: &Publications,
) -> Result<CommandData, PortError> {
    let result = Box::new(MutationResult {
        resource: Nullable::Value(view(
            record,
            row.revision.clone(),
            &record.updated_at,
            publications,
        )?),
        revision: Nullable::Value(row.revision),
        receipt_ref: Nullable::Value(row.payload),
        disposition: MutationDisposition::Committed,
        replayed,
        recovery: Nullable::Null,
    });
    Ok(match name {
        "request" => CommandData::WaiverRequest(result),
        "issue" => CommandData::WaiverIssue(result),
        "revoke" => CommandData::WaiverRevoke(result),
        _ => unreachable!("admitted mutation"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{
        Program, diagnostic_archive::DiagnosticArchive, diagnostics::DiagnosticCatalog,
        domain::Timestamp,
    };
    use std::sync::Arc;

    fn reference(identity: &str) -> ArtifactRef {
        ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: w::codec::sha256(identity.as_bytes()),
            byte_length: w::UInt64Decimal("1".into()),
        }
    }

    #[test]
    fn waiver_proof_is_bound_to_the_original_plan_issuer_and_expiry() {
        let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
        let facts = catalog.input_facts(
            OpaqueId("fixture".into()),
            Program::Migra,
            vec!["waiver".into(), "issue".into()],
        );
        let publications =
            Publications::new(catalog, Arc::new(DiagnosticArchive::new(64, 65_536)), facts)
                .unwrap();
        let now = Timestamp("2026-12-04T00:00:00Z".into());
        let mut approval = WaiverApproval {
            format_revision: 1,
            project_id: OpaqueId("project-A".into()),
            waiver_request: reference("original"),
            plan_ref: reference("bound plan"),
            policy_ref: reference("plan policy"),
            finding_ids: vec!["review.lock-duration".into()],
            issuer: OpaqueId("independent-issuer".into()),
            revision: Revision("approval-one".into()),
            expires_at: Timestamp("2026-12-05T00:00:00Z".into()),
            evidence: vec![reference("issuer evidence")],
            revocation_allowed: true,
        };
        let mut waiver = RetainedWaiver {
            kind: WaiverKind::Record,
            revision: 1,
            project_id: approval.project_id.clone(),
            id: OpaqueId("request-A".into()),
            request_id: OpaqueId("request-A".into()),
            requester: OpaqueId("change-author".into()),
            plan_id: OpaqueId("plan-A".into()),
            plan_ref: approval.plan_ref.clone(),
            policy_ref: approval.policy_ref.clone(),
            findings: approval.finding_ids.clone(),
            justification: "Reviewed a bounded lock interval.".into(),
            expires_at: approval.expires_at.clone(),
            status: WaiverStatus::Requested,
            issuer: None,
            approval_ref: None,
            original_request_ref: None,
            evidence: vec![],
            revocation_reason: None,
            mutation_request_id: OpaqueId("request-A".into()),
            mutation_digest: w::codec::sha256(b"fixture"),
            updated_at: now.clone(),
        };
        assert!(issuer_matches(&waiver, &approval, &now, &publications).unwrap());
        assert!(!waivable("target.identity_scope_and_profile"));
        let encoded = serde_json::to_value(&waiver).unwrap();
        serde_json::from_value::<w::domain::PublicValue>(encoded).unwrap();
        approval.issuer = waiver.requester.clone();
        assert!(!issuer_matches(&waiver, &approval, &now, &publications).unwrap());
        approval.issuer = OpaqueId("independent-issuer".into());
        approval.policy_ref = reference("different policy");
        assert!(!issuer_matches(&waiver, &approval, &now, &publications).unwrap());
        approval.policy_ref = waiver.policy_ref.clone();
        approval.finding_ids = vec!["review.other-finding".into()];
        assert!(!issuer_matches(&waiver, &approval, &now, &publications).unwrap());
        approval.finding_ids = waiver.findings.clone();
        waiver.expires_at = now.clone();
        assert!(!issuer_matches(&waiver, &approval, &now, &publications).unwrap());
        assert_eq!(
            view(&waiver, Revision("row".into()), &now, &publications)
                .unwrap()
                .status,
            WaiverStatus::Expired
        );
    }
}
