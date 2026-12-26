//! Explicit authority bootstrap over a retained, host-selected preparation.
use super::*;
use crate::{
    driver::{DriverStage, TransactionEndFailure},
    guard::DatabaseGuard,
    history::AdoptionExpectation,
    ledger::{
        AuthorityBootstrapOutcome, BootstrapDestination, BootstrapFailure, BootstrapMetadata,
        BootstrapMode, RunEvidence,
    },
};
use migra_contracts::{
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, CodecLimits},
    protocol::ProtocolCodec,
    raw_core, semantic_json,
};

/// Selected by the trusted project owner after retaining the original request,
/// plan, evidence and receipt. Only that owner may issue Create when its
/// current history permits first initialization. Recovery cannot create.
pub struct BootstrapPreparation {
    pub original: BootstrapRecord,
    pub manifest: ArtifactRef,
    pub expected_absence_evidence: ArtifactRef,
    pub creation_effect_id: EffectId,
    pub authority_format: SchemaRef,
    pub mode: BootstrapMode,
    /// Business schema and ledgers fixed by an adoption plan. Required exactly
    /// when the manifest carries an adoption premise.
    pub adoption: Option<AdoptionExpectation>,
    /// What this run leaves in the database for other Migra homes.
    pub evidence: Option<RunEvidence>,
}

pub fn bootstrap_credential_purpose(
    actor: &ActorScope,
    target: &InspectionTarget,
) -> SecretPurpose {
    authentication_purpose(actor, target, "initialize_authority")
}

pub struct PostgresBootstrapper<'a> {
    inspector: &'a PostgresInspector<'a>,
    prepared: BootstrapPreparation,
    metadata: BootstrapMetadata,
    adoption: Option<ArtifactRef>,
    creation_started: AtomicBool,
}

impl<'a> PostgresBootstrapper<'a> {
    pub fn new<E: Fn(CodecFailure) -> CodecError>(
        inspector: &'a PostgresInspector<'a>,
        prepared: BootstrapPreparation,
        protocol: &ProtocolCodec<'_, E>,
        manifest_bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<Self, InspectionFailure> {
        use InspectionFailure::BootstrapNotAdmitted;
        let binding = &prepared.original.binding;
        inspector.admit_target(&binding.target)?;
        let reference =
            semantic_json::artifact_ref(&prepared.manifest).map_err(|_| BootstrapNotAdmitted)?;
        let manifest = protocol
            .verify_artifact(&reference, manifest_bytes, limits)
            .map_err(|_| BootstrapNotAdmitted)?;
        let ArtifactDocument::AuthorityBootstrap(manifest) = manifest.value else {
            return Err(BootstrapNotAdmitted);
        };
        let scope =
            raw_core::artifact(&manifest.management_scope).map_err(|_| BootstrapNotAdmitted)?;
        let format =
            raw_core::schema(&manifest.authority_format).map_err(|_| BootstrapNotAdmitted)?;
        // The premise names its ledgers; the host's expectation must compare
        // exactly those locations, in order, inside the bootstrap transaction.
        let adoption = match (&manifest.adoption, &prepared.adoption) {
            (Some(premise), Some(expected))
                if premise.ledgers.len() == expected.ledgers.len()
                    && premise.ledgers.iter().zip(&expected.ledgers).all(
                        |(named, (spec, observed))| {
                            named.location.schema == spec.schema
                                && named.location.table == spec.table
                                && observed.source_id == spec.source_id
                        },
                    ) =>
            {
                Some(raw_core::artifact(&premise.evidence).map_err(|_| BootstrapNotAdmitted)?)
            }
            (None, None) => None,
            _ => return Err(BootstrapNotAdmitted),
        };
        if manifest.bootstrap_version != if adoption.is_some() { 2 } else { 1 }
            || manifest.authority_namespace.0 != "_migra"
            || format != prepared.authority_format
            || manifest.intended_incarnation.0 != binding.intended_incarnation.as_str()
            || manifest.context.project_id.0 != binding.context.project_id.as_str()
            || manifest.context.scope_id.0 != binding.context.scope_id.as_str()
            || manifest.context.graph_id.as_ref().map(|id| id.0.as_str())
                != binding.context.graph_id.as_ref().map(|id| id.as_str())
            || binding.target.requested_scope.as_ref() != Some(&scope)
        {
            return Err(BootstrapNotAdmitted);
        }
        let Some(ObservedTargetIdentity::Database {
            physical_target_id,
            target_incarnation: None,
            authority_presence: AuthorityPresence::Absent,
        }) = &binding.target.expected_identity
        else {
            return Err(BootstrapNotAdmitted);
        };
        if physical_target_id != &binding.observed_physical_target_id {
            return Err(BootstrapNotAdmitted);
        }
        let metadata = inspector
            .records
            .freeze_bootstrap(&prepared.original)
            .map_err(|_| BootstrapNotAdmitted)?;
        Ok(Self {
            inspector,
            prepared,
            metadata,
            adoption,
            creation_started: AtomicBool::new(false),
        })
    }

    fn unknown(&self) -> BootstrapReport {
        let binding = &self.prepared.original.binding;
        BootstrapReport::Unknown {
            recovery: BootstrapRecoveryKey {
                target: binding.target.clone(),
                physical_target_id: binding.observed_physical_target_id.clone(),
                intended_incarnation: binding.intended_incarnation.clone(),
                request_id: binding.request_id.clone(),
                meaning_digest: binding.meaning_digest.clone(),
                plan: binding.plan.clone(),
            },
            evidence: vec![
                self.prepared.manifest.clone(),
                self.prepared.expected_absence_evidence.clone(),
            ],
        }
    }

    async fn initialize(
        &self,
        request: AuthorityBootstrapRequest<'_>,
        lease: &mut Option<CredentialLease<'_>>,
    ) -> Result<BootstrapReport, PortError> {
        use InspectionFailure as F;
        let inspector = self.inspector;
        let registration = &inspector.registration;
        let issue = inspector.issue;
        let prepared = &self.prepared;
        inspector
            .admit_target(&request.binding.target)
            .map_err(|error| issue(error, request.ctx))?;
        if request.binding != prepared.original.binding
            || request.expected_authority != ExpectedRevision::Absent
            || request.bootstrap_manifest != prepared.manifest
            || request.expected_absence_evidence != prepared.expected_absence_evidence
            || request.creation_effect_id != prepared.creation_effect_id
            || request.adoption != self.adoption
        {
            return Err(issue(F::BootstrapNotAdmitted, request.ctx));
        }
        let (call, deadline) = inspector.bound_call(request.ctx)?;
        let scope = AuthorizationScope::Bootstrap {
            binding: Box::new(request.binding.clone()),
        };
        let authorize = || {
            inspector.authorize(
                &call,
                request.actor,
                request.auth,
                scope.clone(),
                AuthorizationAction::InitializeAuthority,
            )
        };
        authorize().await?;
        let credential = lease
            .as_mut()
            .ok_or_else(|| issue(F::CredentialRequired, &call))?;
        let session = connect_with_credential(
            credential.lease.as_mut(),
            BuiltinSecretUse {
                ctx: &call,
                auth: credential.auth,
                recipient: BuiltinSecretRecipient {
                    component: registration.component.clone(),
                    profile: registration.profile.clone(),
                    role: BuiltinSecretRole::Authentication,
                },
                purpose: bootstrap_credential_purpose(request.actor, &request.binding.target),
            },
            CredentialConnect {
                endpoint: registration.endpoint.clone(),
                protection: registration.protection.clone(),
                provider: registration.credential_provider.clone(),
                requirement: registration.server,
                limits: registration.limits,
                deadline,
            },
            &|failure, ctx| issue(F::Driver(failure), ctx),
        )
        .await?
        .session;
        // Authentication has finished. Complete lease cleanup before dispatch
        // so a cleanup failure cannot overwrite a confirmed database result.
        if let Some(used) = lease.take() {
            timeout_at(deadline.into(), used.lease.close())
                .await
                .map_err(|_| issue(F::Deadline, &call))??;
        }
        let Some(mut guard) = DatabaseGuard::acquire(session, deadline)
            .await
            .map_err(|error| issue(F::Driver(error), &call))?
        else {
            return Err(issue(F::GuardBusy, &call));
        };
        let Some(registered_scope) = &registration.scope else {
            return Err(issue(F::ScopeMismatch, &call));
        };
        authorize().await?;
        let mode = if self.creation_started.load(Ordering::Acquire) {
            BootstrapMode::Recover
        } else {
            prepared.mode
        };
        let outcome = guard
            .bootstrap_authority_metadata(
                BootstrapDestination {
                    endpoint: &registration.endpoint,
                    required_schemas: &registered_scope.schemas,
                    mode,
                    adoption: prepared.adoption.as_ref(),
                    evidence: prepared.evidence.as_ref(),
                },
                self.metadata.clone(),
                async {
                    authorize().await?;
                    // A new provider must be selected from retained history.
                    // Retrying this instance can only recover the original once
                    // its first write may have begun.
                    if self.creation_started.swap(true, Ordering::AcqRel) {
                        return Err(issue(F::AuthorityConflict, &call));
                    }
                    Ok(())
                },
                deadline,
            )
            .await;
        let created = matches!(&outcome, AuthorityBootstrapOutcome::Created(_));
        let metadata = match outcome {
            AuthorityBootstrapOutcome::Created(metadata)
            | AuthorityBootstrapOutcome::Existing(metadata) => metadata,
            AuthorityBootstrapOutcome::Rejected(error) => return Err(error),
            AuthorityBootstrapOutcome::IdentityMismatch => {
                return Err(issue(F::IdentityMismatch, &call));
            }
            AuthorityBootstrapOutcome::ScopeMismatch => {
                return Err(issue(F::ScopeUnavailable, &call));
            }
            AuthorityBootstrapOutcome::AdoptionDrift => return Err(issue(F::AdoptionDrift, &call)),
            AuthorityBootstrapOutcome::Conflict => return Err(issue(F::AuthorityConflict, &call)),
            AuthorityBootstrapOutcome::AuthorityMissing
            | AuthorityBootstrapOutcome::Unknown { .. } => {
                return Ok(self.unknown());
            }
            AuthorityBootstrapOutcome::NotSent { failure, .. } => {
                let error = match failure {
                    BootstrapFailure::Driver(error)
                    | BootstrapFailure::Finalization(
                        TransactionEndFailure::NotSent { failure: error, .. }
                        | TransactionEndFailure::Rejected { failure: error, .. }
                        | TransactionEndFailure::Unknown { failure: error, .. },
                    ) => error,
                };
                return Err(issue(F::Driver(error), &call));
            }
        };
        let record = match inspector.records.restore_bootstrap(&metadata) {
            Ok(record) => record,
            Err(_) => return Ok(self.unknown()),
        };
        let Ok(mut stamp) = inspector.stamp(&call) else {
            return Ok(self.unknown());
        };
        stamp.evidence.push(record.creation_receipt.clone());
        Ok(if created {
            BootstrapReport::Confirmed {
                authority_revision: record.authority_revision.clone(),
                creation_receipt: record.creation_receipt.clone(),
                record,
                stamp,
            }
        } else {
            BootstrapReport::Existing {
                creation_receipt: record.creation_receipt.clone(),
                record,
                stamp,
                replayed: true,
            }
        })
    }
}

impl AuthorityBootstrapper for PostgresBootstrapper<'_> {
    fn initialize_authority<'a>(
        &'a self,
        mut request: AuthorityBootstrapRequest<'a>,
    ) -> PortFuture<'a, BootstrapReport> {
        Box::pin(async move {
            let ctx = request.ctx;
            let issue = self.inspector.issue;
            if tokio::runtime::Handle::try_current().is_err() {
                return BootstrapReport::Rejected {
                    error: issue(
                        InspectionFailure::Driver(DriverFailure {
                            code: DriverFailureCode::NoRuntime,
                            stage: DriverStage::BeforeRequest,
                            sqlstate: None,
                        }),
                        ctx,
                    ),
                };
            }
            let mut lease = request.credential.take();
            match self.initialize(request, &mut lease).await {
                Ok(report) => report,
                Err(mut error) => {
                    if let Some(lease) = lease
                        && let Ok(Err(close)) =
                            tokio::time::timeout(Duration::from_secs(1), lease.lease.close()).await
                    {
                        error.diagnostics.extend(close.diagnostics);
                    }
                    BootstrapReport::Rejected { error }
                }
            }
        })
    }
}
