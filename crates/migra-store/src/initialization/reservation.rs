//! Current initialization authority and complete intent precede original lookup;
//! original lookup precedes identity allocation and durable native selection.
use super::*;
use migra_app::{
    execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
        PermitVerdict,
    },
    management::{
        AllocatedIdentity, IdentityPurpose, IdentitySourcePort, InitMapping, ProjectInitReservation,
    },
};
use migra_core::{AuthorizationAction, AuthorizationSnapshot, ManagementAction};

pub enum InitializationReservationFailure {
    Port(PortError),
    InvalidInput,
    Deadline,
    ReplacementNotAvailable {
        original: Box<InitializationFileRecipeObservation>,
    },
    InvalidIdentity {
        purpose: IdentityPurpose,
        original: AllocatedIdentity,
    },
    AuthorizationDenied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<DeniedVerdict>,
    },
    InvalidAuthorization {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
}
pub struct InitializationReplacement {
    pub request_id: c::RequestId,
    pub revision: c::Revision,
}
pub struct InitializationReservationService<'a, V, E> {
    pub journal: &'a InitializationJournal<V, E>,
    pub authorization: &'a dyn AuthorizationPort,
    pub identities: &'a dyn IdentitySourcePort,
    /// Exact trusted template selection and current host descriptor. These
    /// references alone confer neither byte availability nor root authority.
    pub template: &'a c::ArtifactRef,
    pub host_authority: &'a c::ArtifactRef,
}
fn live(call: &CallContext) -> Result<(), InitializationReservationFailure> {
    if call
        .deadline
        .is_some_and(|deadline| deadline <= std::time::Instant::now())
    {
        Err(InitializationReservationFailure::Deadline)
    } else {
        Ok(())
    }
}
fn reference(value: &c::ArtifactRef) -> Result<w::ArtifactRef, InitializationReservationFailure> {
    if value.kind.as_str().len() > 4096 || value.digest.domain().as_str().len() > 4096 {
        return Err(InitializationReservationFailure::InvalidInput);
    }
    let wire = crate::bridge::artifact(value);
    if w::raw_core::artifact(&wire).map_err(|_| InitializationReservationFailure::InvalidInput)?
        != *value
    {
        return Err(InitializationReservationFailure::InvalidInput);
    }
    Ok(wire)
}
impl<V: CatalogView + Send, E: StoreDiagnostics> InitializationReservationService<'_, V, E> {
    async fn authorize(
        &self,
        request: &ProjectInitReservation,
    ) -> Result<(), InitializationReservationFailure> {
        use InitializationReservationFailure as F;
        live(&request.call)?;
        let scope = self.journal.scope().clone();
        let actions = vec![
            AuthorizationAction::Read,
            AuthorizationAction::Management {
                operation: ManagementAction::CreateProject,
            },
        ];
        match self
            .authorization
            .revalidate(AuthorizationRecheck {
                ctx: &request.call,
                handle: &request.auth,
                scope: scope.clone(),
                actions: actions.clone(),
            })
            .await
            .map_err(F::Port)?
        {
            AuthorizationDecision::Denied { snapshot, verdict } => {
                return Err(F::AuthorizationDenied {
                    snapshot,
                    verdict: Box::new(verdict),
                });
            }
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } => {
                if snapshot.scope != scope
                    || snapshot.actions != actions
                    || snapshot.actor != request.actor
                    || verdict.scope != scope
                    || verdict.actions != actions
                {
                    return Err(F::InvalidAuthorization { snapshot, verdict });
                }
            }
        }
        live(&request.call)
    }
    pub async fn reserve(
        &self,
        request: ProjectInitReservation,
    ) -> Result<InitializationReservationOutcome, InitializationReservationFailure> {
        self.select(request, None).await
    }
    pub async fn replace(
        &self,
        request: ProjectInitReservation,
        expected: InitializationReplacement,
    ) -> Result<InitializationReservationOutcome, InitializationReservationFailure> {
        self.select(request, Some(expected)).await
    }
    async fn select(
        &self,
        request: ProjectInitReservation,
        expected: Option<InitializationReplacement>,
    ) -> Result<InitializationReservationOutcome, InitializationReservationFailure> {
        use InitializationReservationFailure as F;
        live(&request.call)?;
        let template = reference(self.template)?;
        let host_authority = reference(self.host_authority)?;
        if request.source_root.as_str() != self.journal.source_root.0
            || request.template_profile != *self.template
            || request.intent_digest.domain().as_str() != rules::INTENT_DOMAIN
        {
            return Err(F::InvalidInput);
        }
        let requested = request
            .requested_project_id
            .as_ref()
            .map(|id| w::OpaqueId(id.as_str().into()));
        let name = request.name.as_ref().map(|name| name.as_str());
        let intent = rules::intent(
            self.journal.runtime.catalog.scope(),
            &self.journal.source_root,
            &w::OpaqueId(request.request_id.as_str().into()),
            requested.as_ref(),
            name,
            &template,
        )
        .map_err(|_| F::InvalidInput)?;
        if crate::bridge::digest(&request.intent_digest) != intent.digest {
            return Err(F::InvalidInput);
        }
        self.authorize(&request).await?;
        let observed = self.journal.observe(&request.call).map_err(F::Port)?;
        live(&request.call)?;
        let mut replacement_of = None;
        match observed {
            InitializationReservationObservation::Reserved { original, revision } => {
                let mut desired = original.clone();
                desired.request_id = w::OpaqueId(request.request_id.as_str().into());
                desired.intent_digest = intent.digest.clone();
                desired.source_root = self.journal.source_root.clone();
                desired.template_profile = template.clone();
                desired.requested_project_id = requested.clone();
                desired.name = name.map(str::to_owned);
                if let Some(expected) = &expected {
                    if request.request_id == expected.request_id {
                        return Err(F::InvalidInput);
                    }
                    if original.request_id.0 == expected.request_id.as_str()
                        && revision == expected.revision
                    {
                        let files = self.journal.observe_files(&request.call).map_err(F::Port)?;
                        if !matches!(
                            files,
                            InitializationFileRecipeObservation::NotRecorded { .. }
                        ) {
                            return Err(F::ReplacementNotAvailable {
                                original: Box::new(files),
                            });
                        }
                        replacement_of = Some((original, revision));
                    } else {
                        return Ok(self.journal.original(
                            InitializationReservationObservation::Reserved { original, revision },
                            &desired,
                        ));
                    }
                } else {
                    return Ok(self.journal.original(
                        InitializationReservationObservation::Reserved { original, revision },
                        &desired,
                    ));
                }
            }
            InitializationReservationObservation::NotRecorded if expected.is_none() => {}
            InitializationReservationObservation::NotRecorded => return Err(F::InvalidInput),
            original => return Ok(InitializationReservationOutcome::Original(original)),
        }
        if replacement_of.is_some() {
            use super::supersession::InitializationRequestObservation as H;
            match self
                .journal
                .find_request(&request.request_id, &request.call)
                .map_err(F::Port)?
            {
                H::Recorded { original, revision } => {
                    return Ok(InitializationReservationOutcome::Conflict { original, revision });
                }
                H::NotRecorded => {}
                H::Unresolved { original } => {
                    return Ok(InitializationReservationOutcome::Original(original));
                }
            }
        }
        let project_id = if let Some(id) = &request.requested_project_id {
            id.clone()
        } else {
            let original = self
                .identities
                .allocate(&request.call, IdentityPurpose::Project)
                .map_err(F::Port)?;
            let AllocatedIdentity::Project(id) = original else {
                return Err(F::InvalidIdentity {
                    purpose: IdentityPurpose::Project,
                    original,
                });
            };
            id
        };
        live(&request.call)?;
        let original = self
            .identities
            .allocate(&request.call, IdentityPurpose::Operation)
            .map_err(F::Port)?;
        let AllocatedIdentity::Operation(operation_id) = original else {
            return Err(F::InvalidIdentity {
                purpose: IdentityPurpose::Operation,
                original,
            });
        };
        // A fresh proposal is not authority. A concurrent native selection wins
        // and is returned unchanged by the journal; do not allocate again.
        self.authorize(&request).await?;
        let proposed = ProjectInitializationReservation {
            request_id: w::OpaqueId(request.request_id.as_str().into()),
            intent_digest: intent.digest,
            operation_id: w::OpaqueId(operation_id.as_str().into()),
            project_id: w::OpaqueId(project_id.as_str().into()),
            source_root: self.journal.source_root.clone(),
            host_authority,
            template_profile: template,
            requested_project_id: requested,
            name: name.map(str::to_owned),
        };
        if let Some((previous, revision)) = replacement_of {
            self.journal
                .supersede(*previous, revision, proposed, &request.call)
                .map_err(F::Port)
        } else {
            self.journal
                .reserve(proposed, &request.call)
                .map_err(F::Port)
        }
    }
}

/// Restore fixed scalar fields only. This raw carrier grants no initialization
/// authority; file materialization independently checks the actual journal.
pub fn restore_mapping(
    original: &ProjectInitializationReservation,
    revision: &c::Revision,
) -> Result<InitMapping, w::codec::CodecFailure> {
    rules::validate(original).map_err(w::codec::CodecFailure::from)?;
    Ok(InitMapping {
        request_id: w::raw_core::identity(&original.request_id)?,
        intent_digest: w::raw_core::digest(&original.intent_digest, rules::INTENT_DOMAIN)?,
        operation_id: w::raw_core::identity(&original.operation_id)?,
        project_id: w::raw_core::identity(&original.project_id)?,
        source_root: w::raw_core::identity(&original.source_root)?,
        host_authority: w::raw_core::artifact(&original.host_authority)?,
        template_profile: w::raw_core::artifact(&original.template_profile)?,
        revision: revision.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> c::ArtifactRef {
        w::raw_core::artifact(&w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: w::codec::sha256(b"profile"),
            byte_length: w::UInt64Decimal("7".into()),
        })
        .unwrap()
    }
    #[test]
    fn metadata_projection_refuses_implicit_domain_retagging_and_unbounded_names() {
        let actual = profile();
        assert!(reference(&actual).is_ok());
        let mut wrong = actual.clone();
        wrong.digest = StandardScalars
            .digest(
                StandardScalars
                    .name("unrelated/native/meaning/1".into())
                    .unwrap(),
                c::DigestAlgorithm::Sha256,
                *actual.digest.bytes(),
            )
            .unwrap();
        assert!(matches!(
            reference(&wrong),
            Err(InitializationReservationFailure::InvalidInput)
        ));
        let mut huge = actual;
        huge.kind = StandardScalars.name("x".repeat(4097)).unwrap();
        assert!(matches!(
            reference(&huge),
            Err(InitializationReservationFailure::InvalidInput)
        ));
    }
}
