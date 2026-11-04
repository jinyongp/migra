//! Current receipt-byte protection followed by the actual atomic runtime
//! adoption. A cached publication DTO cannot grant a protected project write.
use super::*;
use super::{
    protection::{InitialLockFailure, InitialLockProtection, live, verify_body},
    receipt::InitialReceiptPublication,
    reservation::ReservedLocalInitialization,
};
use migra_app::{
    foundation::MutationOutcome,
    storage::{ArtifactStorePort, PinAcquireRequest, RuntimePinPort},
};
use migra_contracts::{
    commands::ArtifactDocument,
    storage::{PinOwner, PinRecord, ResourceSubject},
};
use migra_store::{
    diagnostics::StoreDiagnostics,
    initialization::{
        adoption::{InitialAdoptionFailure, InitialAdoptionOutcome},
        result::InitialResultBinding,
    },
};

pub struct InitialReceiptProtection {
    pub(super) inner: InitialLockProtection,
}
pub struct InitialReceiptProtectionReport {
    pub original: MutationOutcome<PinRecord>,
    pub protection: Option<InitialReceiptProtection>,
    pub failure: Option<InitialLockFailure>,
}
pub enum InitialReceiptAdoptionFailure {
    Protection(InitialLockFailure),
    Adoption(InitialAdoptionFailure),
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn protect_initial_receipt<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        lock: &InitialLockProtection,
        binding: &InitialResultBinding,
        published: &InitialReceiptPublication,
        artifacts: &dyn ArtifactStorePort,
    ) -> Result<InitialReceiptProtectionReport, InitialLockFailure> {
        use InitialLockFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        let frozen = binding.selected().ok_or(F::SelectionMismatch)?;
        let ArtifactDocument::ProjectCreation(receipt) = frozen.document() else {
            return Err(F::SelectionMismatch);
        };
        if !published.is_confirmed()
            || receipt.reservation.source_root.0 != self.roots.source_id().as_str()
            || published.artifact != *frozen.artifact()
            || lock.subject
                != (ResourceSubject::Artifact {
                    artifact: receipt.lock.clone(),
                })
            || lock.owner
                != (PinOwner::ProjectLock {
                    project_id: receipt.reservation.project_id.clone(),
                    worktree_id: OpaqueId(self.roots.worktree_id().as_str().into()),
                    lock_digest: receipt.lock.digest.clone(),
                })
            || lock.source_root != *self.roots.source_id()
            || reserved.journal().scope() != &scope(&self.roots)
        {
            return Err(F::SelectionMismatch);
        }
        let read_budget = context
            .call
            .budget
            .limits
            .iter()
            .find(|(key, _)| key.as_str() == "store.read_bytes")
            .map_or(0, |(_, value)| *value);
        if frozen.bytes().len() as u64 > read_budget {
            return Err(F::BudgetExceeded);
        }
        self.check_initial_lock(reserved, lock).await?;
        let operation=codec::canonical_json("migra/init-receipt-protection/1/jcs-rfc8785-v1",
            &serde_json::json!({"operation_id":receipt.reservation.operation_id,"receipt":frozen.artifact()}))
            .map_err(|_|F::SelectionMismatch)?;
        let acquisition = raw_core::identity(&OpaqueId(format!(
            "init-receipt:{}",
            &operation.digest.0[7..]
        )))
        .map_err(F::Scalar)?;
        let protection = InitialLockProtection {
            id: raw_core::identity(&OpaqueId(format!(
                "init-receipt-pin:{}",
                &operation.digest.0[7..]
            )))
            .map_err(F::Scalar)?,
            acquisition: acquisition.clone(),
            owner: lock.owner.clone(),
            subject: ResourceSubject::Artifact {
                artifact: frozen.artifact().clone(),
            },
            source_root: self.roots.source_id().clone(),
        };
        let original = reserved
            .coordinator()
            .pin_port()
            .acquire(PinAcquireRequest {
                operation_id: acquisition,
                pin_id: protection.id.clone(),
                subject: protection.subject.clone(),
                owner: protection.owner.clone(),
                expected: migra_core::ExpectedRevision::Absent,
                evidence_refs: vec![],
                ctx: context.call.clone(),
            })
            .await;
        let confirmed = matches!(&original,MutationOutcome::Committed {value,..}|MutationOutcome::Unchanged {value,..} if live(value,&protection));
        if !confirmed {
            return Ok(InitialReceiptProtectionReport {
                original,
                protection: None,
                failure: None,
            });
        }
        let checked = async {
            self.check_initial_lock(reserved, &protection).await?;
            verify_body(artifacts, &context.call, frozen.artifact(), frozen.bytes()).await
        }
        .await;
        Ok(match checked {
            Ok(()) => InitialReceiptProtectionReport {
                original,
                protection: Some(InitialReceiptProtection { inner: protection }),
                failure: None,
            },
            Err(failure) => InitialReceiptProtectionReport {
                original,
                protection: None,
                failure: Some(failure),
            },
        })
    }
    pub async fn adopt_initial<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        lock: &InitialLockProtection,
        receipt: &InitialReceiptProtection,
    ) -> Result<InitialAdoptionOutcome, InitialReceiptAdoptionFailure> {
        use InitialReceiptAdoptionFailure as F;
        self.check_initial_lock(reserved, lock)
            .await
            .map_err(F::Protection)?;
        self.check_initial_lock(reserved, &receipt.inner)
            .await
            .map_err(F::Protection)?;
        if lock.owner != receipt.inner.owner {
            return Err(F::Protection(InitialLockFailure::SelectionMismatch));
        }
        let ResourceSubject::Artifact { artifact } = &receipt.inner.subject else {
            return Err(F::Protection(InitialLockFailure::SelectionMismatch));
        };
        let artifact = raw_core::artifact(artifact)
            .map_err(|cause| F::Protection(InitialLockFailure::Scalar(cause)))?;
        let context = self
            .authorize()
            .await
            .map_err(|cause| F::Protection(InitialLockFailure::Host(cause)))?;
        reserved
            .journal()
            .adopt_result(
                &context,
                &self.authorization,
                &artifact,
                lock.id.clone(),
                receipt.inner.id.clone(),
                self.roots.worktree_id(),
            )
            .await
            .map_err(F::Adoption)
    }
}
