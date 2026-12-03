//! Real pending lock protection before source effects. Neither a serialized pin
//! nor an old publication receipt can manufacture this locally owned result.
use super::*;
use super::{
    assets::InitialAssetBatch, project::PreparedLocalProject,
    reservation::ReservedLocalInitialization,
};
use migra_app::{
    foundation::MutationOutcome,
    storage::{
        ArtifactReadRequest, ArtifactStorePort, PinAcquireRequest, ReadRange, RuntimePinPort,
    },
};
use migra_contracts::{
    self as w,
    storage::{PinOwner, PinRecord, PinState, ResourceSubject},
};
use migra_store::diagnostics::StoreDiagnostics;

pub enum InitialLockFailure {
    Host(InitializationHostFailure),
    SelectionMismatch,
    Port(PortError),
    Scalar(codec::CodecFailure),
    PinNotLive {
        original: Option<Box<PinRecord>>,
    },
    BodyMismatch,
    Deadline,
    BudgetExceeded,
    CloseAfterFailure {
        original: Box<Self>,
        close: PortError,
    },
}
pub struct InitialLockProtection {
    pub(super) id: migra_core::PinId,
    pub(super) acquisition: OperationId,
    pub(super) owner: PinOwner,
    pub(super) subject: ResourceSubject,
    pub(super) source_root: migra_core::SourceRootId,
}
pub struct InitialLockProtectionReport {
    pub original: MutationOutcome<PinRecord>,
    pub protection: Option<InitialLockProtection>,
    pub failure: Option<InitialLockFailure>,
}
pub(super) fn live(record: &PinRecord, protection: &InitialLockProtection) -> bool {
    record.id.0 == protection.id.as_str()
        && record.owner == protection.owner
        && record.subject == protection.subject
        && match &record.state {
            PinState::Pending { operation_id } => operation_id.0 == protection.acquisition.as_str(),
            PinState::Active { .. } | PinState::Held { .. } => true,
            PinState::Released { .. } => false,
        }
}
pub(super) async fn verify_body(
    artifacts: &dyn ArtifactStorePort,
    call: &CallContext,
    reference: &w::ArtifactRef,
    expected: &[u8],
) -> Result<(), InitialLockFailure> {
    use InitialLockFailure as F;
    let mut reader = artifacts
        .open_artifact(ArtifactReadRequest {
            artifact: raw_core::artifact(reference).map_err(F::Scalar)?,
            ctx: call.clone(),
        })
        .await
        .map_err(F::Port)?;
    let original = async {
        let mut offset = 0usize;
        while offset < expected.len() {
            if call
                .deadline
                .is_some_and(|deadline| deadline <= std::time::Instant::now())
            {
                return Err(F::Deadline);
            }
            let max = (expected.len() - offset).min(65_536);
            let part = reader
                .read(ReadRange {
                    offset: offset as u64,
                    max_bytes: max as u64,
                })
                .await
                .map_err(F::Port)?;
            if call
                .deadline
                .is_some_and(|deadline| deadline <= std::time::Instant::now())
            {
                return Err(F::Deadline);
            }
            if part.offset != offset as u64
                || part.bytes.is_empty()
                || part.bytes.len() > max
                || part.end != (offset + part.bytes.len() == expected.len())
                || part.bytes.as_slice() != &expected[offset..offset + part.bytes.len()]
            {
                return Err(F::BodyMismatch);
            }
            offset += part.bytes.len();
        }
        Ok(())
    }
    .await;
    match (original, reader.close().await) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(original), Ok(())) => Err(original),
        (Ok(()), Err(close)) => Err(F::Port(close)),
        (Err(original), Err(close)) => Err(F::CloseAfterFailure {
            original: Box::new(original),
            close,
        }),
    }
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn protect_initial_lock<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        project: &PreparedLocalProject,
        batch: &InitialAssetBatch,
        artifacts: &dyn ArtifactStorePort,
    ) -> Result<InitialLockProtectionReport, InitialLockFailure> {
        use InitialLockFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        if project.mapping().source_root != *self.roots.source_id()
            || reserved.journal().scope() != &scope(&self.roots)
            || w::semantic_json::artifact_ref(project.source().lock_artifact())
                .map_err(|_| F::SelectionMismatch)?
                != *batch.lock()
        {
            return Err(F::SelectionMismatch);
        }
        let body = project
            .source()
            .files()
            .iter()
            .find(|file| {
                file.path
                    .segments
                    .iter()
                    .map(String::as_str)
                    .eq(["migra.lock.json"])
            })
            .ok_or(F::SelectionMismatch)?;
        let read_budget = context
            .call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "store.read_bytes")
            .map_or(0, |(_, limit)| *limit);
        if body.bytes.len() as u64 > read_budget {
            return Err(F::BudgetExceeded);
        }
        let operation = codec::canonical_json("migra/init-lock-protection/1/jcs-rfc8785-v1",
            &serde_json::json!({"operation_id":project.mapping().operation_id.as_str(),"lock":batch.lock()}))
            .map_err(|_|F::SelectionMismatch)?;
        let acquisition =
            raw_core::identity(&OpaqueId(format!("init-lock:{}", &operation.digest.0[7..])))
                .map_err(F::Scalar)?;
        let id = raw_core::identity(&OpaqueId(format!(
            "init-lock-pin:{}",
            &operation.digest.0[7..]
        )))
        .map_err(F::Scalar)?;
        let protection = InitialLockProtection {
            id,
            acquisition: acquisition.clone(),
            owner: PinOwner::ProjectLock {
                project_id: OpaqueId(project.mapping().project_id.as_str().into()),
                worktree_id: OpaqueId(self.roots.worktree_id().as_str().into()),
                lock_digest: batch.lock().digest.clone(),
            },
            subject: ResourceSubject::Artifact {
                artifact: batch.lock().clone(),
            },
            source_root: self.roots.source_id().clone(),
        };
        let pins = reserved.coordinator().pin_port();
        let original = pins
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
            return Ok(InitialLockProtectionReport {
                original,
                protection: None,
                failure: None,
            });
        }
        let checked = async {
            self.check_initial_lock(reserved, &protection).await?;
            verify_body(artifacts, &context.call, batch.lock(), &body.bytes).await
        }
        .await;
        Ok(match checked {
            Ok(()) => InitialLockProtectionReport {
                original,
                protection: Some(protection),
                failure: None,
            },
            Err(failure) => InitialLockProtectionReport {
                original,
                protection: None,
                failure: Some(failure),
            },
        })
    }
    pub(super) async fn check_initial_lock<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        protection: &InitialLockProtection,
    ) -> Result<(), InitialLockFailure> {
        use InitialLockFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        if protection.source_root != *self.roots.source_id()
            || reserved.journal().scope() != &scope(&self.roots)
        {
            return Err(F::SelectionMismatch);
        }
        let original = reserved
            .coordinator()
            .pin_port()
            .read(protection.id.clone(), context.call)
            .await
            .map_err(F::Port)?;
        if original
            .as_ref()
            .is_some_and(|value| live(value, protection))
        {
            Ok(())
        } else {
            Err(F::PinNotLive {
                original: original.map(Box::new),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{ScalarSemantics, StandardScalars};
    #[test]
    fn protection_requires_exact_owner_subject_and_current_nonreleased_state() {
        let protection = InitialLockProtection {
            id: StandardScalars.identity("original-pin".into()).unwrap(),
            acquisition: StandardScalars
                .identity("original-acquisition".into())
                .unwrap(),
            owner: PinOwner::ProjectLock {
                project_id: OpaqueId("project".into()),
                worktree_id: OpaqueId("worktree".into()),
                lock_digest: w::codec::sha256(b"lock"),
            },
            subject: ResourceSubject::Artifact {
                artifact: w::ArtifactRef {
                    kind: "migra.lock".into(),
                    format_revision: 1,
                    digest: w::codec::sha256(b"lock"),
                    byte_length: w::UInt64Decimal("4".into()),
                },
            },
            source_root: StandardScalars
                .identity("registered-source".into())
                .unwrap(),
        };
        let original = PinRecord {
            id: OpaqueId("original-pin".into()),
            subject: protection.subject.clone(),
            owner: protection.owner.clone(),
            state: PinState::Pending {
                operation_id: OpaqueId("original-acquisition".into()),
            },
            revision: w::Revision("native-current".into()),
            transition_operation_id: OpaqueId("original-acquisition".into()),
            evidence_refs: vec![],
        };
        assert!(live(&original, &protection));
        let mut next = original.clone();
        next.state = PinState::Pending {
            operation_id: OpaqueId("another-acquisition".into()),
        };
        assert!(!live(&next, &protection));
        let mut next = original.clone();
        next.state = PinState::Released {
            release_evidence: vec![],
        };
        assert!(!live(&next, &protection));
        let mut next = original.clone();
        next.owner = PinOwner::Publication {
            operation_id: OpaqueId("original-acquisition".into()),
        };
        assert!(!live(&next, &protection));
        let mut next = original;
        next.subject = ResourceSubject::Blob {
            blob: w::BlobRef {
                digest: w::codec::sha256(b"lock"),
                byte_length: w::UInt64Decimal("4".into()),
            },
        };
        assert!(!live(&next, &protection));
    }
}
