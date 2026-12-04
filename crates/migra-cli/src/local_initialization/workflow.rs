//! One initialization journey over the native owners. A stopped journey retains
//! every submitted outcome; it never compensates, retries or reports admission.
use super::{
    adoption::*, assets::*, completion::*, project::*, protection::*, receipt::*, references::*,
    reservation::*, *,
};
use migra_app::{foundation::MutationOutcome, management::IdentitySourcePort};
use migra_authoring::initialization::{BuiltinProjectTemplate, InitialProjectFailure};
use migra_store::{
    admission::ArtifactAdmission,
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationReservationObservation, InitializationReservationOutcome,
        adoption::InitialAdoptionOutcome,
        completion::{InitialCompletionObservation, InitialCompletionOutcome, restore_project},
        result::InitialResultBinding,
    },
};

/// Owned evidence of progress, also returned on failure. Presence alone does
/// not imply success: the original typed outcomes remain authoritative.
pub struct InitializationProgress<E> {
    pub reservation: Option<ReservedLocalInitialization<E>>,
    pub prepared: Option<PreparedLocalProject>,
    pub assets: Option<InitialAssetBatch>,
    pub publication: Option<InitialAssetReport>,
    pub lock: Option<InitialLockProtectionReport>,
    pub sources: Option<LocalSourceMaterialization>,
    pub receipt: Option<InitialResultBinding>,
    pub receipt_publication: Option<InitialReceiptPublication>,
    pub receipt_protection: Option<InitialReceiptProtectionReport>,
    pub adoption: Option<InitialAdoptionOutcome>,
    pub references: Option<InitialReferenceReport<E>>,
    pub completion: Option<InitialCompletionOutcome>,
    pub observed: Option<InitialCompletionObservation>,
}
impl<E> Default for InitializationProgress<E> {
    fn default() -> Self {
        Self {
            reservation: None,
            prepared: None,
            assets: None,
            publication: None,
            lock: None,
            sources: None,
            receipt: None,
            receipt_publication: None,
            receipt_protection: None,
            adoption: None,
            references: None,
            completion: None,
            observed: None,
        }
    }
}
pub enum InitializationStop {
    Template(InitialProjectFailure),
    Reservation(LocalReservationFailure),
    ReservationUnconfirmed,
    Project(LocalProjectFailure),
    Host(InitializationHostFailure),
    Assets(InitialAssetFailure),
    ArtifactStore(InitialArtifactStoreFailure),
    PublicationUnconfirmed,
    Protection(InitialLockFailure),
    ProtectionUnconfirmed,
    Sources(Box<LocalSourceStopped>),
    SourcesUnconfirmed,
    Receipt(InitialReceiptFailure),
    ReceiptUnconfirmed,
    Adoption(InitialReceiptAdoptionFailure),
    AdoptionUnconfirmed,
    References(Box<InitialReferenceStopped>),
    ReferencesUnconfirmed,
    Completion(InitialFinishFailure),
    CompletionUnconfirmed,
    Restore(codec::CodecFailure),
}
pub struct InitializationStopped<E> {
    pub progress: InitializationProgress<E>,
    pub cause: InitializationStop,
}
pub struct InitializationCompleted<E> {
    pub project: migra_app::management::InitializedProject,
    pub progress: InitializationProgress<E>,
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    /// The caller already owns the admitted source/state host. Diagnostic and
    /// artifact publishers must be the real contextual publishers, not stubs.
    pub async fn initialize<E, A>(
        &self,
        intent: LocalProjectIntent,
        store_alias: &str,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
        admission: A,
    ) -> Result<InitializationCompleted<E>, Box<InitializationStopped<E>>>
    where
        E: StoreDiagnostics + 'static,
        A: ArtifactAdmission + 'static,
    {
        self.initialize_selected(
            intent,
            None,
            store_alias,
            diagnostics,
            identities,
            admission,
        )
        .await
    }
    pub async fn initialize_replacing<E, A>(
        &self,
        intent: LocalProjectIntent,
        expected: migra_store::initialization::reservation::InitializationReplacement,
        store_alias: &str,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
        admission: A,
    ) -> Result<InitializationCompleted<E>, Box<InitializationStopped<E>>>
    where
        E: StoreDiagnostics + 'static,
        A: ArtifactAdmission + 'static,
    {
        self.initialize_selected(
            intent,
            Some(expected),
            store_alias,
            diagnostics,
            identities,
            admission,
        )
        .await
    }
    async fn initialize_selected<E, A>(
        &self,
        intent: LocalProjectIntent,
        expected: Option<migra_store::initialization::reservation::InitializationReplacement>,
        store_alias: &str,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
        admission: A,
    ) -> Result<InitializationCompleted<E>, Box<InitializationStopped<E>>>
    where
        E: StoreDiagnostics + 'static,
        A: ArtifactAdmission + 'static,
    {
        let mut progress = InitializationProgress::default();
        let result = self
            .initialize_steps(
                (intent, expected),
                store_alias,
                diagnostics,
                identities,
                admission,
                &mut progress,
            )
            .await;
        match result {
            Ok(project) => Ok(InitializationCompleted { project, progress }),
            Err(cause) => Err(Box::new(InitializationStopped { progress, cause })),
        }
    }
    async fn initialize_steps<E, A>(
        &self,
        (intent, expected): (
            LocalProjectIntent,
            Option<migra_store::initialization::reservation::InitializationReplacement>,
        ),
        store_alias: &str,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
        admission: A,
        progress: &mut InitializationProgress<E>,
    ) -> Result<migra_app::management::InitializedProject, InitializationStop>
    where
        E: StoreDiagnostics + 'static,
        A: ArtifactAdmission + 'static,
    {
        use InitializationStop as F;
        let template = BuiltinProjectTemplate::new().map_err(F::Template)?;
        progress.reservation = Some(
            match expected {
                Some(expected) => {
                    self.replace_reservation(
                        intent,
                        expected,
                        &template,
                        diagnostics.clone(),
                        identities,
                    )
                    .await
                }
                None => {
                    self.reserve(intent, &template, diagnostics.clone(), identities)
                        .await
                }
            }
            .map_err(F::Reservation)?,
        );
        let reserved = progress.reservation.as_ref().expect("assigned reservation");
        if !matches!(
            reserved.original(),
            InitializationReservationOutcome::Original(
                InitializationReservationObservation::Reserved { .. }
            ) | InitializationReservationOutcome::Submitted(
                MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. }
            )
        ) {
            return Err(F::ReservationUnconfirmed);
        }
        // Cold completion lookup precedes catalog/source owners and publication.
        progress.observed = Some(self.lookup_initial(reserved).await.map_err(F::Completion)?);
        if let Some(InitialCompletionObservation::Completed { receipt, .. }) = &progress.observed {
            return restore_project(receipt).map_err(F::Restore);
        }
        // An unknown completion is not permission to continue writing.
        if !matches!(
            &progress.observed,
            Some(InitialCompletionObservation::NotRecorded { .. }
                | InitialCompletionObservation::ResultUnconfirmed(
                    migra_store::initialization::result::InitialResultObservation::NotRecorded { .. }
                ))
        ) {
            return Err(F::CompletionUnconfirmed);
        }
        progress.prepared = Some(
            self.prepare_project(reserved, &template, store_alias)
                .await
                .map_err(F::Project)?,
        );
        let objects = self.object_bytes(diagnostics).await.map_err(F::Host)?;
        let prepared = progress.prepared.as_ref().expect("assigned project");
        progress.assets = Some(
            self.prepare_assets(reserved, prepared, &template)
                .await
                .map_err(F::Assets)?,
        );
        let assets = progress.assets.as_ref().expect("assigned assets");
        let artifacts = self
            .artifact_store(reserved, objects.clone(), admission)
            .map_err(F::ArtifactStore)?;
        progress.publication = Some(self.publish_assets(assets, artifacts.as_ref()).await);
        if progress
            .publication
            .as_ref()
            .is_some_and(|value| value.stop.is_some())
        {
            return Err(F::PublicationUnconfirmed);
        }
        progress.lock = Some(
            self.protect_initial_lock(reserved, prepared, assets, artifacts.as_ref())
                .await
                .map_err(F::Protection)?,
        );
        let lock_report = progress.lock.as_ref().expect("assigned lock report");
        if lock_report.failure.is_some() {
            return Err(F::ProtectionUnconfirmed);
        }
        let lock = lock_report
            .protection
            .as_ref()
            .ok_or(F::ProtectionUnconfirmed)?;
        progress.sources = Some(
            self.materialize_sources(
                reserved,
                progress.prepared.take().expect("owned prepared project"),
                lock,
                objects,
            )
            .await
            .map_err(F::Sources)?,
        );
        let sources = progress.sources.as_ref().expect("assigned sources");
        if sources.original.stop.is_some() {
            return Err(F::SourcesUnconfirmed);
        }
        progress.receipt = Some(
            self.prepare_receipt(reserved, sources, assets)
                .await
                .map_err(F::Receipt)?,
        );
        let receipt = progress.receipt.as_ref().expect("assigned receipt");
        if receipt.selected().is_none() {
            return Err(F::ReceiptUnconfirmed);
        }
        progress.receipt_publication = Some(
            self.publish_receipt(receipt, assets, artifacts.as_ref())
                .await
                .map_err(F::Receipt)?,
        );
        let published = progress
            .receipt_publication
            .as_ref()
            .expect("assigned receipt publication");
        if !published.is_confirmed() {
            return Err(F::ReceiptUnconfirmed);
        }
        progress.receipt_protection = Some(
            self.protect_initial_receipt(reserved, lock, receipt, published, artifacts.as_ref())
                .await
                .map_err(F::Protection)?,
        );
        let protection = progress
            .receipt_protection
            .as_ref()
            .expect("assigned receipt protection");
        if protection.failure.is_some() {
            return Err(F::ProtectionUnconfirmed);
        }
        let protected = protection
            .protection
            .as_ref()
            .ok_or(F::ProtectionUnconfirmed)?;
        progress.adoption = Some(
            self.adopt_initial(reserved, lock, protected)
                .await
                .map_err(F::Adoption)?,
        );
        let adoption = progress.adoption.as_ref().expect("assigned adoption");
        if adoption.selected().is_none() {
            return Err(F::AdoptionUnconfirmed);
        }
        progress.references = Some(
            self.commit_initial_references(
                reserved,
                progress.sources.take().expect("owned source publication"),
                assets,
                receipt,
                adoption,
                (lock, protected),
            )
            .await
            .map_err(F::References)?,
        );
        let references = progress
            .references
            .as_ref()
            .expect("assigned reference result");
        if references.failure.is_some()
            || !matches!(
                references.original,
                Some(MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. })
            )
        {
            return Err(F::ReferencesUnconfirmed);
        }
        progress.completion = Some(
            self.complete_initial(reserved, references)
                .await
                .map_err(F::Completion)?,
        );
        if !progress
            .completion
            .as_ref()
            .is_some_and(InitialCompletionOutcome::is_confirmed)
        {
            return Err(F::CompletionUnconfirmed);
        }
        progress.observed = Some(self.lookup_initial(reserved).await.map_err(F::Completion)?);
        match &progress.observed {
            Some(InitialCompletionObservation::Completed { receipt, .. }) => {
                restore_project(receipt).map_err(F::Restore)
            }
            _ => Err(F::CompletionUnconfirmed),
        }
    }
}
