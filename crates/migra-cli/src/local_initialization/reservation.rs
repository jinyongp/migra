//! CLI composition of current native authorization, complete init intent,
//! authoritative original lookup and host identity allocation.
use super::*;
use migra_app::management::{ExpectedAbsent, IdentitySourcePort, ProjectInitReservation};
use migra_authoring::initialization::BuiltinProjectTemplate;
use migra_contracts::{initialization_journal, semantic_json, storage::CatalogError};
use migra_core::{Name, ProjectId, RequestId};
use migra_store::{
    coordinator::StoreCoordinator,
    diagnostics::StoreDiagnostics,
    initialization::{
        InitializationJournal, InitializationReservationOutcome,
        reservation::{
            InitializationReplacement, InitializationReservationFailure,
            InitializationReservationService,
        },
    },
    native_catalog::{NativeInitializationJournal, NativeStoreCoordinator},
};

pub struct LocalProjectIntent {
    pub request_id: RequestId,
    pub requested_project_id: Option<ProjectId>,
    pub name: Option<Name>,
}
pub enum LocalReservationFailure {
    Host(InitializationHostFailure),
    Catalog(CatalogError),
    Boundary(codec::JsonBoundaryError),
    Scalar(codec::CodecFailure),
    Semantic(semantic_json::SemanticBridgeError),
    Reservation(InitializationReservationFailure),
}
pub struct ReservedLocalInitialization<E> {
    coordinator: Arc<NativeStoreCoordinator<E>>,
    journal: NativeInitializationJournal<E>,
    original: InitializationReservationOutcome,
}
impl<E> ReservedLocalInitialization<E> {
    pub fn coordinator(&self) -> &Arc<NativeStoreCoordinator<E>> {
        &self.coordinator
    }
    pub fn journal(&self) -> &NativeInitializationJournal<E> {
        &self.journal
    }
    pub fn original(&self) -> &InitializationReservationOutcome {
        &self.original
    }
    pub fn into_parts(
        self,
    ) -> (
        NativeInitializationJournal<E>,
        InitializationReservationOutcome,
    ) {
        (self.journal, self.original)
    }
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    /// Current read authority over the registered native source/runtime. This
    /// does not reserve a request or issue a project-creation permit.
    pub async fn history<E: StoreDiagnostics>(
        &self,
        diagnostics: Arc<E>,
    ) -> Result<NativeInitializationJournal<E>, InitializationHostFailure> {
        let source = OpaqueId(self.roots.source_id().as_str().into());
        self.history_of(source, diagnostics).await
    }
    /// [`Self::history`] of another folder in the same Migra home, which can be
    /// gone by now.
    pub async fn history_of<E: StoreDiagnostics>(
        &self,
        source: OpaqueId,
        diagnostics: Arc<E>,
    ) -> Result<NativeInitializationJournal<E>, InitializationHostFailure> {
        let context = self.authorize().await?;
        let coordinator = Arc::new(StoreCoordinator::new(
            self.runtime.session().clone(),
            diagnostics,
            context.actor.policy,
        ));
        InitializationJournal::new(coordinator, source).map_err(|error| InitializationHostFailure {
            original: InitializationHostCause::Catalog(Box::new(NativeCatalogOutcome::Rejected {
                error,
            })),
            state_creation_attempted: !self.read_only,
        })
    }
    /// No new project/operation identity is allocated in this composition. The
    /// actual reservation service observes the native original before asking
    /// the supplied trusted host identity provider to allocate anything.
    pub async fn reserve<E: StoreDiagnostics>(
        &self,
        intent: LocalProjectIntent,
        template: &BuiltinProjectTemplate,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
    ) -> Result<ReservedLocalInitialization<E>, LocalReservationFailure> {
        self.select_reservation(intent, None, template, diagnostics, identities)
            .await
    }
    pub async fn replace_reservation<E: StoreDiagnostics>(
        &self,
        intent: LocalProjectIntent,
        expected: InitializationReplacement,
        template: &BuiltinProjectTemplate,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
    ) -> Result<ReservedLocalInitialization<E>, LocalReservationFailure> {
        self.select_reservation(intent, Some(expected), template, diagnostics, identities)
            .await
    }
    async fn select_reservation<E: StoreDiagnostics>(
        &self,
        intent: LocalProjectIntent,
        expected: Option<InitializationReplacement>,
        template: &BuiltinProjectTemplate,
        diagnostics: Arc<E>,
        identities: &dyn IdentitySourcePort,
    ) -> Result<ReservedLocalInitialization<E>, LocalReservationFailure> {
        use LocalReservationFailure as F;
        let context = self.authorize().await.map_err(F::Host)?;
        let coordinator = Arc::new(StoreCoordinator::new(
            self.runtime.session().clone(),
            diagnostics,
            context.actor.policy.clone(),
        ));
        let source_root = OpaqueId(self.roots.source_id().as_str().into());
        let journal = InitializationJournal::new(coordinator.clone(), source_root.clone())
            .map_err(F::Catalog)?;
        let requested = intent
            .requested_project_id
            .as_ref()
            .map(|id| OpaqueId(id.as_str().into()));
        let fixed_template =
            semantic_json::artifact_ref(template.profile()).map_err(F::Semantic)?;
        let meaning = initialization_journal::intent(
            self.runtime.session().scope(),
            &source_root,
            &OpaqueId(intent.request_id.as_str().into()),
            requested.as_ref(),
            intent.name.as_ref().map(|name| name.as_str()),
            &fixed_template,
        )
        .map_err(F::Boundary)?;
        let authority = context.actor.policy.clone();
        let service = InitializationReservationService {
            journal: &journal,
            authorization: &self.authorization,
            identities,
            template: template.profile(),
            host_authority: &authority,
        };
        let request = ProjectInitReservation {
            call: context.call,
            auth: context.auth,
            actor: context.actor,
            request_id: intent.request_id,
            intent_digest: raw_core::digest(&meaning.digest, initialization_journal::INTENT_DOMAIN)
                .map_err(F::Scalar)?,
            source_root: self.roots.source_id().clone(),
            requested_project_id: intent.requested_project_id,
            name: intent.name,
            template_profile: template.profile().clone(),
            expected: ExpectedAbsent::Absent,
        };
        let original = match expected {
            Some(expected) => service.replace(request, expected).await,
            None => service.reserve(request).await,
        }
        .map_err(F::Reservation)?;
        Ok(ReservedLocalInitialization {
            coordinator,
            journal,
            original,
        })
    }
}
