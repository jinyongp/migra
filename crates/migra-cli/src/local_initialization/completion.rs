//! Current authorized completion and cold history lookup over actual journals.
//! Querying a completed original never rereads or replaces current source files.
use super::*;
use super::{references::InitialReferenceReport, reservation::ReservedLocalInitialization};
use migra_store::{
    diagnostics::StoreDiagnostics,
    initialization::completion::{
        InitialCompletionFailure, InitialCompletionObservation, InitialCompletionOutcome,
    },
};

pub enum InitialFinishFailure {
    Host(InitializationHostFailure),
    Completion(InitialCompletionFailure),
    SelectionMismatch,
}
impl<S, P> LocalInitializationHost<S, P>
where
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync,
{
    pub async fn complete_initial<E: StoreDiagnostics + 'static>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
        project: &InitialReferenceReport<E>,
    ) -> Result<InitialCompletionOutcome, InitialFinishFailure> {
        let context = self.authorize().await.map_err(InitialFinishFailure::Host)?;
        if project.mapping.source_root != *self.roots.source_id()
            || reserved.journal().scope() != &scope(&self.roots)
        {
            return Err(InitialFinishFailure::SelectionMismatch);
        }
        reserved
            .journal()
            .complete(&context, &self.authorization, project.project.as_ref())
            .await
            .map_err(InitialFinishFailure::Completion)
    }
    pub async fn lookup_initial<E: StoreDiagnostics>(
        &self,
        reserved: &ReservedLocalInitialization<E>,
    ) -> Result<InitialCompletionObservation, InitialFinishFailure> {
        let context = self.authorize().await.map_err(InitialFinishFailure::Host)?;
        if reserved.journal().scope() != &scope(&self.roots) {
            return Err(InitialFinishFailure::SelectionMismatch);
        }
        reserved
            .journal()
            .observe_completion(&context.call)
            .map_err(InitialFinishFailure::Completion)
    }
}
