//! Bound raw source traversal before semantic JSON clones strings/collections.
use super::*;
use migra_app::execution::*;
pub(super) struct SourceBudget(pub raw::ValueBudget);
impl SourceBudget {
    fn text(&mut self, value: &str) -> Result<(), CodecFailure> {
        self.0.node(0)?;
        self.0.text(value)
    }
    fn id<T>(&mut self, value: &Id<T>) -> Result<(), CodecFailure> {
        self.text(value.as_str())
    }
    fn revision(&mut self, value: &Revision) -> Result<(), CodecFailure> {
        self.text(value.as_str())
    }
    fn digest(&mut self, value: &Digest) -> Result<(), CodecFailure> {
        self.text(value.domain().as_str())
    }
    fn reference(&mut self, value: &ArtifactRef) -> Result<(), CodecFailure> {
        self.text(value.kind.as_str())?;
        self.digest(&value.digest)?;
        let kind = value
            .kind
            .as_str()
            .strip_prefix("migra.")
            .filter(|v| !v.is_empty())
            .ok_or_else(invalid)?;
        // Bare wire hashes omit domains. Enforce the owning artifact domain
        // before export, rather than silently restoring it under another kind.
        if value.digest.domain().as_str()
            != format!(
                "migra/{kind}/{}/jcs-rfc8785-v1",
                value.format_revision.get()
            )
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn schema(&mut self, value: &SchemaRef) -> Result<(), CodecFailure> {
        self.text(value.id.as_str())?;
        self.digest(&value.digest)?;
        if value.digest.domain().as_str() != "migra/schema/1/jcs-rfc8785-v1" {
            return Err(invalid());
        }
        Ok(())
    }
    fn profile(&mut self, value: &RuntimeProfileRef) -> Result<(), CodecFailure> {
        self.id(&value.adapter_id)?;
        self.id(&value.profile_id)?;
        self.reference(&value.descriptor)?;
        self.reference(&value.runtime_manifest)
    }
    fn observed(&mut self, value: &ObservedTargetIdentity) -> Result<(), CodecFailure> {
        match value {
            ObservedTargetIdentity::Database {
                physical_target_id,
                target_incarnation,
                ..
            } => {
                self.id(physical_target_id)?;
                if let Some(value) = target_incarnation {
                    self.id(value)?;
                }
                Ok(())
            }
            ObservedTargetIdentity::Storage {
                authority,
                namespace,
                revision,
            } => {
                self.reference(authority)?;
                self.text(namespace.as_str())?;
                self.revision(revision)
            }
            ObservedTargetIdentity::Resource {
                identity_schema,
                identity,
                authority,
                revision,
            } => {
                self.schema(identity_schema)?;
                self.reference(identity)?;
                self.reference(authority)?;
                self.revision(revision)
            }
        }
    }
    fn identity(&mut self, value: &BindingIdentity) -> Result<(), CodecFailure> {
        match value {
            BindingIdentity::DatabaseGraph {
                history,
                scope_revision,
                graph_revision,
            } => {
                self.id(&history.physical_target_id)?;
                self.id(&history.target_incarnation)?;
                self.id(&history.project_id)?;
                self.id(&history.scope_id)?;
                self.id(&history.graph_id)?;
                self.revision(scope_revision)?;
                self.revision(graph_revision)
            }
            BindingIdentity::DatabaseScope {
                physical_target_id,
                incarnation,
                project_id,
                scope_id,
                scope_revision,
                graphs,
            } => {
                self.id(physical_target_id)?;
                self.id(incarnation)?;
                self.id(project_id)?;
                self.id(scope_id)?;
                self.revision(scope_revision)?;
                for graph in graphs {
                    self.id(&graph.graph_id)?;
                    self.revision(&graph.graph_revision)?;
                }
                Ok(())
            }
            BindingIdentity::Storage {
                authority,
                namespace,
                revision,
            } => {
                self.reference(authority)?;
                self.text(namespace.as_str())?;
                self.revision(revision)
            }
            BindingIdentity::Resource {
                identity_schema,
                identity,
                authority,
                revision,
            } => {
                self.schema(identity_schema)?;
                self.reference(identity)?;
                self.reference(authority)?;
                self.revision(revision)
            }
        }
    }
    fn target(&mut self, value: &TargetBinding) -> Result<(), CodecFailure> {
        self.reference(&value.binding)?;
        self.revision(&value.binding_revision)?;
        self.identity(&value.identity)?;
        self.text(value.resource_name.as_str())?;
        self.profile(&value.profile)
    }
    pub(super) fn bootstrap(&mut self, value: &BootstrapRecord) -> Result<(), CodecFailure> {
        let binding = &value.binding;
        let target = &binding.target;
        self.id(&target.registered_target_id)?;
        self.reference(&target.binding)?;
        self.revision(&target.binding_revision)?;
        self.profile(&target.profile)?;
        if let Some(identity) = &target.expected_identity {
            self.observed(identity)?;
        }
        if let Some(scope) = &target.requested_scope {
            self.reference(scope)?;
        }
        self.id(&binding.observed_physical_target_id)?;
        self.id(&binding.intended_incarnation)?;
        self.id(&binding.context.project_id)?;
        self.id(&binding.context.scope_id)?;
        if let Some(graph) = &binding.context.graph_id {
            self.id(graph)?;
        }
        self.reference(&binding.candidate)?;
        self.reference(&binding.plan)?;
        self.id(&binding.request_id)?;
        self.digest(&binding.meaning_digest)?;
        self.id(&value.physical_target_id)?;
        self.id(&value.target_incarnation)?;
        self.id(&value.run_id)?;
        self.reference(&value.creation_receipt)?;
        self.revision(&value.authority_revision)?;
        self.text(value.created_at.as_str())
    }
    pub(super) fn admission(&mut self, value: &AdmissionRecord) -> Result<(), CodecFailure> {
        let binding = &value.binding;
        self.target(&binding.target)?;
        self.reference(&binding.candidate)?;
        self.reference(&binding.plan)?;
        self.id(&binding.request_id)?;
        self.digest(&binding.meaning_digest)?;
        self.id(&value.run_id)?;
        self.id(&value.activation_id)?;
        self.revision(&value.admission_revision)?;
        self.reference(&value.receipt)?;
        self.text(value.accepted_at.as_str())
    }
    pub(super) fn ticket(&mut self, value: &EffectTicket) -> Result<(), CodecFailure> {
        self.admission(&value.admission)?;
        self.target(&value.target)?;
        self.id(&value.attempt.run_id)?;
        self.id(&value.attempt.activation_id)?;
        self.id(&value.attempt.effect_id)?;
        self.id(&value.attempt.attempt_id)?;
        self.id(&value.attempt.session_generation)?;
        for segment in value.qualified_step.segments() {
            self.text(segment.as_str())?;
        }
        self.digest(&value.unit_digest)?;
        if let ExpectedRevision::Exact { revision } = &value.expected_effect_revision {
            self.revision(revision)?;
        }
        self.reference(&value.authority_proof)
    }
}
