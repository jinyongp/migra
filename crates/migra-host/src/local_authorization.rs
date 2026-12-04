//! Trusted host registration binds a private local root to one project or
//! initialization scope. Repository declarations cannot register this policy.
//! Native ownership never grants DB dispatch, secrets, runners or waivers.
use crate::{
    authorization::{AuthenticatedSubject, AuthorizationSource},
    clock,
};
use migra_app::foundation::{CallContext, PortError, PortFuture};
use migra_contracts::{self as w, codec, raw_core};
use migra_core::*;
use migra_platform::{
    self as p,
    local::catalog::{ManagedDirectory, OwnerObservation},
    *,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Instant,
};

pub struct LocalAuthorizationRegistration {
    pub scope: AuthorizationScope,
    pub root: Arc<ManagedDirectory>,
    /// Host-selected upper bound, never copied from repository/CLI actions.
    pub management: Vec<ManagementAction>,
    pub max_observations: usize,
    pub max_path_segments: u64,
}
pub enum LocalAuthorizationFault {
    InvalidRegistration,
    UnsupportedScope,
    ForeignInvocation,
    Native(PlatformError),
    Clock(clock::ClockFailure),
    InvalidProfile(w::codec::CodecFailure),
    UnissuedSnapshot,
    Synchronization,
}
pub struct LocalAuthorizationSource<E> {
    registration: LocalAuthorizationRegistration,
    original_call: CallContext,
    owner: OwnerObservation,
    subject: AuthenticatedSubject,
    actor: ActorScope,
    profile: Vec<u8>,
    identity_evidence: Vec<u8>,
    observed: Mutex<VecDeque<AuthorizationSnapshot>>,
    errors: E,
}
fn scalar<T>(value: String) -> Result<Id<T>, LocalAuthorizationFault> {
    StandardScalars
        .identity(value)
        .map_err(|_| LocalAuthorizationFault::InvalidRegistration)
}
fn native(call: &CallContext, max_path_segments: u64) -> PlatformContext {
    let now = p::startup::monotonic_ns();
    PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            now.saturating_add(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: 0,
        max_write_bytes: 0,
        max_entries: max_path_segments,
        max_processes: 0,
    }
}
fn document(value: &serde_json::Value) -> Result<(ArtifactRef, Vec<u8>), LocalAuthorizationFault> {
    let document = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", value)
        .map_err(|cause| LocalAuthorizationFault::InvalidProfile(cause.into()))?;
    let reference = raw_core::artifact(&w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: document.digest,
        byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
    })
    .map_err(LocalAuthorizationFault::InvalidProfile)?;
    Ok((reference, document.bytes))
}
fn native_key(key: &NativeObjectKey) -> serde_json::Value {
    match key {
        NativeObjectKey::Posix {
            device,
            inode,
            birthtime_ns,
        } => {
            serde_json::json!({"kind":"posix","device":device.to_string(),"inode":inode.to_string(),"birthtime_ns":birthtime_ns.map(|value| value.to_string())})
        }
        NativeObjectKey::Windows {
            volume_serial,
            file_id,
        } => {
            serde_json::json!({"kind":"windows","volume_serial":volume_serial.to_string(),"file_id":file_id})
        }
    }
}

#[cfg(unix)]
fn owner_principal(owner: &OwnerObservation) -> String {
    format!("uid:{}", owner.effective_uid)
}

#[cfg(windows)]
fn owner_principal(owner: &OwnerObservation) -> String {
    format!("windows-sid:{}", &codec::sha256(&owner.owner_sid).0[7..])
}

fn extend_owner_facts(value: &mut serde_json::Value, owner: &OwnerObservation) {
    #[cfg(unix)]
    {
        value["uid"] = serde_json::json!(owner.effective_uid);
        value["gid"] = serde_json::json!(owner.effective_gid);
    }
    #[cfg(windows)]
    {
        value["owner_sid"] = serde_json::json!(owner.owner_sid);
        value["creation_time"] = serde_json::json!(owner.creation_time.to_string());
    }
}
/// These actions operate local project/source metadata. Broader capabilities
/// need a different independently registered AuthorizationSource.
fn local(action: ManagementAction) -> Option<&'static str> {
    Some(match action {
        ManagementAction::CreateProject => "create_project",
        ManagementAction::ManageEnvironment => "manage_environment",
        ManagementAction::ManageTarget => "manage_target",
        ManagementAction::ManageBinding => "manage_binding",
        ManagementAction::ManageContext => "manage_context",
        ManagementAction::EditSource => "edit_source",
        ManagementAction::UpdateLock => "update_lock",
        ManagementAction::PublishArtifact => "publish_artifact",
        ManagementAction::PruneStorage => "prune_storage",
        ManagementAction::ManageSquash => "manage_squash",
        ManagementAction::RequestWaiver => "request_waiver",
        ManagementAction::WriteOutput => "write_output",
        _ => return None,
    })
}
fn supported_scope(scope: &AuthorizationScope) -> bool {
    match scope {
        AuthorizationScope::Project { project_id } => project_id.as_str().len() <= 4096,
        AuthorizationScope::ProjectInitialization {
            host_id,
            source_root,
        } => host_id.as_str().len() <= 4096 && source_root.as_str().len() <= 4096,
        _ => false,
    }
}
fn scoped_action(scope: &AuthorizationScope, action: ManagementAction) -> bool {
    match scope {
        AuthorizationScope::Project { .. } => {
            action != ManagementAction::CreateProject && local(action).is_some()
        }
        AuthorizationScope::ProjectInitialization { .. } => {
            action == ManagementAction::CreateProject
        }
        _ => false,
    }
}
fn scope_document(
    scope: &AuthorizationScope,
) -> Result<serde_json::Value, LocalAuthorizationFault> {
    Ok(match scope {
        AuthorizationScope::Project { project_id } => {
            serde_json::json!({"kind":"project","project_id":project_id.as_str()})
        }
        AuthorizationScope::ProjectInitialization {
            host_id,
            source_root,
        } => {
            serde_json::json!({"kind":"project_initialization","host_id":host_id.as_str(),"source_root":source_root.as_str()})
        }
        _ => return Err(LocalAuthorizationFault::UnsupportedScope),
    })
}

impl<E: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync>
    LocalAuthorizationSource<E>
{
    pub fn new(
        registration: LocalAuthorizationRegistration,
        call: CallContext,
        errors: E,
    ) -> Result<Self, LocalAuthorizationFault> {
        if !(1..=4096).contains(&registration.max_observations)
            || !(1..=4096).contains(&registration.max_path_segments)
            || registration.management.len() > 16
            || !supported_scope(&registration.scope)
            || call.correlation_id.as_str().len() > 4096
            || registration
                .management
                .iter()
                .any(|action| !scoped_action(&registration.scope, *action))
            || registration
                .management
                .iter()
                .enumerate()
                .any(|(index, action)| registration.management[..index].contains(action))
        {
            return Err(LocalAuthorizationFault::InvalidRegistration);
        }
        let ctx = native(&call, registration.max_path_segments);
        let owner = registration
            .root
            .observe_owner(&ctx)
            .map_err(LocalAuthorizationFault::Native)?;
        #[cfg(unix)]
        if owner.owner_permissions & 0o500 != 0o500
            || ((!owner.writable_handle || owner.owner_permissions & 0o200 == 0)
                && !registration.management.is_empty())
        {
            return Err(LocalAuthorizationFault::InvalidRegistration);
        }
        #[cfg(windows)]
        if !owner.writable_handle && !registration.management.is_empty() {
            return Err(LocalAuthorizationFault::InvalidRegistration);
        }
        let mut management = registration
            .management
            .iter()
            .filter_map(|action| local(*action))
            .collect::<Vec<_>>();
        management.sort_unstable();
        let directory = native_key(&owner.directory);
        let mut policy_facts = serde_json::json!({
            "profile":"migra.local-owner-policy/2",
            "scope":scope_document(&registration.scope)?,
            "directory":directory,"writable":owner.writable_handle,"filesystem_profile":owner.filesystem_profile,
            "management":management,
        });
        extend_owner_facts(&mut policy_facts, &owner);
        #[cfg(unix)]
        {
            policy_facts["owner_permissions"] = serde_json::json!(owner.owner_permissions);
        }
        let (policy, profile) = document(&policy_facts)?;
        let mut entropy = [0; 32];
        p::startup::random_bytes(
            &mut entropy,
            &PlatformContext {
                max_read_bytes: 32,
                ..native(&call, registration.max_path_segments)
            },
        )
        .map_err(LocalAuthorizationFault::Native)?;
        let nonce = entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let issuer = scalar(format!("native-local-session:{nonce}"))?;
        let identity = scalar(owner_principal(&owner))?;
        let principal = scalar(owner_principal(&owner))?;
        let mut subject_facts = serde_json::json!({
            "profile":"migra.native-local-identity/1","issuer":issuer.as_str(),
            "invocation":call.correlation_id.as_str(),"policy":w::semantic_json::artifact_ref(&policy).map_err(|_| LocalAuthorizationFault::InvalidRegistration)?,
            "directory":directory,
        });
        extend_owner_facts(&mut subject_facts, &owner);
        let (evidence, identity_evidence) = document(&subject_facts)?;
        let revision = StandardScalars
            .revision(format!(
                "local-policy:{}",
                policy
                    .digest
                    .bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))
            .map_err(|_| LocalAuthorizationFault::InvalidRegistration)?;
        let actor = ActorScope {
            actor: identity,
            principal,
            issuer,
            audience: "migra.local-store".into(),
            policy,
            policy_revision: revision,
        };
        let subject = AuthenticatedSubject {
            actor: actor.actor.clone(),
            principal: actor.principal.clone(),
            issuer: actor.issuer.clone(),
            audience: actor.audience.clone(),
            evidence,
        };
        Ok(Self {
            registration,
            original_call: call,
            owner,
            subject,
            actor,
            profile,
            identity_evidence,
            observed: Mutex::new(VecDeque::new()),
            errors,
        })
    }
    /// Exact fixed bytes retained by this source. They identify its native
    /// observations/policy; possession does not grant any authority elsewhere.
    pub fn policy_bytes(&self) -> &[u8] {
        &self.profile
    }
    pub fn identity_bytes(&self) -> &[u8] {
        &self.identity_evidence
    }
    fn current(&self, call: &CallContext) -> Result<(), PortError> {
        if call.correlation_id != self.original_call.correlation_id {
            return Err((self.errors)(
                LocalAuthorizationFault::ForeignInvocation,
                call,
            ));
        }
        let owner = self
            .registration
            .root
            .observe_owner(&native(call, self.registration.max_path_segments))
            .map_err(|cause| (self.errors)(LocalAuthorizationFault::Native(cause), call))?;
        if owner != self.owner {
            return Err((self.errors)(
                LocalAuthorizationFault::UnissuedSnapshot,
                call,
            ));
        }
        Ok(())
    }
}
impl<E: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync>
    AuthorizationEvidenceVerifier for LocalAuthorizationSource<E>
{
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        self.current(&self.original_call)
            .map_err(|error| error.diagnostics)?;
        let observed = self.observed.lock().map_err(|_| {
            (self.errors)(
                LocalAuthorizationFault::Synchronization,
                &self.original_call,
            )
            .diagnostics
        })?;
        if !observed.iter().any(|issued| issued == snapshot) {
            return Err((self.errors)(
                LocalAuthorizationFault::UnissuedSnapshot,
                &self.original_call,
            )
            .diagnostics);
        }
        Ok(())
    }
}
impl<E: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync> AuthorizationSource
    for LocalAuthorizationSource<E>
{
    fn authenticate_current<'a>(
        &'a self,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>> {
        Box::pin(async move {
            self.current(call)?;
            Ok(self.subject.clone())
        })
    }
    fn snapshot<'a>(
        &'a self,
        call: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            self.current(call)?;
            if !supported_scope(&scope) {
                return Err((self.errors)(
                    LocalAuthorizationFault::UnsupportedScope,
                    call,
                ));
            }
            if identity.actor != self.subject.actor
                || identity.principal != self.subject.principal
                || identity.issuer != self.subject.issuer
                || identity.audience != self.subject.audience
                || identity.evidence != self.subject.evidence
                || actions.is_empty()
                || actions.len() > 16
            {
                return Err((self.errors)(
                    LocalAuthorizationFault::UnissuedSnapshot,
                    call,
                ));
            }
            let time = clock::observe()
                .map_err(|cause| (self.errors)(LocalAuthorizationFault::Clock(cause), call))?;
            let stamp = ObservationStamp {
                observed_at: time.utc.clone(),
                evidence: vec![self.subject.evidence.clone(), self.actor.policy.clone()],
            };
            let mut allowed = vec![AuthorizationAction::Read];
            allowed.extend(self.registration.management.iter().map(|operation| {
                AuthorizationAction::Management {
                    operation: *operation,
                }
            }));
            let policy_scope = self.registration.scope.clone();
            let snapshot = AuthorizationSnapshot {
                actor: self.actor.clone(),
                scope,
                actions,
                rules: vec![AuthorizationRule {
                    effect: RuleEffect::Permit,
                    principal: self.subject.principal.clone(),
                    actions: allowed,
                    scope: policy_scope,
                    valid_from: None,
                    valid_until: None,
                }],
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation_revision: self.actor.policy_revision.clone(),
                evaluated_at: time.utc,
                source_policy: self.actor.policy.clone(),
                stamp,
            };
            self.current(call)?;
            let mut observed = self
                .observed
                .lock()
                .map_err(|_| (self.errors)(LocalAuthorizationFault::Synchronization, call))?;
            if observed.len() == self.registration.max_observations {
                observed.pop_front();
            }
            observed.push_back(snapshot.clone());
            Ok(snapshot)
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn initial_creation_is_a_narrow_host_source_scope_without_a_proposed_project() {
        let initial = AuthorizationScope::ProjectInitialization {
            host_id: StandardScalars.identity("host-observed".into()).unwrap(),
            source_root: StandardScalars.identity("source-observed".into()).unwrap(),
        };
        let project = AuthorizationScope::Project {
            project_id: StandardScalars.identity("project-selected".into()).unwrap(),
        };
        assert!(supported_scope(&initial));
        assert!(supported_scope(&project));
        assert!(scoped_action(&initial, ManagementAction::CreateProject));
        assert!(!scoped_action(&project, ManagementAction::CreateProject));
        for action in [
            ManagementAction::ManageEnvironment,
            ManagementAction::EditSource,
            ManagementAction::IssueWaiver,
            ManagementAction::WriteOutput,
            ManagementAction::MaterializeAdapter,
        ] {
            assert!(!scoped_action(&initial, action));
        }
        assert!(scoped_action(&project, ManagementAction::ManageEnvironment));
        assert_eq!(
            scope_document(&initial).unwrap_or_else(|_| panic!("scope profile")),
            serde_json::to_value(w::execution::AuthorizationScope::ProjectInitialization {
                host_id: w::OpaqueId("host-observed".into()),
                source_root: w::OpaqueId("source-observed".into())
            })
            .unwrap()
        );
        let oversized = AuthorizationScope::ProjectInitialization {
            host_id: StandardScalars.identity("x".repeat(4097)).unwrap(),
            source_root: StandardScalars.identity("source-observed".into()).unwrap(),
        };
        assert!(!supported_scope(&oversized));
    }
    #[test]
    fn native_owner_registration_cannot_grant_waivers_external_workers_or_target_execution() {
        assert_eq!(
            local(ManagementAction::ManageEnvironment),
            Some("manage_environment")
        );
        assert_eq!(
            local(ManagementAction::CreateProject),
            Some("create_project")
        );
        for action in [
            ManagementAction::IssueWaiver,
            ManagementAction::RevokeWaiver,
            ManagementAction::RunScenario,
            ManagementAction::MaterializeAdapter,
        ] {
            assert_eq!(local(action), None);
        }
        assert_eq!(
            local(ManagementAction::RequestWaiver),
            Some("request_waiver")
        );
    }
    #[test]
    fn owned_profile_bytes_identify_the_actual_fixed_data_and_preserve_its_domain() {
        let value = serde_json::json!({"profile":"fixture","project_id":"project-A","uid":42});
        let (reference, bytes) =
            document(&value).unwrap_or_else(|_| panic!("fixed profile failed"));
        let observed = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value).unwrap();
        assert_eq!(bytes, observed.bytes);
        assert_eq!(
            reference,
            raw_core::artifact(&w::ArtifactRef {
                kind: "migra.data".into(),
                format_revision: 1,
                digest: observed.digest,
                byte_length: w::UInt64Decimal(bytes.len().to_string())
            })
            .unwrap()
        );
        assert_eq!(
            reference.digest.domain().as_str(),
            "migra/data/1/jcs-rfc8785-v1"
        );
    }
    #[test]
    fn full_width_native_inode_and_birth_time_remain_exact_decimal_strings() {
        let key = NativeObjectKey::Posix {
            device: u64::MAX,
            inode: u64::MAX,
            birthtime_ns: Some(1_788_163_200_123_456_789),
        };
        let value = native_key(&key);
        assert_eq!(value["inode"], u64::MAX.to_string());
        assert_eq!(value["birthtime_ns"], "1788163200123456789");
        assert!(document(&value).is_ok());
    }
}
