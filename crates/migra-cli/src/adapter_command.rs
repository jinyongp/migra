//! Describe the exact adapters selected by the lock without launching them.
use crate::{build_artifacts as objects, initialization_command::Publications, lock_command};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, Nullable, OpaqueId, Revision,
    cli::{
        AdapterCheckInput, AdapterShowInput, AdapterView, CheckResult, GateResult, OmittedScope,
        Packaging, Page, PageInput, UncheckedLayer,
    },
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, LockDocument},
    registry::BuiltinRegistry,
    release::ProfileRef,
};
use migra_core::ErrorCode;
use migra_host::{cached_release::verify_cached_release, local_roots::RegisteredLocalRoots};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeMap;

pub(crate) struct Inventory {
    revision: Revision,
    lock: ArtifactRef,
    adapters: Vec<(AdapterView, Option<ArtifactRef>)>,
    omitted: Vec<OmittedScope>,
}

pub(crate) async fn inspect<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    explicit_lock: Option<&[u8]>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Inventory, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "adapter.locked-descriptor");
    let retained = lock_command::read_lock(registry, roots, stores, call, publications).await?;
    let (lock, reference, revision) = if let Some(bytes) = explicit_lock {
        let value = w::codec::parse_json(bytes, &objects::limits())
            .map_err(|_| publications.error(ErrorCode::InvalidInput, "adapter.lock-file"))?;
        let fixed = objects::freeze(registry, "migra.lock", value.clone(), publications)?;
        if bytes != fixed.bytes() {
            return Err(publications.error(ErrorCode::InvalidInput, "adapter.lock-file-canonical"));
        }
        let lock: LockDocument = serde_json::from_value(value).map_err(|_| invalid())?;
        if lock.project_id.0 != stores.project_id().as_str() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.lock-project"));
        }
        (
            lock,
            fixed.artifact().clone(),
            Revision(fixed.artifact().digest.0.clone()),
        )
    } else {
        (
            *retained.document,
            retained.record.payload,
            retained.record.revision,
        )
    };
    let mut inventory = Inventory {
        revision,
        lock: reference,
        adapters: vec![],
        omitted: vec![],
    };
    if lock.profiles.is_empty() {
        return Ok(inventory);
    }
    let pin = lock
        .cli
        .as_ref()
        .ok_or_else(|| publications.error(ErrorCode::Conflict, "adapter.release-pin"))?;
    let image = lock_command::running_image(call, publications)?;
    let actual = crate::version::build_identity(*image.sha256()).map_err(|_| invalid())?;
    // Reading is useful when a declared release is missing. Explicit check
    // conveys that uncertainty rather than trusting the declaration itself.
    let release = match verify_cached_release(roots.state(), &pin.version, actual.target, call) {
        Ok(release) => Some(release),
        Err(error) => {
            let fault = lock_command::cache_failure(publications, &error);
            if matches!(fault.code, ErrorCode::NotFound | ErrorCode::Unavailable) {
                None
            } else {
                return Err(fault);
            }
        }
    };
    let runtime_admitted = release
        .as_ref()
        .and_then(|verified| verified.runtime_identity(1).ok())
        .is_some_and(|identity| identity.admit_running_image(&lock, &image).is_ok());
    let mut seen = BTreeMap::new();
    for profile in &lock.profiles {
        let key = (profile.adapter_id.0.clone(), profile.profile_id.0.clone());
        if seen.insert(key, profile.descriptor.clone()).is_some() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.duplicate-profile"));
        }
        let builtin =
            profile.adapter_id.0 == migra_adapter_postgres::PLANNED_POSTGRES_PROFILE.adapter_id;
        if !builtin {
            inventory.omitted.push(OmittedScope {
                scope_ref: profile.adapter_id.0.clone(),
                reason: "The locked adapter has no admitted local provider.".into(),
            });
            continue;
        }
        let mut trust = if release.is_some() {
            ConditionStatus::Unsatisfied
        } else {
            ConditionStatus::Unknown
        };
        let package = match objects::document(
            stores,
            registry,
            &profile.descriptor,
            call,
            publications,
        )
        .await
        {
            Ok(ArtifactDocument::Adapter(actual)) => {
                if actual.adapter_id != profile.adapter_id
                    || !actual.profiles.iter().any(|entry| {
                        entry.profile_id == profile.profile_id
                            && entry.runtime_manifest == profile.runtime_manifest
                    })
                {
                    return Err(invalid());
                }
                let known = release.as_ref().is_some_and(|verified| {
                    verified
                        .manifest()
                        .profiles
                        .reader_profiles
                        .iter()
                        .any(|reader| {
                            reader.id == profile.profile_id
                                && reader.revision == profile.runtime_manifest.format_revision
                                && reader.digest == profile.runtime_manifest.digest
                        })
                });
                if known && runtime_admitted {
                    trust = ConditionStatus::Satisfied;
                }
                Some(actual.package.clone())
            }
            Ok(_) => return Err(invalid()),
            Err(error) if error.code == ErrorCode::NotFound => None,
            Err(error) => return Err(error),
        };
        let mut installed = trust == ConditionStatus::Satisfied;
        if installed && let Some(package) = &package {
            for member in [package, &profile.runtime_manifest] {
                match objects::read(stores, member, call, publications).await {
                    Ok(_) => {}
                    Err(error) if error.code == ErrorCode::NotFound => {
                        installed = false;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        inventory.adapters.push((
            AdapterView {
                id: profile.adapter_id.0.clone(),
                version: pin.version.clone(),
                descriptor_ref: profile.descriptor.clone(),
                packaging: Packaging::Builtin,
                runtime_profile: ProfileRef {
                    id: profile.profile_id.clone(),
                    revision: profile.runtime_manifest.format_revision,
                    digest: profile.runtime_manifest.digest.clone(),
                },
                installed,
                installation_ref: Nullable::Null,
                locked: true,
                trust,
            },
            package,
        ));
    }
    inventory.adapters.sort_by(|(left, _), (right, _)| {
        (&left.id, &left.runtime_profile.id.0).cmp(&(&right.id, &right.runtime_profile.id.0))
    });
    Ok(inventory)
}

impl Inventory {
    pub(crate) fn page(
        self,
        stores: &LocalManagementStore,
        paging: &PageInput,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Page<AdapterView>, PortError> {
        let limit = crate::history_query::limit(paging, call, publications)? as usize;
        let prefix = format!(
            "adapter:{}:",
            w::codec::sha256(self.revision.0.as_bytes()).0
        );
        let start = match &paging.cursor {
            Some(cursor) => cursor
                .0
                .strip_prefix(&prefix)
                .and_then(|position| position.parse::<usize>().ok())
                .filter(|start| (1..self.adapters.len()).contains(start))
                .ok_or_else(|| publications.error(ErrorCode::CursorExpired, "adapter.cursor"))?,
            None => 0,
        };
        let next = (start + limit < self.adapters.len())
            .then(|| OpaqueId(format!("{prefix}{}", start + limit)));
        let items = self
            .adapters
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|(item, _)| item)
            .collect();
        let mut result = crate::history_query::page(
            stores,
            items,
            self.revision,
            next,
            "adapter.profile",
            publications,
        )?;
        if !self.omitted.is_empty() {
            result.scope.complete_for_requested_scope = false;
            result.scope.omitted = self.omitted;
        }
        Ok(result)
    }

    pub(crate) fn show(
        self,
        input: &AdapterShowInput,
        publications: &Publications,
    ) -> Result<AdapterView, PortError> {
        if self
            .omitted
            .iter()
            .any(|scope| scope.scope_ref == input.adapter_id)
        {
            return Err(publications.error(ErrorCode::Unsupported, "adapter.local-provider"));
        }
        let mut found = self.adapters.into_iter().filter(|(item, _)| {
            item.id == input.adapter_id
                && input
                    .version
                    .as_ref()
                    .is_none_or(|version| version == &item.version)
        });
        let (first, _) = found
            .next()
            .ok_or_else(|| publications.error(ErrorCode::NotFound, "adapter.id"))?;
        if found.next().is_some() {
            return Err(publications.error(ErrorCode::Conflict, "adapter.ambiguous-profile"));
        }
        Ok(first)
    }

    pub(crate) fn check(
        self,
        input: &AdapterCheckInput,
        publications: &Publications,
    ) -> Result<GateResult, PortError> {
        let mut gate = GateResult {
            checks: vec![],
            checked_layers: vec![],
            unchecked_layers: vec![],
        };
        for (view, package) in self.adapters {
            if input.adapter_id.as_ref().is_some_and(|id| id != &view.id) {
                continue;
            }
            let name = format!("{}.{}", view.id, view.runtime_profile.id.0);
            let status = if view.installed {
                ConditionStatus::Satisfied
            } else if view.trust == ConditionStatus::Unknown {
                ConditionStatus::Unknown
            } else {
                ConditionStatus::Unsatisfied
            };
            let mut evidence = vec![self.lock.clone(), view.descriptor_ref];
            if view.installed
                && let Some(package) = package
                && !evidence.contains(&package)
            {
                evidence.push(package);
            }
            gate.checks.push(CheckResult {
                code: "adapter.locked_release".into(),
                status,
                subject_ref: name.clone(),
                evidence_refs: evidence,
                diagnostics: vec![],
            });
            if status == ConditionStatus::Unknown {
                gate.unchecked_layers.push(UncheckedLayer {
                    layer: name,
                    reason: "The exact release could not be verified locally.".into(),
                });
            } else {
                gate.checked_layers.push(name);
            }
        }
        for omitted in self.omitted {
            if input
                .adapter_id
                .as_ref()
                .is_some_and(|id| id != &omitted.scope_ref)
            {
                continue;
            }
            gate.checks.push(CheckResult {
                code: "adapter.local_provider".into(),
                status: ConditionStatus::NotChecked,
                subject_ref: omitted.scope_ref.clone(),
                evidence_refs: vec![self.lock.clone()],
                diagnostics: vec![],
            });
            gate.unchecked_layers.push(UncheckedLayer {
                layer: omitted.scope_ref,
                reason: omitted.reason,
            });
        }
        if gate.checks.is_empty() && input.adapter_id.is_some() {
            return Err(publications.error(ErrorCode::NotFound, "adapter.id"));
        }
        Ok(gate)
    }
}
