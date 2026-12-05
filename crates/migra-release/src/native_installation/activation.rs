use super::*;
use crate::{ReleaseContext, verify_cached_release};
#[cfg(unix)]
use migra_platform::unix::catalog::ManagedExecutableLink;
use migra_platform::{RootOpen, paths::native_path, read_only::Directory};

#[cfg(windows)]
mod windows_entry;
#[cfg(windows)]
mod windows_selector;
#[cfg(windows)]
use windows_entry::WindowsEntry;
#[cfg(windows)]
pub use windows_selector::SelectedProgram;

#[cfg(unix)]
const DEFAULT_ENTRY: &str = "migra";
#[cfg(windows)]
const DEFAULT_ENTRY: &str = "migra.exe";

#[cfg(unix)]
type VerifiedInstallation = ();
#[cfg(windows)]
struct VerifiedInstallation {
    directory: ManagedDirectory,
    selector: ArchiveMember,
}

pub struct ActivationRequest<'a> {
    pub installation_id: &'a OpaqueId,
    pub expected_selection: Option<&'a Revision>,
    pub install_root: &'a Path,
    pub bin_dir: &'a Path,
    pub release: &'a ReleaseContext,
    pub native: &'a PlatformContext,
}

pub struct NativeActivation {
    pub selected: SelectionRecord,
    pub previous: Option<SelectionRecord>,
    pub reused: bool,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SelectionIntent {
    next: SelectionRecord,
    previous: Option<SelectionRecord>,
    previous_executable: Option<AbsolutePath>,
    executable: AbsolutePath,
    #[cfg(windows)]
    selector: BlobRef,
}

impl InstallCatalog {
    pub fn selected_installation(
        &self,
        native: &PlatformContext,
    ) -> Result<Option<(SelectionRecord, InstallationRecord)>, Error> {
        let operation = OpaqueId("observe-default-installation".into());
        let Some(row) = self.one(&selection_key(), &operation)? else {
            return Ok(None);
        };
        let selected = self.decode_selection(row, native)?;
        let record = self.selected_record(&selected, &operation, native)?;
        Ok(Some((selected, record)))
    }

    fn selected_record(
        &self,
        selection: &SelectionRecord,
        operation: &OpaqueId,
        native: &PlatformContext,
    ) -> Result<InstallationRecord, Error> {
        let key = CatalogKey::Installation {
            id: selection.installation_id.clone(),
        };
        let installed =
            self.decode_installation(self.one(&key, operation)?.ok_or(Error::Integrity)?, native)?;
        if installed.release_manifest_ref != selection.release_manifest_ref
            || installed.executable_digest != selection.executable_digest
            || Some(installed.target) != crate::host_target()
        {
            return Err(Error::Integrity);
        }
        Ok(installed)
    }

    pub fn resume_pending_activation(
        &mut self,
        release: &ReleaseContext,
        native: &PlatformContext,
    ) -> Result<Option<(NativeActivation, InstallationRecord)>, Error> {
        let operation = OpaqueId("observe-pending-activation".into());
        let key = CatalogKey::Selection {
            name: OpaqueId("default-pending".into()),
        };
        let Some(row) = self.one(&key, &operation)? else {
            return Ok(None);
        };
        let CatalogBody::Content { payload, .. } = row.body else {
            return Err(Error::Integrity);
        };
        let intent: SelectionIntent =
            self.open_record("migra.local_activation_intent", &payload, native)?;
        let selected = self
            .one(&selection_key(), &operation)?
            .map(|row| self.decode_selection(row, native))
            .transpose()?;
        if selected != intent.previous {
            return Ok(None);
        }
        let target = self.selected_record(&intent.next, &operation, native)?;
        let entry = Path::new(&intent.next.entry_path.0);
        let activation = self.activate(ActivationRequest {
            installation_id: &target.installation_id,
            expected_selection: selected.as_ref().map(|previous| &previous.revision),
            install_root: Path::new(&target.install_root.0),
            bin_dir: entry.parent().ok_or(Error::Integrity)?,
            release,
            native,
        })?;
        Ok(Some((activation, target)))
    }

    pub fn activate(&mut self, request: ActivationRequest<'_>) -> Result<NativeActivation, Error> {
        let ActivationRequest {
            installation_id,
            expected_selection,
            install_root,
            bin_dir,
            release,
            native,
        } = request;
        let key = selection_key();
        let slot = CatalogKey::Selection {
            name: OpaqueId("default-pending".into()),
        };
        let guard = sha256(b"migra selection/default");
        let _writer = self.state.acquire_resource_writer(&guard.0[7..], native)?;
        let entry = absolute(&bin_dir.join(DEFAULT_ENTRY))?;
        let original = address(
            "activate",
            &serde_json::json!({"installation": installation_id, "expected": expected_selection, "entry": entry}),
        )?;
        let previous_row = self.one(&key, &original)?;
        let previous = previous_row
            .as_ref()
            .map(|row| self.decode_selection(row.clone(), native))
            .transpose()?;
        let installed_key = CatalogKey::Installation {
            id: installation_id.clone(),
        };
        let installed = self.decode_installation(
            self.one(&installed_key, &original)?
                .ok_or(Error::Unavailable)?,
            native,
        )?;
        if installed.install_root != absolute(install_root)? {
            return Err(Error::Conflict);
        }
        #[cfg(unix)]
        self.verify_selected_files(&installed, install_root, release, native)?;
        #[cfg(windows)]
        let verified = self.verify_selected_files(&installed, install_root, release, native)?;

        let complete = address("complete-activation", &original)?;
        let operation = typed(&complete)?;
        let replayed = self
            .view
            .lookup_operation(operation.clone(), call(operation.clone()))?;
        if let CatalogOperationObservation::Committed { commit, .. } = replayed {
            let committed = commit
                .changed
                .into_iter()
                .find(|row| row.key == key)
                .ok_or(Error::Integrity)?;
            let selected = self.decode_selection(committed, native)?;
            return Ok(NativeActivation {
                selected,
                previous: None,
                reused: true,
            });
        }
        if previous.as_ref().map(|value| &value.revision) != expected_selection
            || previous
                .as_ref()
                .is_some_and(|value| value.entry_path != entry)
        {
            return Err(Error::Conflict);
        }

        let old_target = previous
            .as_ref()
            .map(|old| {
                let key = CatalogKey::Installation {
                    id: old.installation_id.clone(),
                };
                let row = self.one(&key, &original)?.ok_or(Error::Integrity)?;
                let record = self.decode_installation(row, native)?;
                if record.executable_digest != old.executable_digest
                    || record.release_manifest_ref != old.release_manifest_ref
                {
                    return Err(Error::Integrity);
                }
                Ok(record.executable_path)
            })
            .transpose()?;
        let pending = self.one(&slot, &original)?;
        let existing = pending
            .as_ref()
            .map(|row| {
                let CatalogBody::Content { payload, .. } = &row.body else {
                    return Err(Error::Integrity);
                };
                self.open_record::<SelectionIntent>(
                    "migra.local_activation_intent",
                    payload,
                    native,
                )
            })
            .transpose()?;
        #[cfg(windows)]
        let selector = if previous.is_some() {
            existing.as_ref().ok_or(Error::Integrity)?.selector.clone()
        } else {
            verified.selector.blob.clone()
        };
        let intent = SelectionIntent {
            next: SelectionRecord {
                selection_name: "default".into(),
                installation_id: installation_id.clone(),
                release_manifest_ref: installed.release_manifest_ref,
                executable_digest: installed.executable_digest,
                entry_path: entry,
                revision: Revision("catalog-assigned".into()),
            },
            previous: previous.clone(),
            previous_executable: old_target,
            executable: installed.executable_path,
            #[cfg(windows)]
            selector,
        };
        let target = Path::new(&intent.executable.0);
        let old = intent
            .previous_executable
            .as_ref()
            .map(|path| Path::new(&path.0));
        let bin = Directory::open(RootOpen {
            path: native_path(bin_dir.as_os_str()),
            mode: RootMode::ExistingReadWrite,
            ctx: context(native),
        })?;
        #[cfg(unix)]
        let link = ManagedExecutableLink::lock(bin, context(native))?;
        #[cfg(windows)]
        let link = WindowsEntry::lock(bin, &verified, &intent.selector, native)?;
        if let Some(selected) = previous
            .as_ref()
            .filter(|selected| &selected.installation_id == installation_id)
        {
            if !link.matches(Some(target))? {
                return Err(Error::Conflict);
            }
            return Ok(NativeActivation {
                selected: selected.clone(),
                previous,
                reused: true,
            });
        }

        let already_reserved = existing
            .as_ref()
            .is_some_and(|existing| existing == &intent);
        if existing
            .as_ref()
            .is_some_and(|active| active.previous == previous && active != &intent)
        {
            return Err(Error::Conflict);
        }
        // A link that was already present before the durable reservation is
        // foreign, even when its absolute target matches the request.
        if !(link.matches(old)? || already_reserved && link.matches(Some(target))?) {
            return Err(Error::Conflict);
        }
        let expected_current = expected_selection.map_or(ExpectedRevision::Absent {}, |revision| {
            ExpectedRevision::Exact {
                revision: revision.clone(),
            }
        });
        let pending_revision = if already_reserved {
            pending.ok_or(Error::Integrity)?.revision
        } else {
            let payload = self.retain("migra.local_activation_intent", &intent, native)?;
            let op = typed(&original)?;
            let mut tx = self.view.begin(None, call(op.clone()))?;
            tx.check(CatalogReadCondition {
                key: key.clone(),
                expected: expected_current.clone(),
            })?;
            tx.check(CatalogReadCondition {
                key: installed_key.clone(),
                expected: ExpectedRevision::Exact {
                    revision: installed.revision.clone(),
                },
            })?;
            tx.put(CatalogPut {
                key: slot.clone(),
                body: content(&payload, vec![]),
                expected: pending.map_or(ExpectedRevision::Absent {}, |row| {
                    ExpectedRevision::Exact {
                        revision: row.revision,
                    }
                }),
            })?;
            outcome(tx.commit(op, payload.digest.clone(), Some(payload)))?
                .changed
                .into_iter()
                .find(|row| row.key == slot)
                .ok_or(Error::Integrity)?
                .revision
        };
        let finish = || {
            link.publish(old, target)?;
            let payload = self.retain("migra.local_selection", &intent.next, native)?;
            let mut tx = self.view.begin(None, call(operation.clone()))?;
            tx.check(CatalogReadCondition {
                key: slot,
                expected: ExpectedRevision::Exact {
                    revision: pending_revision,
                },
            })?;
            tx.check(CatalogReadCondition {
                key: installed_key,
                expected: ExpectedRevision::Exact {
                    revision: installed.revision,
                },
            })?;
            tx.put(CatalogPut {
                key: key.clone(),
                body: content(&payload, vec![]),
                expected: expected_current,
            })?;
            let row = outcome(tx.commit(operation, payload.digest.clone(), Some(payload)))?
                .changed
                .into_iter()
                .find(|row| row.key == key)
                .ok_or(Error::Integrity)?;
            self.decode_selection(row, native)
        };
        let selected = finish().map_err(|_| Error::Unknown {
            operation_id: original,
            reconcile_key: "retry_exact_activation".into(),
        })?;
        Ok(NativeActivation {
            selected,
            previous,
            reused: already_reserved,
        })
    }

    fn verify_selected_files(
        &self,
        installed: &InstallationRecord,
        root: &Path,
        release: &ReleaseContext,
        native: &PlatformContext,
    ) -> Result<VerifiedInstallation, Error> {
        let verified =
            verify_cached_release(&self.state, &installed.version, installed.target, release)
                .map_err(|_| Error::Unavailable)?;
        let summary = verified.summary();
        if summary.manifest_ref.digest != installed.release_manifest_ref.digest
            || summary.executable.digest != installed.executable_digest
        {
            return Err(Error::Integrity);
        }
        let platform = verified
            .manifest()
            .platforms
            .iter()
            .find(|platform| platform.target == installed.target)
            .ok_or(Error::Integrity)?;
        let name = installation_name(summary)?;
        if absolute(&root.join(&name).join(&platform.executable_member.0))?
            != installed.executable_path
        {
            return Err(Error::Integrity);
        }
        let dir = Directory::open(RootOpen {
            path: native_path(root.as_os_str()),
            mode: RootMode::ExistingReadOnly,
            ctx: context(native),
        })?;
        let root = ManagedDirectory::admit(dir, native)?;
        let directory = root.open_private_child(&name, RootMode::ExistingReadOnly, native)?;
        let manifest = crate::release_selection::canonical_manifest(
            verified.manifest(),
            &summary.manifest_ref,
        )
        .map_err(|_| Error::Integrity)?;
        crate::native_materialization::verify_existing(
            &directory,
            &platform.members,
            &manifest,
            native,
        )?;
        #[cfg(unix)]
        return Ok(());
        #[cfg(windows)]
        {
            let selector = platform
                .members
                .iter()
                .find(|member| member.role == ArchiveMemberRole::Selector)
                .ok_or(Error::Integrity)?
                .clone();
            Ok(VerifiedInstallation {
                directory,
                selector,
            })
        }
    }
}
