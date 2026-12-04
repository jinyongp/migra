//! Windows default selection resolves a retained installation through the runtime catalog.
use super::{windows_entry::sha256_bytes, *};
use migra_platform::windows::{
    ResourceGuard,
    executable::{AdmittedProgram, RunningImage},
};
use std::ffi::OsString;

pub struct SelectedProgram {
    program: AdmittedProgram,
    _retention: ResourceGuard,
}

impl SelectedProgram {
    pub fn forward(self, arguments: impl IntoIterator<Item = OsString>) -> Result<i32, Error> {
        let Self {
            program,
            _retention,
        } = self;
        let result = program.forward(arguments);
        drop(_retention);
        result.map_err(Error::from)
    }
}

impl InstallCatalog {
    pub fn selected_program(
        &self,
        entry_path: &Path,
        image: &RunningImage,
        ctx: &PlatformContext,
    ) -> Result<SelectedProgram, Error> {
        let operation = OpaqueId("read-default-selection".into());
        let lock = sha256(b"migra selection/default");
        let _selection = self.state.acquire_resource_reader(&lock.0[7..], ctx)?;
        let selected = self
            .one(&selection_key(), &operation)?
            .ok_or(Error::Unavailable)?;
        let selected = self.decode_selection(selected, ctx)?;
        if selected.entry_path != absolute(entry_path)? {
            return Err(Error::Integrity);
        }
        let journal = self
            .one(
                &CatalogKey::Selection {
                    name: OpaqueId("default-pending".into()),
                },
                &operation,
            )?
            .ok_or(Error::Integrity)?;
        let CatalogBody::Content { payload, .. } = journal.body else {
            return Err(Error::Integrity);
        };
        let intent: SelectionIntent =
            self.open_record("migra.local_activation_intent", &payload, ctx)?;
        if intent.next.entry_path != selected.entry_path
            || &sha256_bytes(&intent.selector.digest)? != image.sha256()
        {
            return Err(Error::Integrity);
        }
        let row = self
            .one(
                &CatalogKey::Installation {
                    id: selected.installation_id,
                },
                &operation,
            )?
            .ok_or(Error::Unavailable)?;
        let CatalogBody::Content { references, .. } = &row.body else {
            return Err(Error::Integrity);
        };
        let [subject @ ResourceSubject::RuntimeBytes { requirement }] = references.as_slice()
        else {
            return Err(Error::Integrity);
        };
        if requirement.executable_digest != selected.executable_digest
            || requirement.release_manifest.digest != selected.release_manifest_ref.digest
        {
            return Err(Error::Integrity);
        }
        let subject = subject.clone();
        let record = self.decode_installation(row, ctx)?;
        if record.executable_digest != selected.executable_digest
            || record.release_manifest_ref != selected.release_manifest_ref
            || Some(record.target) != crate::host_target()
        {
            return Err(Error::Integrity);
        }
        let name = retained_object_name(&subject).map_err(|_| Error::Integrity)?;
        let objects = self
            .state
            .open_private_child("objects", RootMode::ExistingReadOnly, ctx)?;
        let retention = objects.acquire_resource_reader(&name[7..], ctx)?;
        self.require_active_runtime_pin(&subject, &record.installation_id, &operation)?;

        let root = Path::new(&record.install_root.0);
        let executable = Path::new(&record.executable_path.0);
        executable
            .strip_prefix(root)
            .map_err(|_| Error::Integrity)?;
        let name = executable.file_name().ok_or(Error::Integrity)?;
        let parent = executable.parent().ok_or(Error::Integrity)?;
        let root = Directory::open(RootOpen {
            path: native_path(parent.as_os_str()),
            mode: RootMode::ExistingReadOnly,
            ctx: context(ctx),
        })?;
        let root = ManagedDirectory::admit(root, ctx)?;
        let program = root.admit_program(
            Path::new(name),
            &sha256_bytes(&record.executable_digest)?,
            context(ctx),
        )?;
        Ok(SelectedProgram {
            program,
            _retention: retention,
        })
    }

    fn require_active_runtime_pin(
        &self,
        subject: &ResourceSubject,
        installation: &OpaqueId,
        operation: &OpaqueId,
    ) -> Result<(), Error> {
        let resource = self
            .one(
                &CatalogKey::Resource {
                    subject: subject.clone(),
                },
                operation,
            )?
            .ok_or(Error::Unavailable)?;
        if !matches!(resource.body, CatalogBody::Resource { value } if value.state == ResourceState::Available {})
        {
            return Err(Error::Unavailable);
        }
        let original = address("install", installation)?;
        let pin = address("installation-pin", &original)?;
        let retained = |record: CatalogRecord| {
            matches!(record.body, CatalogBody::Pin { value }
                if value.subject == *subject &&
                    matches!(value.state, migra_contracts::storage::PinState::Active { .. }
                        | migra_contracts::storage::PinState::Held { .. }))
        };
        if self
            .one(&CatalogKey::Pin { id: pin }, operation)?
            .is_some_and(retained)
        {
            return Ok(());
        }
        // Another installation of the same release may own the original
        // retained resource. Accept only a current pin for the exact subject.
        let pins = self.view.scan(CatalogScanRequest {
            namespace: CatalogNamespace::Pin,
            limit: 4096,
            cursor: None,
            ctx: call(typed(operation)?),
        })?;
        if pins.records.into_iter().any(retained) {
            Ok(())
        } else {
            Err(Error::Unavailable)
        }
    }
}
