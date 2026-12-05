//! User-initiated updates of the managed default installation.
use crate::{
    ParsedInvocation, environment_outcome::Progress, initialization_command::Publications,
    pipeline, session::RuntimeFailure, text,
};
use migra_contracts::{
    self as w, ArtifactRef, BlobRef, DiagnosticOrigin, Digest, EffectStatus, OpaqueId, Phase,
    Program,
    cli::{CommandData, CommandInput, UpdateData, UpdateInput},
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode, ContractCodec},
    diagnostic_archive::DiagnosticArchive,
    diagnostics::DiagnosticCatalog,
    registry::BuiltinRegistry,
    release::{ExactVersion, FullCommitId, InstallBundle, ReleaseAssetRole},
    text::{TextPresentationContext, TextProfile},
};
use migra_core::ErrorCode;
use migra_platform::{
    NativeOperationId, PlatformContext, PlatformErrorCode, RootMode, RootOpen,
    local::{Directory, catalog::ManagedDirectory},
    paths::native_path,
    startup,
};
use migra_release::{
    ReleaseContext,
    native_installation::{InstallCatalog, InstallCatalogError},
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

const INDEX_URL: &str = "https://jinyongp.dev/migra/update.json";
const DOWNLOAD_ROOT: &str = "https://github.com/jinyongp/migra/releases/download";
const METADATA_LIMIT: u64 = 1024 * 1024;
const ASSET_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateManifest {
    format_revision: u32,
    product: String,
    version: ExactVersion,
    commit: FullCommitId,
    manifest: ArtifactRef,
    targets: BTreeMap<String, BlobRef>,
}

struct Failure {
    code: ErrorCode,
    boundary: &'static str,
    effect: EffectStatus,
}

impl Failure {
    fn at(code: ErrorCode, boundary: &'static str) -> Self {
        Self {
            code,
            boundary,
            effect: EffectStatus::None,
        }
    }

    fn catalog(error: InstallCatalogError) -> Self {
        use migra_contracts::storage::CatalogErrorCode;
        let code = match &error {
            InstallCatalogError::Catalog(code) => crate::local_errors::catalog(code),
            InstallCatalogError::Conflict => ErrorCode::Conflict,
            InstallCatalogError::Integrity => ErrorCode::IntegrityFailed,
            InstallCatalogError::Native(PlatformErrorCode::Busy) => ErrorCode::Conflict,
            _ => ErrorCode::Unavailable,
        };
        let boundary = match &error {
            InstallCatalogError::Catalog(CatalogErrorCode::UnsupportedProfile) => {
                "update.catalog-profile"
            }
            _ => "update.default-installation",
        };
        let mut failure = Self::at(code, boundary);
        if matches!(error, InstallCatalogError::Unknown { .. }) {
            failure.effect = EffectStatus::Unknown;
        }
        failure
    }

    fn metadata() -> Self {
        Self::at(ErrorCode::IntegrityFailed, "update.release-metadata")
    }
}

pub fn execute<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    codec: &impl ContractCodec,
    invocation: ParsedInvocation,
    invocation_id: OpaqueId,
    catalog: Arc<DiagnosticCatalog>,
    presentation: &TextPresentationContext,
) -> Result<pipeline::StaticResult, RuntimeFailure> {
    let unavailable = |invocation: ParsedInvocation| RuntimeFailure::Admission {
        invocation: Box::new(invocation),
        failure: Box::new(CodecFailure::from(CodecErrorCode::UnresolvedSchema).into()),
    };
    let Ok(engine) = w::classifier::AssessmentEngine::builtin() else {
        return Err(unavailable(invocation));
    };
    let mut facts =
        catalog.input_facts(invocation_id.clone(), Program::Migra, vec!["update".into()]);
    facts.origin = DiagnosticOrigin::Builtin {
        component: "migra-cli.update".into(),
    };
    let Ok(publications) = Publications::new(
        catalog,
        Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
        facts,
    ) else {
        return Err(unavailable(invocation));
    };
    let CommandInput::Update(request) = &invocation.request else {
        return Err(unavailable(invocation));
    };
    let result = if invocation.options.project.is_some() || invocation.options.config.is_some() {
        Err(Failure::at(
            ErrorCode::InvalidInput,
            "update.installation-scope",
        ))
    } else {
        update(&request.body, &invocation_id)
    };
    let (data, effect, error, headline) = match result {
        Ok(data) => {
            let headline = if data.changed {
                format!(
                    "Updated Migra from {} to {}.",
                    data.previous_version.0, data.version.0
                )
            } else {
                format!("Migra {} is up to date.", data.version.0)
            };
            let effect = if data.changed {
                EffectStatus::Complete
            } else {
                EffectStatus::None
            };
            (
                Some(CommandData::Update(Box::new(data))),
                effect,
                None,
                headline,
            )
        }
        Err(failure) => {
            let headline = if failure.effect == EffectStatus::Unknown {
                "The update result is unknown. Run migra update again."
            } else if failure.boundary == "update.homebrew" {
                "Upgrade this installation with brew upgrade jinyongp/tap/migra."
            } else {
                "Migra could not update."
            };
            (None, failure.effect, Some(failure), headline.into())
        }
    };
    let diagnostics = error.as_ref().map_or_else(Vec::new, |failure| {
        let mut issuer = publications.clone();
        issuer.error_phase = if failure.effect == EffectStatus::None {
            Phase::Observation
        } else {
            Phase::Materialization
        };
        let error = issuer.error(failure.code, failure.boundary);
        issuer.wire(&error)
    });
    let progress = Progress {
        effect: Some(effect),
        completed: data.is_some(),
        observing_original: data.is_some() && effect == EffectStatus::None,
        ..Default::default()
    };
    let facts = progress.facts(
        true,
        data.is_some(),
        error
            .as_ref()
            .map(|failure| (failure.code, Phase::Materialization)),
        publications.failed.load(Ordering::Acquire),
    );
    let messages = text::diagnostic_messages(&diagnostics);
    let outcome = migra_app::UseCaseResult::assess(&engine, facts, data, diagnostics, vec![])
        .expect("update responsibility facts");
    let assessment = outcome.assessment();
    let transcript = text::summary(
        &text::Summary {
            profile: TextProfile::Summary,
            status: text::status(assessment.outcome, assessment.effect_status),
            headline: &headline,
            context: None,
            consequences: &[],
            diagnostics: &messages,
            action: None,
        },
        &invocation.options,
        presentation,
    );
    pipeline::prepare_application(
        registry,
        codec,
        &invocation,
        outcome,
        pipeline::ApplicationPresentation {
            transcript: Some(transcript),
            result_receipt: None,
        },
        pipeline::Presentation {
            invocation_id,
            context: presentation,
        },
        &engine,
    )
    .map_err(RuntimeFailure::Reporting)
}

fn update(input: &UpdateInput, id: &OpaqueId) -> Result<UpdateData, Failure> {
    #[cfg(unix)]
    if crate::homebrew::package_directory().is_some() {
        return Err(Failure::at(ErrorCode::Unsupported, "update.homebrew"));
    }
    let unavailable = || Failure::at(ErrorCode::Unavailable, "update.default-installation");
    let installed_state = std::env::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or_else(unavailable)?
        .join(".migra");
    let native = || PlatformContext {
        operation_id: NativeOperationId(id.0.as_bytes().to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: ASSET_LIMIT,
        max_write_bytes: ASSET_LIMIT,
        max_entries: 512,
        max_processes: 1,
    };
    let release = ReleaseContext::installation(id).map_err(|_| unavailable())?;
    let root = Directory::open(RootOpen {
        path: native_path(installed_state.as_os_str()),
        mode: RootMode::ExistingReadWrite,
        ctx: native(),
    })
    .map_err(|_| unavailable())?;
    let native = native();
    let state = Arc::new(ManagedDirectory::admit(root, &native).map_err(|_| unavailable())?);
    let mut catalog =
        InstallCatalog::open(Arc::clone(&state), true, false, &native).map_err(Failure::catalog)?;
    let (selected, installed) = catalog
        .selected_installation(&native)
        .map_err(Failure::catalog)?
        .ok_or_else(unavailable)?;
    if let Some((_, restored)) = catalog
        .resume_pending_activation(&release, &native)
        .map_err(Failure::catalog)?
    {
        return Ok(UpdateData {
            previous_version: installed.version,
            version: restored.version,
            executable_digest: restored.executable_digest,
            changed: true,
        });
    }
    drop(catalog);
    let source = Source::new(input)?;
    let manifest = source.manifest()?;
    let current = semver::Version::parse(&installed.version.0).map_err(|_| unavailable())?;
    let offered = semver::Version::parse(&manifest.version.0).map_err(|_| Failure::metadata())?;
    if manifest.format_revision != 1
        || manifest.product != "migra"
        || !offered.pre.is_empty()
        || !offered.build.is_empty()
    {
        return Err(Failure::metadata());
    }
    if offered == current {
        if manifest.manifest.digest != selected.release_manifest_ref.digest {
            return Err(Failure::metadata());
        }
        let mut catalog = InstallCatalog::open(Arc::clone(&state), true, false, &native)
            .map_err(Failure::catalog)?;
        let current = catalog
            .selected_installation(&native)
            .map_err(Failure::catalog)?
            .ok_or_else(unavailable)?;
        if current.0 != selected {
            return Err(Failure::at(ErrorCode::Conflict, "update.default-selection"));
        }
        catalog
            .retain_installed_schema(&installed, &release, &native)
            .map_err(Failure::catalog)?;
        return Ok(UpdateData {
            previous_version: installed.version.clone(),
            version: installed.version,
            executable_digest: installed.executable_digest,
            changed: false,
        });
    }
    if offered.cmp_precedence(&current).is_lt() {
        return Err(Failure::at(ErrorCode::Conflict, "update.stable-version"));
    }
    let staged = Staging::new(&state, &installed_state, &native)?;
    let expected = source.stage(&manifest, &staged.0)?;
    let installer = staged.0.join(&expected.installer.filename.0);
    #[cfg(windows)]
    let installer = {
        let executable = staged.0.join("migra-install.exe");
        if installer != executable {
            let unavailable = |_| Failure::at(ErrorCode::Unavailable, "update.staged-installer");
            let mut original = File::open(installer).map_err(unavailable)?;
            let mut output = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&executable)
                .map_err(unavailable)?;
            std::io::copy(&mut original, &mut output).map_err(unavailable)?;
            output.sync_all().map_err(unavailable)?;
        }
        executable
    };
    let status = Command::new(installer)
        .args(["install", "--update", "--bundle"])
        .arg(staged.0.join("bundle.json"))
        .args([
            "--bundle-sha256",
            &expected.bundle.digest.0,
            "--if-revision",
            &selected.revision.0,
            "--no-input",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| Failure::at(ErrorCode::Unavailable, "update.native-installer"))?;
    let observe_update = || {
        let catalog =
            InstallCatalog::open(state, false, false, &native).map_err(Failure::catalog)?;
        let (default, record) = catalog
            .selected_installation(&native)
            .map_err(Failure::catalog)?
            .ok_or_else(unavailable)?;
        if default.release_manifest_ref.digest != manifest.manifest.digest
            || record.version != manifest.version
        {
            return Err(Failure::at(ErrorCode::Conflict, "update.default-selection"));
        }
        Ok(UpdateData {
            previous_version: installed.version,
            version: record.version,
            executable_digest: record.executable_digest,
            changed: true,
        })
    };
    let observed = observe_update();
    if observed.is_ok() {
        return observed;
    }
    let mut failure = match status.code() {
        Some(3) => Failure::at(ErrorCode::Denied, "update.native-installer"),
        Some(4) => Failure::at(ErrorCode::Conflict, "update.default-selection"),
        Some(0 | 6) | None => Failure::at(ErrorCode::Unavailable, "update.default-selection"),
        _ => Failure::at(ErrorCode::Unavailable, "update.native-installer"),
    };
    if matches!(status.code(), Some(0 | 6) | None) {
        failure.effect = EffectStatus::Unknown;
    }
    Err(failure)
}

enum Source {
    Official(ureq::Agent),
    Local { root: PathBuf, digest: Digest },
}

struct StagedBundle<'a> {
    bundle: &'a BlobRef,
    installer: w::release::ReleaseAsset,
}

impl Source {
    fn new(input: &UpdateInput) -> Result<Self, Failure> {
        match (&input.assets_dir, &input.update_sha256) {
            (Some(directory), Some(digest)) => Ok(Self::Local {
                root: std::path::absolute(directory).map_err(|_| Failure::metadata())?,
                digest: digest.clone(),
            }),
            (None, None) => {
                let tls = ureq::tls::TlsConfig::builder()
                    .unversioned_rustls_crypto_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .build();
                let agent = ureq::Agent::config_builder()
                    .proxy(None)
                    .https_only(true)
                    .tls_config(tls)
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .timeout_global(Some(Duration::from_secs(180)))
                    .build()
                    .into();
                Ok(Self::Official(agent))
            }
            _ => Err(Failure::at(
                ErrorCode::InvalidInput,
                "update.offline-source",
            )),
        }
    }

    fn manifest(&self) -> Result<UpdateManifest, Failure> {
        let mut reader: Box<dyn Read> = match self {
            Self::Official(agent) => fetch(agent, INDEX_URL, false)?,
            Self::Local { root, .. } => open_asset(root, "update.json")?,
        };
        let mut bytes = Vec::new();
        reader
            .by_ref()
            .take(METADATA_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Failure::at(ErrorCode::Unavailable, "update.release-index"))?;
        if bytes.len() as u64 > METADATA_LIMIT
            || matches!(self, Self::Local { digest, .. } if &w::codec::sha256(&bytes) != digest)
        {
            return Err(Failure::metadata());
        }
        let json = w::codec::parse_json(&bytes, &crate::build_artifacts::limits())
            .map_err(|_| Failure::metadata())?;
        serde_json::from_value(json).map_err(|_| Failure::metadata())
    }

    fn stage<'a>(
        &self,
        offer: &'a UpdateManifest,
        directory: &Path,
    ) -> Result<StagedBundle<'a>, Failure> {
        let target = migra_release::host_target()
            .ok_or_else(|| Failure::at(ErrorCode::Unsupported, "update.native-target"))?;
        let name = env!("MIGRA_BUILD_TARGET");
        let bundle = offer.targets.get(name).ok_or_else(Failure::metadata)?;
        if length(bundle)? > METADATA_LIMIT {
            return Err(Failure::metadata());
        }
        let path = directory.join("bundle.json");
        self.copy(
            &offer.version,
            &format!("{name}-bundle.json"),
            bundle,
            &path,
        )?;
        let descriptor: InstallBundle =
            serde_json::from_reader(File::open(&path).map_err(|_| Failure::metadata())?)
                .map_err(|_| Failure::metadata())?;
        if descriptor.format_revision != 2
            || descriptor.targets != [target]
            || descriptor.manifest_ref != offer.manifest
            || descriptor.release_manifest.version != offer.version
            || descriptor.release_manifest.source.commit != offer.commit
            || descriptor.assets.len() > 128
        {
            return Err(Failure::metadata());
        }
        let platform = descriptor
            .release_manifest
            .platforms
            .into_iter()
            .find(|platform| platform.target == target)
            .ok_or_else(Failure::metadata)?;
        let mut remaining = ASSET_LIMIT - length(bundle)?;
        let mut names = BTreeSet::new();
        for asset in &descriptor.assets {
            let name = &asset.path.0;
            if !valid_name(name) || name == "bundle.json" || !names.insert(name) {
                return Err(Failure::metadata());
            }
            remaining = remaining
                .checked_sub(length(&asset.blob)?)
                .ok_or_else(Failure::metadata)?;
            let path = directory.join(name);
            self.copy(&offer.version, name, &asset.blob, &path)?;
            if asset.role == ReleaseAssetRole::Installer {
                if *name != platform.installer.filename.0 || asset.blob != platform.installer.blob {
                    return Err(Failure::metadata());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                        .map_err(|_| Failure::at(ErrorCode::Unavailable, "update.staging"))?;
                }
            }
        }
        if !valid_name(&platform.installer.filename.0)
            || !descriptor
                .assets
                .iter()
                .any(|asset| asset.role == ReleaseAssetRole::Installer)
        {
            return Err(Failure::metadata());
        }
        Ok(StagedBundle {
            bundle,
            installer: platform.installer,
        })
    }

    fn copy(
        &self,
        version: &ExactVersion,
        name: &str,
        expected: &BlobRef,
        path: &Path,
    ) -> Result<(), Failure> {
        let mut input = match self {
            Self::Official(agent) => fetch(
                agent,
                &format!("{DOWNLOAD_ROOT}/v{}/{name}", version.0),
                true,
            )?,
            Self::Local { root, .. } => open_asset(root, name)?,
        };
        let io = |_| Failure::at(ErrorCode::Unavailable, "update.staged-asset");
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut output = options.open(path).map_err(io)?;
        let length = length(expected)?;
        let mut remaining = length;
        let mut digest = Sha256::new();
        let mut bytes = [0u8; 65536];
        while remaining != 0 {
            let request = remaining.min(bytes.len() as u64) as usize;
            let read = input.read(&mut bytes[..request]).map_err(io)?;
            if read == 0 {
                return Err(Failure::metadata());
            }
            digest.update(&bytes[..read]);
            output.write_all(&bytes[..read]).map_err(io)?;
            remaining -= read as u64;
        }
        let mut actual = String::from("sha256:");
        for byte in digest.finalize() {
            write!(&mut actual, "{byte:02x}").expect("String write");
        }
        if input.read(&mut bytes[..1]).map_err(io)? != 0 || actual != expected.digest.0 {
            return Err(Failure::metadata());
        }
        output.sync_all().map_err(io)
    }
}

fn valid_name(name: &str) -> bool {
    name.len() <= 120
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn length(blob: &BlobRef) -> Result<u64, Failure> {
    blob.byte_length
        .0
        .parse()
        .ok()
        .filter(|size| (1..=ASSET_LIMIT).contains(size))
        .ok_or_else(Failure::metadata)
}

fn open_asset(root: &Path, name: &str) -> Result<Box<dyn Read>, Failure> {
    let path = root.join(name);
    if !path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
    {
        return Err(Failure::at(ErrorCode::Unavailable, "update.offline-asset"));
    }
    File::open(path)
        .map(|file| Box::new(file) as Box<dyn Read>)
        .map_err(|_| Failure::at(ErrorCode::Unavailable, "update.offline-asset"))
}

fn fetch(agent: &ureq::Agent, initial: &str, asset: bool) -> Result<Box<dyn Read>, Failure> {
    let unavailable = || Failure::at(ErrorCode::Unavailable, "update.official-release");
    let mut url = initial.to_owned();
    for _ in 0..4 {
        let response = agent.get(&url).call().map_err(|_| unavailable())?;
        if response.status().as_u16() == 200 {
            return Ok(Box::new(response.into_body().into_reader()));
        }
        if !asset || !response.status().is_redirection() {
            return Err(unavailable());
        }
        let next = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(unavailable)?;
        let origin = next
            .strip_prefix("https://")
            .and_then(|url| url.split('/').next());
        if !matches!(
            origin,
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
        ) {
            return Err(unavailable());
        }
        url = next.to_owned();
    }
    Err(unavailable())
}

struct Staging(PathBuf);

impl Staging {
    fn new(state: &ManagedDirectory, path: &Path, ctx: &PlatformContext) -> Result<Self, Failure> {
        let unavailable = || Failure::at(ErrorCode::Unavailable, "update.staging");
        let mut entropy = [0u8; 32];
        startup::random_bytes(&mut entropy, ctx).map_err(|_| unavailable())?;
        let name = format!("update-{}", &w::codec::sha256(&entropy).0[7..]);
        state
            .open_private_child(&name, RootMode::CreatePrivateIfAbsent, ctx)
            .map_err(|_| unavailable())?;
        Ok(Self(path.join(name)))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
