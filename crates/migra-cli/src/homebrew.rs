//! Retain the verified Homebrew runtime on first use by a project writer.
use crate::{initialization_command::Publications, lock_command};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    OpaqueId,
    release::{ExactVersion, NativeTarget},
    storage::CatalogErrorCode,
};
use migra_core::ErrorCode;
use migra_host::local_roots::RegisteredLocalRoots;
use migra_platform::{local::executable::RunningImage, read_only::ReadOnlyTypes};
use migra_release::{
    CachedReleaseError, ReleaseContext, VerifiedReleaseToken,
    native_installation::{InstallCatalog, InstallCatalogError},
    verify_packaged_release,
};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(crate) fn package_directory() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?.canonicalize().ok()?;
    let libexec = executable.parent()?;
    let package = libexec.join("migra-release");
    (libexec.file_name() == Some(OsStr::new("libexec")) && package.is_dir()).then_some(package)
}

fn release_context(call: &CallContext) -> ReleaseContext {
    ReleaseContext {
        correlation_id: call.correlation_id.clone(),
        deadline: call.deadline,
        budget: call.budget.clone(),
    }
}

pub(crate) fn observe(
    package: &Path,
    roots: &RegisteredLocalRoots,
    version: &ExactVersion,
    target: NativeTarget,
    image: &RunningImage,
    call: &CallContext,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError> {
    verify_packaged_release(
        package,
        roots.state(),
        version,
        target,
        image,
        &release_context(call),
    )
    .map(|verified| verified.into_verified_release())
}

pub(crate) fn retain_if_needed(
    package: &Path,
    roots: &RegisteredLocalRoots,
    cached: Result<VerifiedReleaseToken<ReadOnlyTypes>, CachedReleaseError>,
    version: &ExactVersion,
    target: NativeTarget,
    call: &CallContext,
    publications: &Publications,
) -> Result<VerifiedReleaseToken<ReadOnlyTypes>, PortError> {
    let unavailable = || publications.error(ErrorCode::Unavailable, "lock.homebrew-package");
    let failed = |error: InstallCatalogError| {
        let code = match error {
            InstallCatalogError::Catalog(code) => crate::local_errors::catalog(&code),
            InstallCatalogError::Native(code) => crate::local_errors::native(&code),
            InstallCatalogError::Conflict => ErrorCode::Conflict,
            InstallCatalogError::Integrity => ErrorCode::IntegrityFailed,
            _ => ErrorCode::Unavailable,
        };
        publications.error(code, "lock.homebrew-installation")
    };
    let state = roots.state();
    let id = OpaqueId(call.correlation_id.as_str().into());
    let native = || {
        let mut context = crate::local_initialization::native(call);
        context.max_entries = 512;
        context.max_read_bytes = 512 * 1024 * 1024;
        context.max_write_bytes = 512 * 1024 * 1024;
        context
    };

    match cached {
        Ok(verified) => {
            let identity = verified.runtime_identity(1).map_err(|_| unavailable())?;
            match InstallCatalog::open(Arc::clone(state), false, false, &native()) {
                Ok(catalog)
                    if catalog
                        .runtime_available(identity.requirement(), &id)
                        .map_err(failed)? =>
                {
                    return Ok(verified);
                }
                Ok(_) | Err(InstallCatalogError::Catalog(CatalogErrorCode::Missing)) => {}
                Err(error) => return Err(failed(error)),
            }
        }
        Err(CachedReleaseError::Missing) => {}
        Err(error) => return Err(lock_command::cache_failure(publications, &error)),
    }

    let image = RunningImage::observe(&native()).map_err(|_| unavailable())?;
    let release = release_context(call);
    let verified = verify_packaged_release(package, state, version, target, &image, &release)
        .map_err(|error| lock_command::cache_failure(publications, &error))?;
    let verified = verified
        .retain(state, &native(), &release)
        .map_err(|error| failed(error.into()))?;
    InstallCatalog::open(Arc::clone(state), true, true, &native())
        .and_then(|mut catalog| catalog.retain_packaged_runtime(&verified, &native()))
        .map_err(failed)?;
    Ok(verified)
}
