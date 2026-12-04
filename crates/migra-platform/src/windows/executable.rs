//! Hash the retained file backing the running Windows image. The filename
//! only locates a candidate, and the kernel compares the two mappings.
use super::*;
use std::{ffi::OsString, os::windows::ffi::OsStringExt, process::Command};

pub struct SealedExecutable {
    _pins: Vec<File>,
    pub(super) file: OpenFile,
    pub(super) path: PathBuf,
    digest: Sha256Bytes,
}

impl ExecutableHandle for SealedExecutable {}

impl SealedExecutable {
    pub fn sha256(&self) -> &Sha256Bytes {
        &self.digest
    }

    pub fn byte_length(&self) -> u64 {
        self.file.initial.length
    }
}

impl Directory {
    pub fn seal_executable(
        &self,
        request: ExecutableOpen,
    ) -> Result<SealedExecutable, PlatformError> {
        let ctx = request.ctx;
        let phase = PlatformPhase::BeforeOpen;
        if request.expected_length < 2 {
            return Err(failure(&ctx, phase, PlatformErrorCode::Unsupported));
        }
        if request.expected_length > ctx.max_read_bytes.min(ctx.max_write_bytes) {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let mut pins = self.pin_path(&ctx)?;
        paths::validate_relative(&request.relative, paths::Encoding::Windows)
            .map_err(|_| failure(&ctx, phase, PlatformErrorCode::InvalidPath))?;
        if request.relative.segments.len() as u64 > ctx.max_entries {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let io = |cause| io_failure(&ctx, phase, cause);
        let mut path = self.path.clone();
        for segment in &request.relative.segments[..request.relative.segments.len() - 1] {
            let NativePath::Windows { utf16 } = segment else {
                return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
            };
            let next = migra_platform_sys::windows::pin_directory(
                pins.last().expect("the executable root is present"),
                utf16,
            )
            .map_err(io)?;
            attribute_check(&next).map_err(io)?;
            pins.push(next);
            path.push(OsString::from_wide(utf16));
        }
        let Some(NativePath::Windows { utf16 }) = request.relative.segments.last() else {
            return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
        };
        path.push(OsString::from_wide(utf16));
        let file = self.read(ReadOpen {
            relative: request.relative,
            expected_identity: None,
            max_bytes: request.expected_length,
            ctx: catalog::copy_context(&ctx),
        })?;
        file.require_private_mode(true)?;
        if file.initial.length != request.expected_length
            || file.digest()? != request.expected_sha256
        {
            return Err(failure(&ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        Ok(SealedExecutable {
            _pins: pins,
            file,
            path,
            digest: request.expected_sha256,
        })
    }
}

pub struct AdmittedProgram {
    _directory: catalog::ManagedDirectory,
    image: OpenFile,
    path: PathBuf,
}

impl catalog::ManagedDirectory {
    /// Pin the exact executable and the complete path used by CreateProcess.
    pub fn admit_program(
        self,
        relative: &Path,
        expected: &Sha256Bytes,
        ctx: PlatformContext,
    ) -> Result<AdmittedProgram, PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        if ctx.max_processes == 0 {
            return Err(failure(&ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let mut segments = Vec::new();
        for component in relative.components() {
            let std::path::Component::Normal(name) = component else {
                return Err(failure(&ctx, phase, PlatformErrorCode::InvalidPath));
            };
            segments.push(paths::native_path(name));
        }
        let path = self.resolved_path().join(relative);
        let image = self.read_file(ReadOpen {
            relative: RelativePath { segments },
            expected_identity: None,
            max_bytes: ctx.max_read_bytes,
            ctx,
        })?;
        image.require_private_mode(true)?;
        if &image.digest()? != expected {
            return Err(failure(&image.ctx, phase, PlatformErrorCode::Corrupt));
        }
        Ok(AdmittedProgram {
            _directory: self,
            image,
            path,
        })
    }
}

impl AdmittedProgram {
    pub fn forward(
        self,
        arguments: impl IntoIterator<Item = OsString>,
    ) -> Result<i32, PlatformError> {
        let phase = PlatformPhase::SpawnRequested;
        self.image.observe()?;
        let status = Command::new(&self.path)
            .args(arguments)
            .status()
            .map_err(|cause| io_failure(&self.image.ctx, phase, cause))?;
        status
            .code()
            .ok_or_else(|| failure(&self.image.ctx, phase, PlatformErrorCode::Io))
    }
}

pub struct RunningImage {
    sha256: Sha256Bytes,
    identity: NativeObjectKey,
}

impl RunningImage {
    pub fn observe(ctx: &PlatformContext) -> Result<Self, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let io = |cause| io_failure(ctx, phase, cause);
        let path = std::env::current_exe().map_err(io)?;
        let handle = open_input(&path).map_err(io)?;
        let initial = file_state(&handle, ctx)?;
        if initial.length == 0 || initial.length > ctx.max_read_bytes {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        if !migra_platform_sys::windows::matches_running_module(&handle).map_err(io)? {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        let file = OpenFile {
            handle,
            initial,
            ctx: catalog::copy_context(ctx),
            consumed: Cell::new(0),
        };
        let sha256 = file.digest()?;
        if !migra_platform_sys::windows::matches_running_module(&file.handle).map_err(io)? {
            return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
        }
        Ok(Self {
            sha256,
            identity: file.initial.identity,
        })
    }

    pub fn sha256(&self) -> &Sha256Bytes {
        &self.sha256
    }

    /// Confirm that a registered executable names this running file, including
    /// native aliases which spell its path differently.
    pub fn matches_path(&self, path: &Path, ctx: &PlatformContext) -> Result<bool, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let io = |cause| io_failure(ctx, phase, cause);
        let file = open_input(path).map_err(io)?;
        let actual = file_state(&file, ctx)?;
        Ok(actual.identity == self.identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_image_uses_the_mapped_main_module() {
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let context = PlatformContext {
            operation_id: NativeOperationId(b"windows-running-image".to_vec()),
            deadline_monotonic_ns: None,
            max_read_bytes: bytes.len() as u64,
            max_write_bytes: 0,
            max_entries: 128,
            max_processes: 0,
        };
        let expected: Sha256Bytes = Sha256::digest(bytes).into();
        let running = RunningImage::observe(&context).unwrap_or_else(|cause| {
            panic!(
                "running module: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        assert_eq!(running.sha256(), &expected);
    }
}
