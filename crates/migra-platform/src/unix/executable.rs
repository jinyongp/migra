//! Exact native executable bytes copied into a sealed anonymous file. Keeping
//! the verified source fd open alone would not prevent in-place modification.
use super::*;
use std::os::fd::AsRawFd;

pub struct SealedExecutable {
    file: File,
    digest: Sha256Bytes,
    length: u64,
}
impl ExecutableHandle for SealedExecutable {}
impl SealedExecutable {
    pub fn sha256(&self) -> &Sha256Bytes {
        &self.digest
    }
    pub fn byte_length(&self) -> u64 {
        self.length
    }
    /// Internal launch composition keeps this handle alive through exec. Never
    /// persist this process-local path or reopen the original source pathname.
    pub(crate) fn launch_path(&self) -> std::path::PathBuf {
        format!("/proc/self/fd/{}", self.file.as_raw_fd()).into()
    }
}
fn context(ctx: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        deadline_monotonic_ns: ctx.deadline_monotonic_ns,
        max_read_bytes: ctx.max_read_bytes,
        max_write_bytes: ctx.max_write_bytes,
        max_entries: ctx.max_entries,
        max_processes: ctx.max_processes,
    }
}
fn admit(request: &ExecutableOpen) -> Result<(), PlatformError> {
    live(&request.ctx, PlatformPhase::BeforeOpen)?;
    if request.expected_length < 4 {
        return Err(error(
            &request.ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    if request.expected_length > request.ctx.max_read_bytes
        || request.expected_length > request.ctx.max_write_bytes
    {
        return Err(error(
            &request.ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::BeforeOpen,
            false,
        ));
    }
    Ok(())
}
impl Directory {
    /// ELF only: scripts need an interpreter closure and cannot inherit this
    /// anonymous CLOEXEC fd through a shebang lookup. No shell fallback exists.
    pub fn seal_executable(
        &self,
        request: ExecutableOpen,
    ) -> Result<SealedExecutable, PlatformError> {
        admit(&request)?;
        let ctx = request.ctx;
        let source = self.read(ReadOpen {
            relative: request.relative,
            expected_identity: None,
            max_bytes: request.expected_length,
            ctx: context(&ctx),
        })?;
        if source.observe()?.byte_length != request.expected_length {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let fd = fs::memfd_create(
            "migra-executable",
            fs::MemfdFlags::CLOEXEC | fs::MemfdFlags::ALLOW_SEALING,
        )
        .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, false))?;
        let file: File = fd.into();
        let mut digest = Sha256::new();
        let mut offset = 0;
        while offset < request.expected_length {
            live(&ctx, PlatformPhase::Staged)?;
            let chunk = source.read_chunk(NativeReadRange {
                offset,
                max_bytes: (request.expected_length - offset).min(65536),
            })?;
            if chunk.offset != offset
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > request.expected_length - offset
            {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            if offset == 0 && !chunk.bytes.starts_with(b"\x7fELF") {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::Unsupported,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            file.write_all_at(&chunk.bytes, offset)
                .map_err(|e| io_error(&ctx, e, PlatformPhase::Staged, false))?;
            digest.update(&chunk.bytes);
            offset += chunk.bytes.len() as u64;
        }
        let digest: Sha256Bytes = digest.finalize().into();
        if digest != request.expected_sha256 {
            return Err(error(
                &ctx,
                PlatformErrorCode::Corrupt,
                PlatformPhase::Staged,
                false,
            ));
        }
        // Recheck the source while still opened. The sealed image remains exact
        // even if the original file or pathname changes after this point.
        source.sync_snapshot()?;
        fs::fchmod(&file, Mode::RUSR | Mode::XUSR)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, false))?;
        let seals = fs::SealFlags::WRITE
            | fs::SealFlags::SHRINK
            | fs::SealFlags::GROW
            | fs::SealFlags::SEAL;
        fs::fcntl_add_seals(&file, seals)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, false))?;
        if !fs::fcntl_get_seals(&file)
            .map_err(|e| native_error(&ctx, e, PlatformPhase::Staged, false))?
            .contains(seals)
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Staged,
                false,
            ));
        }
        live(&ctx, PlatformPhase::Staged)?;
        Ok(SealedExecutable {
            file,
            digest,
            length: offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn executable_size_and_copy_budget_fail_before_any_native_open() {
        let mut request = ExecutableOpen {
            relative: RelativePath { segments: vec![] },
            expected_sha256: [0; 32],
            expected_length: 5,
            ctx: PlatformContext {
                operation_id: NativeOperationId(vec![1]),
                deadline_monotonic_ns: None,
                max_read_bytes: 4,
                max_write_bytes: 5,
                max_entries: 1,
                max_processes: 1,
            },
        };
        assert!(
            matches!(admit(&request), Err(error) if error.code == PlatformErrorCode::BudgetExceeded)
        );
        request.ctx.max_read_bytes = 5;
        request.ctx.max_write_bytes = 4;
        assert!(
            matches!(admit(&request), Err(error) if error.code == PlatformErrorCode::BudgetExceeded)
        );
        request.ctx.max_write_bytes = 5;
        request.expected_length = 3;
        assert!(
            matches!(admit(&request), Err(error) if error.code == PlatformErrorCode::Unsupported)
        );
    }
}
