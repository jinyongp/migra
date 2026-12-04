//! Hash the retained file backing the running Windows image. The filename
//! only locates a candidate, and the kernel compares the two mappings.
use super::*;

pub struct RunningImage {
    sha256: Sha256Bytes,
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
        Ok(Self { sha256 })
    }

    pub fn sha256(&self) -> &Sha256Bytes {
        &self.sha256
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
