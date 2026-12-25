//! Process-local discovery primitives. The executable path observation on
//! macOS and Windows is for local build reporting, outside release admission.
#[cfg(not(target_os = "linux"))]
use crate::{PlatformContext, PlatformError, Sha256Bytes};

#[cfg(target_os = "linux")]
pub use crate::unix::{executable::running_image_digest as local_image_digest, random_bytes};
#[cfg(unix)]
pub use crate::unix::{monotonic_ns, terminal_columns};

/// Runs a whole program and returns `None` when it panicked. The panic text,
/// its source location and a backtrace may come from any dependency, so none of
/// them is printed; the caller reports the stop in its own words. The hook must
/// not write: another thread can panic while `run` holds the output locks.
pub fn contain_panics<T>(run: impl FnOnce() -> T) -> Option<T> {
    std::panic::set_hook(Box::new(|_| {}));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).ok()
}

#[cfg(windows)]
pub fn monotonic_ns() -> u64 {
    use std::{sync::OnceLock, time::Instant};
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[cfg(windows)]
pub fn terminal_columns(_: impl std::io::IsTerminal) -> Option<u16> {
    None
}

#[cfg(not(target_os = "linux"))]
mod local {
    use super::*;
    use crate::{NativeOperationId, PlatformErrorCode as Code, PlatformPhase};
    use sha2::{Digest, Sha256};
    use std::io::Read;

    fn error(ctx: &PlatformContext, code: Code, phase: PlatformPhase) -> PlatformError {
        PlatformError {
            code,
            phase,
            os_code: None,
            operation_id: NativeOperationId(ctx.operation_id.0.clone()),
            may_have_mutated: false,
        }
    }

    fn live(ctx: &PlatformContext, phase: PlatformPhase) -> Result<(), PlatformError> {
        if ctx.operation_id.0.is_empty() {
            return Err(error(ctx, Code::Internal, phase));
        }
        if ctx
            .deadline_monotonic_ns
            .is_some_and(|deadline| monotonic_ns() >= deadline)
        {
            return Err(error(ctx, Code::Deadline, phase));
        }
        Ok(())
    }

    pub fn random_bytes(bytes: &mut [u8], ctx: &PlatformContext) -> Result<(), PlatformError> {
        let phase = PlatformPhase::BeforeOpen;
        if bytes.is_empty() || bytes.len() > 4096 || bytes.len() as u64 > ctx.max_read_bytes {
            return Err(error(ctx, Code::BudgetExceeded, phase));
        }
        live(ctx, phase)?;
        getrandom::fill(bytes).map_err(|_| error(ctx, Code::Io, phase))?;
        live(ctx, phase)
    }

    pub fn local_image_digest(ctx: &PlatformContext) -> Result<Sha256Bytes, PlatformError> {
        live(ctx, PlatformPhase::BeforeOpen)?;
        let phase = PlatformPhase::Opened;
        let io = |_| error(ctx, Code::Io, phase);
        let path = std::env::current_exe().map_err(io)?;
        let mut file = crate::input::open_explicit(&path).map_err(io)?;
        let before = file.metadata().map_err(io)?;
        if !before.is_file() || before.len() > ctx.max_read_bytes || ctx.max_read_bytes == 0 {
            return Err(error(ctx, Code::BudgetExceeded, phase));
        }
        let mut digest = Sha256::new();
        let mut buffer = [0; 65536];
        let mut total = 0u64;
        loop {
            live(ctx, phase)?;
            let read = match file.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result.map_err(io)?,
            };
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > ctx.max_read_bytes {
                return Err(error(ctx, Code::BudgetExceeded, phase));
            }
            digest.update(&buffer[..read]);
        }
        let after = file.metadata().map_err(io)?;
        if total != before.len()
            || total != after.len()
            || before.modified().map_err(io)? != after.modified().map_err(io)?
        {
            return Err(error(ctx, Code::IdentityChanged, phase));
        }
        Ok(digest.finalize().into())
    }
}

#[cfg(not(target_os = "linux"))]
pub use local::{local_image_digest, random_bytes};
