//! Explicit user-selected input reads. These observations grant no store/root
//! authority and create no durable snapshot claim.
use crate::PlatformErrorCode;
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Debug)]
pub struct InputFailure {
    pub code: PlatformErrorCode,
    pub os_code: Option<i32>,
}
fn failed(code: PlatformErrorCode) -> InputFailure {
    InputFailure {
        code,
        os_code: None,
    }
}
fn io(error: std::io::Error) -> InputFailure {
    io_ref(&error)
}
fn io_ref(error: &std::io::Error) -> InputFailure {
    InputFailure {
        code: match error.kind() {
            std::io::ErrorKind::InvalidInput => PlatformErrorCode::InvalidPath,
            std::io::ErrorKind::NotFound => PlatformErrorCode::Missing,
            std::io::ErrorKind::PermissionDenied => PlatformErrorCode::PermissionDenied,
            std::io::ErrorKind::WouldBlock => PlatformErrorCode::Busy,
            _ => PlatformErrorCode::Io,
        },
        os_code: error.raw_os_error(),
    }
}
fn bounded(reader: &mut impl Read, maximum: u64) -> Result<Vec<u8>, InputFailure> {
    if maximum == 0 || maximum > 16 * 1024 * 1024 {
        return Err(failed(PlatformErrorCode::BudgetExceeded));
    }
    let mut bytes = Vec::new();
    reader
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > maximum {
        return Err(failed(PlatformErrorCode::BudgetExceeded));
    }
    Ok(bytes)
}

#[cfg(unix)]
pub(crate) fn open_explicit(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, open};
    // A replaced FIFO must not block, and children must not inherit the input.
    open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(std::fs::File::from)
    .map_err(Into::into)
}

#[cfg(windows)]
pub(crate) fn open_explicit(path: &Path) -> std::io::Result<std::fs::File> {
    use std::{
        fs::OpenOptions,
        os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Component, Prefix},
    };
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const SHARE_READ: u32 = 1;
    const SHARE_WRITE: u32 = 2;
    const SHARE_DELETE: u32 = 4;
    const TRAVERSE_ATTRIBUTES_SYNC: u32 = 0x0010_00a0;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const REPARSE_POINT: u32 = 0x0000_0400;
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let mut components = path.components().peekable();
    let Some(Component::Prefix(drive)) = components.next() else {
        return Err(invalid());
    };
    if !matches!(drive.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || components.next() != Some(Component::RootDir)
        || components.peek().is_none()
    {
        return Err(invalid());
    }
    let mut segments = Vec::new();
    for component in components {
        let Component::Normal(segment) = component else {
            return Err(invalid());
        };
        let relative = crate::RelativePath {
            segments: vec![crate::NativePath::Windows {
                utf16: segment.encode_wide().collect(),
            }],
        };
        crate::paths::validate_relative(&relative, crate::paths::Encoding::Windows)
            .map_err(|_| invalid())?;
        let Some(crate::NativePath::Windows { utf16 }) = relative.segments.into_iter().next()
        else {
            return Err(invalid());
        };
        segments.push(utf16);
    }
    let mut drive_root = drive.as_os_str().to_os_string();
    drive_root.push("\\");
    let mut current = OpenOptions::new()
        .access_mode(TRAVERSE_ATTRIBUTES_SYNC)
        .share_mode(SHARE_READ | SHARE_WRITE | SHARE_DELETE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(drive_root)?;
    if current.metadata()?.file_attributes() & REPARSE_POINT != 0 {
        return Err(invalid());
    }
    for (index, segment) in segments.iter().enumerate() {
        current = migra_platform_sys::windows::open_relative(
            &current,
            segment,
            index + 1 < segments.len(),
        )?;
        if current.metadata()?.file_attributes() & REPARSE_POINT != 0 {
            return Err(invalid());
        }
    }
    Ok(current)
}
pub struct ExplicitInputs<R> {
    cwd: Result<PathBuf, std::io::Error>,
    stdin: Mutex<Option<R>>,
}
impl<R: Read + Send> ExplicitInputs<R> {
    /// Cwd is frozen by the invocation host; later ambient chdir has no effect.
    pub fn new(cwd: PathBuf, stdin: R) -> Result<Self, InputFailure> {
        if !cwd.is_absolute() {
            return Err(failed(PlatformErrorCode::InvalidPath));
        }
        Ok(Self {
            cwd: Ok(cwd),
            stdin: Mutex::new(Some(stdin)),
        })
    }
    /// Freeze the host's single cwd observation without making discovery depend
    /// on its availability. Absolute files and stdin still work if a worktree
    /// was deleted; only relative resolution reports the original cwd failure.
    pub fn captured(cwd: std::io::Result<PathBuf>, stdin: R) -> Self {
        Self {
            cwd: cwd.and_then(|path| {
                if path.is_absolute() {
                    Ok(path)
                } else {
                    Err(std::io::ErrorKind::InvalidInput.into())
                }
            }),
            stdin: Mutex::new(Some(stdin)),
        }
    }
    pub fn path(&self, path: &Path) -> Result<PathBuf, InputFailure> {
        if path.as_os_str().is_empty() {
            return Err(failed(PlatformErrorCode::InvalidPath));
        }
        Ok(if path.is_absolute() {
            path.to_owned()
        } else {
            self.cwd.as_ref().map_err(io_ref)?.join(path)
        })
    }
    pub fn standard_input(&self, maximum: u64) -> Result<Vec<u8>, InputFailure> {
        // Claim before reading, including failure. A partial/failed read cannot
        // be restarted as a second JSON document or an interactive consumer.
        let mut reader = self
            .stdin
            .lock()
            .map_err(|_| failed(PlatformErrorCode::Internal))?
            .take()
            .ok_or_else(|| failed(PlatformErrorCode::Busy))?;
        bounded(&mut reader, maximum)
    }
    #[cfg(any(unix, windows))]
    pub fn file(&self, path: &Path, maximum: u64) -> Result<Vec<u8>, InputFailure> {
        if maximum == 0 || maximum > 16 * 1024 * 1024 {
            return Err(failed(PlatformErrorCode::BudgetExceeded));
        }
        let mut file = open_explicit(&self.path(path)?).map_err(io)?;
        if !file.metadata().map_err(io)?.is_file() {
            return Err(failed(PlatformErrorCode::InvalidPath));
        }
        bounded(&mut file, maximum)
    }
    #[cfg(not(any(unix, windows)))]
    pub fn file(&self, _: &Path, _: u64) -> Result<Vec<u8>, InputFailure> {
        Err(failed(PlatformErrorCode::Unsupported))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn invocation_path() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\invocation")
        } else {
            PathBuf::from("/invocation")
        }
    }
    #[test]
    fn unavailable_cwd_only_blocks_relative_paths_and_preserves_os_cause() {
        let inputs = ExplicitInputs::captured(
            Err(std::io::Error::from_raw_os_error(2)),
            Cursor::new(b"{}"),
        );
        assert_eq!(inputs.standard_input(2).unwrap(), b"{}");
        let absolute = if cfg!(windows) {
            r"C:\absolute\input.json"
        } else {
            "/absolute/input.json"
        };
        assert_eq!(
            inputs.path(Path::new(absolute)).unwrap(),
            Path::new(absolute)
        );
        let first = inputs.path(Path::new("relative.json")).unwrap_err();
        let second = inputs.path(Path::new("other.json")).unwrap_err();
        assert_eq!(first.code, PlatformErrorCode::Missing);
        assert_eq!(first.os_code, Some(2));
        assert_eq!(second.os_code, first.os_code);
    }
    #[test]
    fn captured_relative_cwd_never_becomes_ambient_path_authority() {
        let inputs = ExplicitInputs::captured(Ok(PathBuf::from("relative")), Cursor::new([]));
        assert_eq!(
            inputs.path(Path::new("input.json")).unwrap_err().code,
            PlatformErrorCode::InvalidPath
        );
    }
    #[test]
    fn failed_stdin_read_is_still_consumed_and_bound_to_one_invocation() {
        let inputs = ExplicitInputs::new(invocation_path(), Cursor::new(b"12345")).unwrap();
        assert_eq!(
            inputs.standard_input(4).unwrap_err().code,
            PlatformErrorCode::BudgetExceeded
        );
        assert_eq!(
            inputs.standard_input(8).unwrap_err().code,
            PlatformErrorCode::Busy
        );
        assert_eq!(
            inputs.path(Path::new("input.json")).unwrap(),
            invocation_path().join("input.json")
        );
    }
    #[test]
    fn stdin_boundaries_include_exact_limit_and_do_not_accept_unbounded_reads() {
        let inputs = ExplicitInputs::new(invocation_path(), Cursor::new(b"1234")).unwrap();
        assert_eq!(inputs.standard_input(4).unwrap(), b"1234");
        let inputs = ExplicitInputs::new(invocation_path(), Cursor::new(b"1234")).unwrap();
        assert_eq!(
            inputs.standard_input(0).unwrap_err().code,
            PlatformErrorCode::BudgetExceeded
        );
    }
}
