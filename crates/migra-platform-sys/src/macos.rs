use std::{
    ffi::{CStr, CString},
    io,
    mem::{MaybeUninit, size_of},
    os::fd::{AsRawFd, BorrowedFd},
    ptr,
};

fn checked(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

/// Whether the named file carries extended ACL entries. The lookup opens no
/// descriptor, so closing one cannot release record locks this process holds
/// on the file. A symbolic link is not followed.
pub fn has_acl_entries(path: &CStr) -> io::Result<bool> {
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    unsafe extern "C" {
        fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            entry_id: libc::c_int,
            entry: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_free(object: *mut libc::c_void) -> libc::c_int;
    }
    // SAFETY: The path is a live null-terminated string for this call.
    let acl = unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let cause = io::Error::last_os_error();
        // Apple Libc reports ENOENT for a file without an ACL.
        return if cause.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(cause)
        };
    }
    let mut entry = ptr::null_mut();
    // SAFETY: The ACL is live and the entry output slot is writable. Darwin
    // returns zero when it stored an entry and -1 when there is none.
    let found = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &mut entry) } == 0;
    // SAFETY: This allocation has one owner and no entry outlives it.
    unsafe { acl_free(acl) };
    Ok(found)
}

struct Attributes(libc::posix_spawnattr_t);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut value = MaybeUninit::uninit();
        // SAFETY: The output is writable and initialized by a successful call.
        unsafe { checked(libc::posix_spawnattr_init(value.as_mut_ptr()))? };
        // SAFETY: The initializer succeeded and ownership moves into RAII.
        let mut value = Self(unsafe { value.assume_init() });
        // SAFETY: The initialized handle is live. This Darwin flag closes every
        // inherited descriptor outside the explicit file actions below.
        unsafe {
            checked(libc::posix_spawnattr_setflags(
                &mut value.0,
                libc::POSIX_SPAWN_CLOEXEC_DEFAULT as libc::c_short,
            ))?
        };
        Ok(value)
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: This initialized allocation has one owner.
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

struct Actions(libc::posix_spawn_file_actions_t);

impl Actions {
    fn new(cwd: BorrowedFd<'_>, streams: [BorrowedFd<'_>; 3]) -> io::Result<Self> {
        let mut value = MaybeUninit::uninit();
        // SAFETY: The output is writable and initialized by a successful call.
        unsafe { checked(libc::posix_spawn_file_actions_init(value.as_mut_ptr()))? };
        // SAFETY: The initializer succeeded and ownership moves into RAII.
        let mut value = Self(unsafe { value.assume_init() });
        // SAFETY: BorrowedFd keeps the directory live during setup and spawn.
        unsafe {
            checked(libc::posix_spawn_file_actions_addfchdir_np(
                &mut value.0,
                cwd.as_raw_fd(),
            ))?
        };
        for (index, stream) in streams.into_iter().enumerate() {
            // All sources are above the standard descriptors so no remap can
            // clobber the source of a later action.
            if stream.as_raw_fd() < 3 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            // SAFETY: Initialized actions record a bounded dup2; the borrowed
            // descriptor stays valid through the eventual spawn call.
            unsafe {
                checked(libc::posix_spawn_file_actions_adddup2(
                    &mut value.0,
                    stream.as_raw_fd(),
                    index as libc::c_int,
                ))?
            };
        }
        Ok(value)
    }
}

impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: This initialized allocation has one owner.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

/// Launch the exact absolute name supplied by the platform provider, with an
/// open directory and explicit stdin, stdout and stderr. No PATH lookup occurs.
pub fn spawn(
    executable: &CStr,
    args: &[CString],
    environment: &[CString],
    cwd: BorrowedFd<'_>,
    streams: [BorrowedFd<'_>; 3],
) -> io::Result<libc::pid_t> {
    if !executable.to_bytes().starts_with(b"/") || args.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let attributes = Attributes::new()?;
    let actions = Actions::new(cwd, streams)?;
    let mut args: Vec<_> = args.iter().map(|value| value.as_ptr().cast_mut()).collect();
    let mut environment: Vec<_> = environment
        .iter()
        .map(|value| value.as_ptr().cast_mut())
        .collect();
    args.push(ptr::null_mut());
    environment.push(ptr::null_mut());
    let mut pid = 0;
    // SAFETY: All strings and both null-terminated pointer arrays remain alive;
    // posix_spawn reads them synchronously. The initialized action handles and
    // all borrowed descriptors are live, and pid is an initialized output slot.
    let status = unsafe {
        libc::posix_spawn(
            &mut pid,
            executable.as_ptr(),
            &actions.0,
            &attributes.0,
            args.as_ptr(),
            environment.as_ptr(),
        )
    };
    checked(status)?;
    Ok(pid)
}

pub fn unix_peer(stream: BorrowedFd<'_>) -> io::Result<(u32, u32)> {
    let mut native_credentials = MaybeUninit::<libc::xucred>::uninit();
    let mut credentials_size = size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: The borrowed descriptor and exactly sized writable buffer are
    // valid for the synchronous kernel call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            native_credentials.as_mut_ptr().cast(),
            &mut credentials_size,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if credentials_size as usize != size_of::<libc::xucred>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: The kernel reported success and filled the entire native record.
    let credentials = unsafe { native_credentials.assume_init() };
    if credentials.cr_version != libc::XUCRED_VERSION {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut pid: libc::pid_t = 0;
    let mut pid_size = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: pid and its length are writable, and the descriptor is borrowed.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            ptr::from_mut(&mut pid).cast(),
            &mut pid_size,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if pid_size as usize != size_of::<libc::pid_t>() || pid <= 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((credentials.cr_uid, pid as u32))
}
