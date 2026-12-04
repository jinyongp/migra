use std::{
    ffi::c_void,
    fs::File,
    io,
    mem::{offset_of, size_of},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid, GetSecurityDescriptorControl,
        GetTokenInformation, IsValidSid, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID,
        SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    },
    System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
        PROCESS_QUERY_LIMITED_INFORMATION,
    },
};
use windows_sys::Win32::{
    Security::{
        ACL_REVISION, AddAccessAllowedAceEx, CreateWellKnownSid, InitializeAcl,
        InitializeSecurityDescriptor, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner,
    },
    Storage::FileSystem::FILE_ALL_ACCESS,
};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

struct SecurityAllocation(*mut c_void);

impl Drop for SecurityAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: GetSecurityInfo allocated this record with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn process_token() -> io::Result<OwnedHandle> {
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: CurrentThread is a live pseudo handle and the output is writable.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut handle) } != 0 {
        // SAFETY: A successful open transferred an owned token handle.
        drop(unsafe { OwnedHandle::from_raw_handle(handle) });
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
        return Err(error);
    }
    // SAFETY: CurrentProcess is a live pseudo handle and the output is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful open transferred an owned token handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn current_user() -> io::Result<Vec<usize>> {
    let token = process_token()?;
    token_user(&token)
}

fn token_user(token: &OwnedHandle) -> io::Result<Vec<usize>> {
    let mut size = 0;
    // SAFETY: A size-only query uses a null data pointer and writable size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(error);
    }
    if (size as usize) < size_of::<TOKEN_USER>() || size > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut record = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: record is aligned and has size bytes of writable capacity.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            record.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(record)
}

pub fn process_user(id: u32) -> io::Result<(OwnedHandle, Vec<u8>)> {
    // SAFETY: OpenProcess does not borrow Rust memory and returns an owned handle.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Ownership transfers from a successful open.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut handle = ptr::null_mut();
    // SAFETY: The process remains live and the token output is writable.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Ownership transfers from a successful open.
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let record = token_user(&token)?;
    // SAFETY: The SID points into the live, aligned kernel token record.
    let sid = unsafe {
        let sid = (*record.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if IsValidSid(sid) == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec()
    };
    Ok((process, sid))
}

/// Observe a private object without reopening its name. Only the current user,
/// Local System and built-in administrators may have allow entries.
pub fn private_owner(file: &File, protected: bool) -> io::Result<Vec<u8>> {
    validate_private_owner(file, protected, false)
}

/// SQLite creates its own WAL and shared-memory files. An elevated token can
/// assign the built-in Administrators group as default owner. That group can
/// already take ownership of these files. Keep the same restricted DACL and
/// return the creating account's identity for comparison with the private root.
pub fn private_sqlite_sidecar(file: &File) -> io::Result<Vec<u8>> {
    validate_private_owner(file, false, true)
}

fn validate_private_owner(
    file: &File,
    protected: bool,
    allow_administrators_as_owner: bool,
) -> io::Result<Vec<u8>> {
    let record = current_user()?;
    // SAFETY: A successful query initialized the aligned TOKEN_USER prefix;
    // its SID points into the same live buffer.
    let user = unsafe { (*record.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut allocation = ptr::null_mut();
    // SAFETY: The file remains open. Both queried components and their shared
    // owner allocation are returned through writable, properly typed slots.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut allocation,
        )
    };
    let allocation = SecurityAllocation(allocation);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if owner.is_null() || dacl.is_null() || allocation.0.is_null() || user.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: Both SIDs are kept alive by the OS-owned records above.
    if unsafe {
        IsValidSid(owner) == 0
            || IsValidSid(user) == 0
            || (EqualSid(owner, user) == 0
                && !(allow_administrators_as_owner
                    && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0))
    } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: The descriptor remains live and both outputs are writable.
    if unsafe { GetSecurityDescriptorControl(allocation.0, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if protected && control & SE_DACL_PROTECTED == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: The checked descriptor owns this ACL and keeps it live.
    let (count, acl_size) = unsafe { ((*dacl).AceCount, usize::from((*dacl).AclSize)) };
    if count == 0 || count > 64 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    for index in 0..count {
        let mut ace = ptr::null_mut();
        // SAFETY: index is bounded by AceCount and ace is writable.
        if unsafe { GetAce(dacl, u32::from(index), &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let Some(offset) = (ace as usize).checked_sub(dacl as usize) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if ace.is_null()
            || offset < size_of::<ACL>()
            || offset.saturating_add(size_of::<ACE_HEADER>()) > acl_size
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: The successful call returned a live ACE with its header.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        let ace_size = usize::from(header.AceSize);
        let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE
            || ace_size < sid_offset + 8
            || offset.saturating_add(ace_size) > acl_size
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // SAFETY: The verified ACE type and minimum length identify its SID.
        let sid = unsafe { ace.cast::<u8>().add(sid_offset) };
        // SAFETY: The complete SID header is now bounded by this entry.
        let authority_count = unsafe { usize::from(*sid.add(1)) };
        if authority_count > 15 || 8 + 4 * authority_count > ace_size - sid_offset {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let sid = sid.cast();
        // SAFETY: The descriptor keeps the live entry and its SID allocated.
        if unsafe {
            IsValidSid(sid) == 0
                || (EqualSid(sid, user) == 0
                    && IsWellKnownSid(sid, WinLocalSystemSid) == 0
                    && IsWellKnownSid(sid, WinBuiltinAdministratorsSid) == 0)
        } {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    // SAFETY: The validated user SID remains in the token record until the
    // exact initialized slice has been copied.
    let bytes =
        unsafe { std::slice::from_raw_parts(user.cast::<u8>(), GetLengthSid(user) as usize) };
    Ok(bytes.to_vec())
}

pub(super) fn with_private_descriptor<T>(
    create: impl FnOnce(&SECURITY_DESCRIPTOR) -> io::Result<T>,
) -> io::Result<T> {
    const CONTAINER_AND_OBJECT_INHERIT: u32 = 3;
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    let checked = |value| {
        if value == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    let record = current_user()?;
    // SAFETY: The OS initialized TOKEN_USER and its SID kept in record.
    let owner = unsafe { (*record.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut system = [0u32; 32];
    let mut size = size_of::<[u32; 32]>() as u32;
    let system_sid = system.as_mut_ptr().cast();
    // SAFETY: system is a live aligned output, and the length is writable.
    unsafe {
        checked(CreateWellKnownSid(
            WinLocalSystemSid,
            ptr::null_mut(),
            system_sid,
            &mut size,
        ))?
    };
    let mut acl = [0u32; 64];
    let entries = acl.as_mut_ptr().cast::<ACL>();
    // SAFETY: The in-place ACL buffer is aligned and covers its declared size.
    unsafe {
        checked(InitializeAcl(
            entries,
            size_of::<[u32; 64]>() as u32,
            ACL_REVISION,
        ))?
    };
    // SAFETY: Both SIDs and the initialized ACL remain live through the calls.
    unsafe {
        checked(AddAccessAllowedAceEx(
            entries,
            ACL_REVISION,
            CONTAINER_AND_OBJECT_INHERIT,
            FILE_ALL_ACCESS,
            owner,
        ))?;
        checked(AddAccessAllowedAceEx(
            entries,
            ACL_REVISION,
            CONTAINER_AND_OBJECT_INHERIT,
            FILE_ALL_ACCESS,
            system_sid,
        ))?;
    }
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let pointer = ptr::from_mut(&mut descriptor).cast();
    // SAFETY: The descriptor slot is writable. The owner and ACL are live for
    // the synchronous create call that consumes this borrowed descriptor.
    unsafe {
        checked(InitializeSecurityDescriptor(
            pointer,
            SECURITY_DESCRIPTOR_REVISION,
        ))?;
        checked(SetSecurityDescriptorOwner(pointer, owner, 0))?;
        checked(SetSecurityDescriptorDacl(pointer, 1, entries, 0))?;
        checked(SetSecurityDescriptorControl(
            pointer,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        ))?;
    }
    create(&descriptor)
}
