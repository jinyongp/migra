use std::mem::offset_of;
use std::{
    fs::File,
    io,
    mem::{MaybeUninit, size_of},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::Path,
    ptr,
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION,
        FILE_MODE_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT,
        FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_THROUGH,
        FileDispositionInformation, FileFsDeviceInformation, FileModeInformation,
        FileRenameInformation, NtCreateFile, NtOpenFile, NtQueryInformationFile,
        NtQueryVolumeInformationFile, NtSetInformationFile,
    },
    System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_REMOTE_DEVICE},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_DELETE_PENDING, HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
        RtlNtStatusToDosError, STATUS_DELETE_PENDING, STATUS_REPARSE_POINT_ENCOUNTERED,
        UNICODE_STRING,
    },
    Security::SECURITY_DESCRIPTOR,
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_NORMAL, FILE_DEVICE_DISK, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO, FILE_TRAVERSE, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandleEx, GetVolumeInformationByHandleW, READ_CONTROL, ReplaceFileW,
        SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
};
mod image;
pub mod pipes;
mod process;
mod security;
pub use image::matches_running_module;
pub use process::{ChildProcess, read_only_handle, spawn};
pub use security::{private_owner, private_sqlite_sidecar, process_user};

#[derive(Clone, Copy)]
enum Access {
    Read,
    Metadata,
    MetadataPin,
    DirectoryPin,
    DirectoryWrite,
    FileWrite,
    DirectoryStage,
    Stage,
    Guard,
    Remove,
    ProcessInput,
}

/// Open exactly one segment relative to an already opened directory. No NT
/// object namespace, volume prefix, stream name or traversal is allowed here.
pub fn open_relative(root: &File, name: &[u16], directory: bool) -> io::Result<File> {
    open_at(root, name, directory, Access::Read, None).map(|(file, _)| file)
}

pub fn open_writable_directory(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, true, Access::DirectoryWrite, None).map(|(file, _)| file)
}

/// Inspect a named object without contending with a reader or writer using
/// ordinary data access. The returned handle grants no access to file contents.
pub fn open_metadata(root: &File, name: &[u16], directory: bool) -> io::Result<File> {
    open_at(root, name, directory, Access::Metadata, None).map(|(file, _)| file)
}

pub fn pin_file_identity(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, false, Access::MetadataPin, None).map(|(file, _)| file)
}

pub fn open_for_removal(root: &File, name: &[u16], directory: bool) -> io::Result<File> {
    open_at(root, name, directory, Access::Remove, None).map(|(file, _)| file)
}

/// Keep a directory name in place while it serves a path-based native API.
pub fn pin_directory(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, true, Access::DirectoryPin, None).map(|(file, _)| file)
}

/// Reopen a stage by its retained parent after a native library closes it.
pub fn reopen_stage(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, false, Access::Stage, None).map(|(file, _)| file)
}

pub fn open_for_sync(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, false, Access::FileWrite, None).map(|(file, _)| file)
}

pub fn create_private_directory(root: &File, name: &[u16]) -> io::Result<(File, bool)> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, true, Access::DirectoryWrite, Some(descriptor))
    })
}

pub fn create_private_file(root: &File, name: &[u16]) -> io::Result<File> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, false, Access::Stage, Some(descriptor))
    })
    .map(|(file, _)| file)
}

pub fn create_process_input(root: &File, name: &[u16]) -> io::Result<File> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, false, Access::ProcessInput, Some(descriptor))
    })
    .map(|(file, _)| file)
}

pub fn create_staged_directory(root: &File, name: &[u16]) -> io::Result<File> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, true, Access::DirectoryStage, Some(descriptor))
    })
    .map(|(file, _)| file)
}

pub fn reopen_staged_directory(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, true, Access::DirectoryStage, None).map(|(file, _)| file)
}

/// A persistent guard permits other opens for lock arbitration and denies
/// deletion or replacement while any participant keeps its handle.
pub fn open_guard_file(root: &File, name: &[u16], create: bool) -> io::Result<(File, bool)> {
    if create {
        security::with_private_descriptor(|descriptor| {
            open_at(root, name, false, Access::Guard, Some(descriptor))
        })
    } else {
        open_at(root, name, false, Access::Guard, None)
    }
}

fn valid_segment(name: &[u16]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != [u16::from(b'.')]
        && name != [u16::from(b'.'); 2]
        && !name.iter().any(|value| matches!(value, 0 | 47 | 58 | 92))
}

fn open_at(
    root: &File,
    name: &[u16],
    directory: bool,
    mode: Access,
    create: Option<&SECURITY_DESCRIPTOR>,
) -> io::Result<(File, bool)> {
    if !valid_segment(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let length = (name.len() * size_of::<u16>()) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_ptr().cast_mut(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: create.map_or(ptr::null(), ptr::from_ref),
        SecurityQualityOfService: ptr::null(),
    };
    let mut status = IO_STATUS_BLOCK::default();
    let mut handle: HANDLE = ptr::null_mut();
    let (share, kind) = if directory {
        (
            FILE_SHARE_READ
                | FILE_SHARE_WRITE
                | if matches!(mode, Access::DirectoryPin) {
                    0
                } else {
                    FILE_SHARE_DELETE
                },
            FILE_DIRECTORY_FILE,
        )
    } else {
        (
            match mode {
                Access::Metadata => FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                Access::Guard | Access::MetadataPin => FILE_SHARE_READ | FILE_SHARE_WRITE,
                _ => FILE_SHARE_READ,
            },
            FILE_NON_DIRECTORY_FILE,
        )
    };
    let access = match mode {
        Access::Read if directory => FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        Access::Read => FILE_GENERIC_READ,
        Access::Metadata | Access::MetadataPin => {
            FILE_READ_ATTRIBUTES
                | READ_CONTROL
                | SYNCHRONIZE
                | if directory { FILE_TRAVERSE } else { 0 }
        }
        Access::DirectoryPin => FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        Access::DirectoryWrite | Access::FileWrite => FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        Access::Stage | Access::DirectoryStage | Access::ProcessInput => {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE
        }
        Access::Guard if create.is_some() => FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        Access::Guard => FILE_GENERIC_READ,
        Access::Remove => DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
    };
    // SAFETY: The root handle, UTF-16 buffer, and initialized object record
    // live through the synchronous open. The two output slots are writable.
    let result = unsafe {
        if create.is_some() {
            NtCreateFile(
                &mut handle,
                access,
                &object,
                &mut status,
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                share,
                if matches!(mode, Access::DirectoryWrite | Access::Guard) {
                    FILE_OPEN_IF
                } else {
                    FILE_CREATE
                },
                kind | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | if matches!(mode, Access::ProcessInput) {
                        FILE_DELETE_ON_CLOSE
                    } else {
                        FILE_WRITE_THROUGH
                    },
                ptr::null(),
                0,
            )
        } else {
            NtOpenFile(
                &mut handle,
                access,
                &object,
                &mut status,
                share,
                kind | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | if matches!(mode, Access::Stage | Access::DirectoryStage) {
                        FILE_WRITE_THROUGH
                    } else {
                        0
                    },
            )
        }
    };
    if result == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The converter below would call this a denied access.
    if result == STATUS_DELETE_PENDING {
        return Err(io::Error::from_raw_os_error(ERROR_DELETE_PENDING as i32));
    }
    if result < 0 {
        // SAFETY: The converter accepts any status returned by the kernel.
        let code = unsafe { RtlNtStatusToDosError(result) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    if handle.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: The successful open transfers unique ownership of this handle.
    const FILE_CREATED: usize = 2;
    Ok((
        unsafe { File::from_raw_handle(handle) },
        create.is_some() && status.Information == FILE_CREATED,
    ))
}

pub fn file_identity(file: &File) -> io::Result<(u64, [u8; 16])> {
    let mut info = MaybeUninit::<FILE_ID_INFO>::uninit();
    // SAFETY: The borrowed handle remains valid, and the output slot has the
    // layout and size required by the FileIdInfo information class.
    let valid = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            info.as_mut_ptr().cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if valid == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful query initialized the complete FILE_ID_INFO value.
    let info = unsafe { info.assume_init() };
    if info.VolumeSerialNumber == 0 || info.FileId.Identifier == [0; 16] {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

pub fn local_ntfs(file: &File) -> io::Result<bool> {
    let handle = file.as_raw_handle();
    let mut status = IO_STATUS_BLOCK::default();
    let mut device = FILE_FS_DEVICE_INFORMATION::default();
    // SAFETY: The borrowed handle is live and both native output slots are writable.
    let result = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &mut status,
            ptr::from_mut(&mut device).cast(),
            size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,
            FileFsDeviceInformation,
        )
    };
    check_status(result)?;
    if device.DeviceType != FILE_DEVICE_DISK || device.Characteristics & FILE_REMOTE_DEVICE != 0 {
        return Ok(false);
    }

    let mut fs_name = [0u16; 32];
    // SAFETY: Only filesystem name is requested and fs_name has the given capacity.
    let result = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fs_name.iter().take(5).copied().eq("NTFS\0".encode_utf16()))
}

/// Admit the local NTFS write-through rename guarantee only for the actual
/// synchronous file handle used to submit the rename.
pub fn ntfs_write_through(file: &File) -> io::Result<bool> {
    if !local_ntfs(file)? {
        return Ok(false);
    }
    let mut status = IO_STATUS_BLOCK::default();
    let mut mode = FILE_MODE_INFORMATION::default();
    // SAFETY: The borrowed handle is live and both native output slots are writable.
    let result = unsafe {
        NtQueryInformationFile(
            file.as_raw_handle(),
            &mut status,
            ptr::from_mut(&mut mode).cast(),
            size_of::<FILE_MODE_INFORMATION>() as u32,
            FileModeInformation,
        )
    };
    check_status(result)?;
    Ok(mode.Mode & FILE_WRITE_THROUGH != 0)
}

/// Publish the retained file at one name under the retained parent. Existing
/// names are rejected by the same kernel operation that publishes the name.
pub fn rename_no_replace(file: &File, parent: &File, name: &[u16]) -> io::Result<()> {
    rename(file, parent, name, false)
}

/// Publish the retained file at one name under the retained parent in place of
/// a file that has the name. The previous file is not kept.
pub fn rename_replacing(file: &File, parent: &File, name: &[u16]) -> io::Result<()> {
    rename(file, parent, name, true)
}

fn rename(file: &File, parent: &File, name: &[u16], replace: bool) -> io::Result<()> {
    if !valid_segment(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let byte_length = std::mem::size_of_val(name);
    let size = size_of::<FILE_RENAME_INFORMATION>() + byte_length;
    let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
    let pointer = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: The aligned buffer holds the fixed record and the complete
    // UTF-16 name. The rest of the zeroed union stays zero. Both handles and
    // the status slot stay live for the synchronous call.
    let result = unsafe {
        (*pointer).Anonymous.ReplaceIfExists = u8::from(replace);
        (*pointer).RootDirectory = parent.as_raw_handle();
        (*pointer).FileNameLength = byte_length as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            pointer.cast::<u8>().add(offset).cast(),
            name.len(),
        );
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status,
            pointer.cast(),
            size as u32,
            FileRenameInformation,
        )
    };
    check_status(result)
}

/// Replace an exact path while requesting the original file as a backup.
/// Callers must verify both post-operation identities before confirming it.
pub fn replace_file(destination: &Path, staged: &Path, backup: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let terminated = |path: &Path| {
        let mut path_utf16: Vec<_> = path.as_os_str().encode_wide().collect();
        if !path.is_absolute() || path_utf16.contains(&0) || path_utf16.len() >= 32767 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        path_utf16.push(0);
        Ok(path_utf16)
    };
    let destination = terminated(destination)?;
    let staged = terminated(staged)?;
    let backup = terminated(backup)?;
    // SAFETY: All three names are absolute, terminated and live through the call.
    let result = unsafe {
        ReplaceFileW(
            destination.as_ptr(),
            staged.as_ptr(),
            backup.as_ptr(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Mark only the retained object for deletion when its final handle closes.
pub fn delete_on_close(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: The handle was opened for DELETE and both records are live.
    let result = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status,
            ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };
    check_status(result)
}

fn check_status(status: i32) -> io::Result<()> {
    if status == 0 {
        return Ok(());
    }
    // SAFETY: The converter accepts any status returned by the kernel.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code as i32))
}

pub fn file_links(file: &File) -> io::Result<u32> {
    standard_info(file).map(|info| info.NumberOfLinks)
}

/// Whether opening a name failed because someone is deleting its file.
pub fn delete_pending(cause: &io::Error) -> bool {
    cause.raw_os_error() == Some(ERROR_DELETE_PENDING as i32)
}

/// Whether an open file has been deleted, or will be when all its handles close.
pub fn deleted(file: &File) -> io::Result<bool> {
    standard_info(file).map(|info| info.DeletePending != 0 || info.NumberOfLinks == 0)
}

fn standard_info(file: &File) -> io::Result<FILE_STANDARD_INFO> {
    let mut info = MaybeUninit::<FILE_STANDARD_INFO>::uninit();
    // SAFETY: The file handle is borrowed; the writable output has the native
    // type and size required by the FileStandardInfo selector.
    let valid = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            info.as_mut_ptr().cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if valid == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful query initialized the whole FILE_STANDARD_INFO.
    Ok(unsafe { info.assume_init() })
}
