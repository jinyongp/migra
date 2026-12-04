use std::mem::offset_of;
use std::{
    fs::File,
    io,
    mem::{MaybeUninit, size_of},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_IF,
        FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
        FILE_WRITE_THROUGH, FileRenameInformation, NtCreateFile, NtOpenFile, NtSetInformationFile,
    },
};
use windows_sys::Win32::{
    Foundation::{
        HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
        STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
    },
    Security::SECURITY_DESCRIPTOR,
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO, FILE_TRAVERSE, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandleEx, SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
};
mod process;
mod security;
pub use process::{ChildProcess, spawn};
pub use security::private_owner;

/// Open exactly one segment relative to an already opened directory. No NT
/// object namespace, volume prefix, stream name or traversal is allowed here.
pub fn open_relative(root: &File, name: &[u16], directory: bool) -> io::Result<File> {
    open_at(root, name, directory, false, None).map(|(file, _)| file)
}

pub fn open_writable_directory(root: &File, name: &[u16]) -> io::Result<File> {
    open_at(root, name, true, true, None).map(|(file, _)| file)
}

pub fn create_private_directory(root: &File, name: &[u16]) -> io::Result<(File, bool)> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, true, true, Some(descriptor))
    })
}

pub fn create_private_file(root: &File, name: &[u16]) -> io::Result<File> {
    security::with_private_descriptor(|descriptor| {
        open_at(root, name, false, false, Some(descriptor))
    })
    .map(|(file, _)| file)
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
    writable_directory: bool,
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
    let (access, share, kind) = if directory {
        (
            if writable_directory {
                FILE_GENERIC_READ | FILE_GENERIC_WRITE
            } else {
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
            },
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_DIRECTORY_FILE,
        )
    } else {
        (FILE_GENERIC_READ, FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE)
    };
    // SAFETY: The root handle, UTF-16 buffer, and initialized object record
    // live through the synchronous open. The two output slots are writable.
    let result = unsafe {
        if create.is_some() {
            let access =
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | if directory { 0 } else { DELETE };
            NtCreateFile(
                &mut handle,
                access,
                &object,
                &mut status,
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                share,
                if directory { FILE_OPEN_IF } else { FILE_CREATE },
                kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH,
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
                kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            )
        }
    };
    if result == STATUS_REPARSE_POINT_ENCOUNTERED {
        return Err(io::ErrorKind::InvalidInput.into());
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

/// Publish the retained file at one name under the retained parent. Existing
/// names are rejected by the same kernel operation that publishes the name.
pub fn rename_no_replace(file: &File, parent: &File, name: &[u16]) -> io::Result<()> {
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
    // UTF-16 name. The zeroed union means do not replace an existing name.
    // Both handles and the status slot stay live for the synchronous call.
    let result = unsafe {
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
    if result < 0 {
        // SAFETY: The converter accepts any status returned by the kernel.
        let code = unsafe { RtlNtStatusToDosError(result) };
        Err(io::Error::from_raw_os_error(code as i32))
    } else {
        Ok(())
    }
}

pub fn file_links(file: &File) -> io::Result<u32> {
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
    Ok(unsafe { info.assume_init() }.NumberOfLinks)
}
