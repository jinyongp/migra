use std::{
    fs::File,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
};
use windows_sys::Wdk::{
    Foundation::OBJECT_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    },
};
use windows_sys::Win32::{
    Foundation::{
        HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, RtlNtStatusToDosError,
        STATUS_REPARSE_POINT_ENCOUNTERED, UNICODE_STRING,
    },
    Storage::FileSystem::{
        FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
    },
    System::IO::IO_STATUS_BLOCK,
};

/// Open exactly one segment relative to an already opened directory. No NT
/// object namespace, volume prefix, stream name or traversal is allowed here.
pub fn open_relative(root: &File, name: &[u16], directory: bool) -> io::Result<File> {
    if name.is_empty()
        || name.len() > 255
        || name == [u16::from(b'.')]
        || name == [u16::from(b'.'); 2]
        || name.iter().any(|value| matches!(value, 0 | 47 | 58 | 92))
    {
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
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut status = IO_STATUS_BLOCK::default();
    let mut handle: HANDLE = ptr::null_mut();
    let (access, share, kind) = if directory {
        (
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_DIRECTORY_FILE,
        )
    } else {
        (FILE_GENERIC_READ, FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE)
    };
    // SAFETY: The root handle, UTF-16 buffer, and initialized object record
    // live through the synchronous open. The two output slots are writable.
    let result = unsafe {
        NtOpenFile(
            &mut handle,
            access,
            &object,
            &mut status,
            share,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )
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
    Ok(unsafe { File::from_raw_handle(handle) })
}
