use super::check_status;
use std::{
    ffi::c_void,
    fs::File,
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::{
    Win32::{
        Foundation::STATUS_NOT_SAME_DEVICE,
        System::{
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Memory::{
                CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
                PAGE_READONLY, UnmapViewOfFile,
            },
        },
    },
    w,
};

struct View(MEMORY_MAPPED_VIEW_ADDRESS);

impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: The view was mapped successfully and is owned by this value.
        unsafe { UnmapViewOfFile(self.0) };
    }
}

/// Ask the kernel whether the executing image mapping and a data view of the
/// retained file share a backing file. The NT entry point is optional at
/// runtime so unsupported OS builds fail closed with a recoverable error.
pub fn matches_running_module(file: &File) -> io::Result<bool> {
    // SAFETY: Both module names refer to modules already loaded in this process.
    let (image, ntdll) = unsafe {
        (
            GetModuleHandleW(ptr::null()),
            GetModuleHandleW(w!("ntdll.dll")),
        )
    };
    if image.is_null() || ntdll.is_null() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: ntdll is live and the symbol is NUL terminated.
    let Some(compare) =
        (unsafe { GetProcAddress(ntdll, c"NtAreMappedFilesTheSame".as_ptr().cast()) })
    else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    type Compare = unsafe extern "system" fn(*const c_void, *const c_void) -> i32;
    // SAFETY: This is the NT memory manager's two-pointer, NTSTATUS ABI.
    let compare: Compare = unsafe { mem::transmute(compare) };
    // SAFETY: The file handle is live and the unnamed mapping is read-only.
    let mapping = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            ptr::null(),
            PAGE_READONLY,
            0,
            0,
            ptr::null(),
        )
    };
    if mapping.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful CreateFileMappingW transfers the new handle.
    let mapping = unsafe { OwnedHandle::from_raw_handle(mapping) };
    // SAFETY: The first byte of this read-only, nonempty mapping is sufficient.
    let address = unsafe { MapViewOfFile(mapping.as_raw_handle(), FILE_MAP_READ, 0, 0, 1) };
    if address.Value.is_null() {
        return Err(io::Error::last_os_error());
    }
    let view = View(address);
    // SAFETY: The image and data view remain mapped during the comparison.
    let result = unsafe { compare(image.cast(), view.0.Value) };
    if result == STATUS_NOT_SAME_DEVICE {
        return Ok(false);
    }
    check_status(result)?;
    Ok(true)
}
