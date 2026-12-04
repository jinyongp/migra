//! Local byte-mode named pipes with explicitly owned endpoint handles.
use super::security::with_private_descriptor;
use std::{
    fs::File,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GENERIC_READ,
        GENERIC_WRITE, INVALID_HANDLE_VALUE,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
        SetNamedPipeHandleState,
    },
};

#[derive(Clone, Copy)]
pub enum Direction {
    Read,
    Write,
    Duplex,
}

pub enum Acceptance {
    Listening,
    Connected,
    Closed,
}

fn endpoint(id: &[u8; 16]) -> Vec<u16> {
    format!(r"\\.\pipe\migra-{:032x}", u128::from_be_bytes(*id))
        .encode_utf16()
        .chain([0])
        .collect()
}

pub fn listen(id: &[u8; 16], direction: Direction) -> io::Result<File> {
    create(id, direction, true)
}

pub fn next_instance(id: &[u8; 16]) -> io::Result<File> {
    create(id, Direction::Duplex, false)
}

fn create(id: &[u8; 16], direction: Direction, first: bool) -> io::Result<File> {
    let endpoint = endpoint(id);
    let (access, input, output) = match direction {
        Direction::Read => (PIPE_ACCESS_INBOUND, 65536, 0),
        Direction::Write => (PIPE_ACCESS_OUTBOUND, 0, 65536),
        Direction::Duplex => (PIPE_ACCESS_DUPLEX, 65536, 65536),
    };
    with_private_descriptor(|descriptor| {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::from_ref(descriptor).cast_mut().cast(),
            bInheritHandle: 0,
        };
        // SAFETY: The terminated name and attributes remain live through the call.
        let handle = unsafe {
            CreateNamedPipeW(
                endpoint.as_ptr(),
                access
                    | if first {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                if matches!(direction, Direction::Duplex) {
                    2
                } else {
                    1
                },
                output,
                input,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: A successful call returns a new owned handle.
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}

/// The direction is relative to the listener.
pub fn connect(id: &[u8; 16], direction: Direction) -> io::Result<File> {
    let endpoint = endpoint(id);
    let access = match direction {
        Direction::Read => GENERIC_WRITE,
        Direction::Write => GENERIC_READ,
        Direction::Duplex => GENERIC_READ | GENERIC_WRITE,
    };
    // SAFETY: The name is terminated and the remaining pointers are optional.
    let handle = unsafe {
        CreateFileW(
            endpoint.as_ptr(),
            access,
            0,
            ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful call returns a new owned handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub fn make_nonblocking(file: &File) -> io::Result<()> {
    // SAFETY: The mode pointer and borrowed named-pipe handle remain live.
    if unsafe {
        SetNamedPipeHandleState(file.as_raw_handle(), &PIPE_NOWAIT, ptr::null(), ptr::null())
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn accept(file: &File) -> io::Result<Acceptance> {
    // SAFETY: The handle is a synchronous named pipe.
    if unsafe { ConnectNamedPipe(file.as_raw_handle(), ptr::null_mut()) } != 0 {
        return Ok(Acceptance::Connected);
    }
    let cause = io::Error::last_os_error();
    match cause.raw_os_error().map(|code| code as u32) {
        Some(ERROR_PIPE_CONNECTED) => Ok(Acceptance::Connected),
        Some(ERROR_PIPE_LISTENING) => Ok(Acceptance::Listening),
        Some(ERROR_NO_DATA) => Ok(Acceptance::Closed),
        _ => Err(cause),
    }
}

pub fn peer_process(file: &File, listener: bool) -> io::Result<u32> {
    let mut id = 0;
    // SAFETY: The output is writable and the handle is live.
    let ok = unsafe {
        if listener {
            GetNamedPipeClientProcessId(file.as_raw_handle(), &mut id)
        } else {
            GetNamedPipeServerProcessId(file.as_raw_handle(), &mut id)
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(id)
}

pub fn read(file: &File, buffer: &mut [u8]) -> io::Result<usize> {
    let count = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut read = 0;
    // SAFETY: The buffer and output cover their declared sizes.
    if unsafe {
        ReadFile(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            count,
            &mut read,
            ptr::null_mut(),
        )
    } != 0
    {
        return Ok(read as usize);
    }
    let cause = io::Error::last_os_error();
    match cause.raw_os_error().map(|code| code as u32) {
        Some(ERROR_NO_DATA) => Err(io::ErrorKind::WouldBlock.into()),
        Some(ERROR_BROKEN_PIPE) => Ok(0),
        _ => Err(cause),
    }
}

pub fn write(file: &File, buffer: &[u8]) -> io::Result<usize> {
    let count = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut written = 0;
    // SAFETY: The buffer and output cover their declared sizes.
    if unsafe {
        WriteFile(
            file.as_raw_handle(),
            buffer.as_ptr(),
            count,
            &mut written,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if written == 0 && !buffer.is_empty() {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(written as usize)
}
