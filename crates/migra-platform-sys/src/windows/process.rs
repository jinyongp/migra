use std::{
    cmp::Ordering,
    collections::BTreeMap,
    ffi::{OsStr, OsString, c_void},
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Globalization::CompareStringOrdinal,
    Storage::FileSystem::FILE_GENERIC_READ,
    System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    },
};

pub struct ChildProcess {
    handle: OwnedHandle,
    id: u32,
}

impl ChildProcess {
    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn observe(&self) -> io::Result<Option<u32>> {
        // SAFETY: The owned process handle remains live for both calls.
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: The typed output is writable and the handle is live.
                checked(unsafe { GetExitCodeProcess(self.handle.as_raw_handle(), &mut code) })?;
                Ok(Some(code))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn terminate(&self, code: u32) -> io::Result<()> {
        // SAFETY: This is the retained handle of the process we created.
        checked(unsafe { TerminateProcess(self.handle.as_raw_handle(), code) })
    }
}

fn checked(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn inherit(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut child_handle = ptr::null_mut();
    // SAFETY: The native source and current-process pseudo handles are live.
    // A successful duplicate initializes the owned output handle.
    unsafe {
        let process = GetCurrentProcess();
        checked(DuplicateHandle(
            process,
            handle.as_raw_handle(),
            process,
            &mut child_handle,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(OwnedHandle::from_raw_handle(child_handle))
    }
}

pub fn read_only_handle(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut reader = ptr::null_mut();
    // SAFETY: The source handle is live and the output slot is writable.
    unsafe {
        let process = GetCurrentProcess();
        checked(DuplicateHandle(
            process,
            handle.as_raw_handle(),
            process,
            &mut reader,
            FILE_GENERIC_READ,
            0,
            0,
        ))?;
        Ok(OwnedHandle::from_raw_handle(reader))
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    fn new() -> io::Result<Self> {
        let mut length = 0;
        // SAFETY: The null-list probe initializes only the size output.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut length) };
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        if length == 0 || length > 65536 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut storage = vec![0usize; length.div_ceil(size_of::<usize>())];
        // SAFETY: The aligned storage contains the full probed length.
        unsafe {
            checked(InitializeProcThreadAttributeList(
                storage.as_mut_ptr().cast(),
                1,
                0,
                &mut length,
            ))?
        };
        Ok(Self(storage))
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: raw points to the initialized list held by this owner.
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let units: Vec<_> = value.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(units)
}

fn terminated(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut units = wide(value)?;
    units.push(0);
    Ok(units)
}

fn quoted(value: &OsStr, out: &mut Vec<u16>) -> io::Result<()> {
    const SLASH: u16 = b'\\' as u16;
    const QUOTE: u16 = b'"' as u16;
    out.push(QUOTE);
    let mut slashes = 0;
    for unit in wide(value)? {
        if unit == SLASH {
            slashes += 1;
            continue;
        }
        let count = if unit == QUOTE {
            2 * slashes + 1
        } else {
            slashes
        };
        out.extend(std::iter::repeat_n(SLASH, count));
        out.push(unit);
        slashes = 0;
    }
    out.extend(std::iter::repeat_n(SLASH, 2 * slashes));
    out.push(QUOTE);
    Ok(())
}

fn environment(values: &BTreeMap<OsString, OsString>) -> io::Result<Vec<u16>> {
    let mut sorted = Vec::new();
    for (name, value) in values {
        let name = wide(name)?;
        if name.is_empty() || name.len() > 32767 || name.contains(&(b'=' as u16)) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        sorted.push((name, wide(value)?));
    }
    let mut comparison_failed = false;
    sorted.sort_by(|(left, _), (right, _)| match compare_names(left, right) {
        Ok(comparison) => comparison,
        Err(_) => {
            comparison_failed = true;
            left.cmp(right)
        }
    });
    if comparison_failed {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for neighbors in sorted.windows(2) {
        if compare_names(&neighbors[0].0, &neighbors[1].0)? == Ordering::Equal {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    let mut block = Vec::new();
    for (name, value) in sorted {
        block.extend(name);
        block.push(b'=' as u16);
        block.extend(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn compare_names(left: &[u16], right: &[u16]) -> io::Result<Ordering> {
    // SAFETY: Each validated nonempty name is live and fits the i32 length.
    match unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            1,
        )
    } {
        1 => Ok(Ordering::Less),
        2 => Ok(Ordering::Equal),
        3 => Ok(Ordering::Greater),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Spawn an explicit absolute native program with a closed environment and
/// exactly three inherited standard handles. No shell or PATH lookup occurs.
pub fn spawn(
    executable: &Path,
    cwd: &Path,
    args: &[OsString],
    env: &BTreeMap<OsString, OsString>,
    streams: [BorrowedHandle<'_>; 3],
) -> io::Result<ChildProcess> {
    if !executable.is_absolute() || !cwd.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut command_line = Vec::new();
    quoted(executable.as_os_str(), &mut command_line)?;
    for arg in args {
        command_line.push(b' ' as u16);
        quoted(arg, &mut command_line)?;
    }
    command_line.push(0);
    if command_line.len() > 32767 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let executable = terminated(executable.as_os_str())?;
    let cwd = terminated(cwd.as_os_str())?;
    let environment = environment(env)?;
    let inherited = [
        inherit(streams[0])?,
        inherit(streams[1])?,
        inherit(streams[2])?,
    ];
    let mut handles: [HANDLE; 3] = inherited.each_ref().map(AsRawHandle::as_raw_handle);
    let mut attributes = Attributes::new()?;
    // SAFETY: Handles and the list stay live until the process call returns.
    unsafe {
        checked(UpdateProcThreadAttribute(
            attributes.raw(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_mut_ptr().cast::<c_void>(),
            size_of_val(&handles),
            ptr::null_mut(),
            ptr::null_mut(),
        ))?
    };
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.raw();
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: All strings and the environment block are terminated and live;
    // startup holds the valid explicit handle list and created is writable.
    unsafe {
        checked(CreateProcessW(
            executable.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut created,
        ))?;
        drop(OwnedHandle::from_raw_handle(created.hThread));
        Ok(ChildProcess {
            handle: OwnedHandle::from_raw_handle(created.hProcess),
            id: created.dwProcessId,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write, pipe},
        os::windows::io::AsHandle,
        time::{Duration, Instant},
    };

    const ARGUMENT: &str = r#"경로 "quoted" with a trailing slash\"#;
    const CHILD_FLAG: &str = "MIGRA_NATIVE_PROCESS_FIXTURE";

    #[test]
    fn child_fixture() {
        let Some(cwd) = std::env::var_os(CHILD_FLAG) else {
            return;
        };
        assert!(std::env::args().any(|argument| argument == ARGUMENT));
        assert!(std::env::var_os("PATH").is_none());
        assert_eq!(
            std::env::current_dir().unwrap().canonicalize().unwrap(),
            Path::new(&cwd).canonicalize().unwrap()
        );
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        assert_eq!(input, "parent request");
        println!("child response");
        eprintln!("child diagnostic");
    }

    #[test]
    fn native_child_obeys_arguments_environment_and_pipes() {
        let executable = std::env::current_exe().unwrap();
        let cwd = executable.parent().unwrap();
        let (input, mut input_writer) = pipe().unwrap();
        let (mut output, output_writer) = pipe().unwrap();
        let (mut errors, errors_writer) = pipe().unwrap();
        let child = spawn(
            &executable,
            cwd,
            &[
                "--exact".into(),
                "windows::process::tests::child_fixture".into(),
                "--nocapture".into(),
                "--skip".into(),
                ARGUMENT.into(),
            ],
            &BTreeMap::from([(CHILD_FLAG.into(), cwd.as_os_str().into())]),
            [
                input.as_handle(),
                output_writer.as_handle(),
                errors_writer.as_handle(),
            ],
        )
        .unwrap();
        assert_ne!(child.id(), 0);
        drop((input, output_writer, errors_writer));
        input_writer.write_all(b"parent request").unwrap();
        drop(input_writer);

        let cutoff = Instant::now() + Duration::from_secs(10);
        let code = loop {
            if let Some(code) = child.observe().unwrap() {
                break code;
            }
            if Instant::now() >= cutoff {
                let _ = child.terminate(1);
                panic!("native child did not exit within ten seconds");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        output.read_to_string(&mut stdout).unwrap();
        errors.read_to_string(&mut stderr).unwrap();
        assert_eq!(code, 0, "{stdout}\n{stderr}");
        assert!(stdout.contains("child response"), "{stdout}");
        assert!(stderr.contains("child diagnostic"), "{stderr}");
    }
}
