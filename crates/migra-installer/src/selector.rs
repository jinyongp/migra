#![forbid(unsafe_code)]

#[cfg(windows)]
fn main() {
    if let Ok(code) = forward() {
        std::process::exit(code);
    }
    eprintln!(
        "Migra could not open the selected version. Run migra-install list to inspect the installation."
    );
    std::process::exit(8);
}

#[cfg(windows)]
fn forward() -> Result<i32, ()> {
    use migra_platform::{
        NativeOperationId, PlatformContext, RootMode, RootOpen,
        paths::native_path,
        windows::{Directory, catalog::ManagedDirectory, executable::RunningImage},
    };
    use migra_release::native_installation::InstallCatalog;
    use std::sync::Arc;

    let context = || PlatformContext {
        operation_id: NativeOperationId(b"select-installed-migra".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 512 * 1024 * 1024,
        max_write_bytes: 0,
        max_entries: 512,
        max_processes: 1,
    };
    let home = std::env::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or(())?;
    let state = home.join(".migra");
    let root = Directory::open(RootOpen {
        path: native_path(state.as_os_str()),
        mode: RootMode::ExistingReadOnly,
        ctx: context(),
    })
    .map_err(|_| ())?;
    let root = ManagedDirectory::admit(root, &context()).map_err(|_| ())?;
    let catalog = InstallCatalog::open(Arc::new(root), false, false, &context()).map_err(|_| ())?;
    let path = std::env::current_exe().map_err(|_| ())?;
    let image = RunningImage::observe(&context()).map_err(|_| ())?;
    let program = catalog
        .selected_program(&path, &image, &context())
        .map_err(|_| ())?;
    program.forward(std::env::args_os().skip(1)).map_err(|_| ())
}

#[cfg(not(windows))]
fn main() {
    std::process::exit(8);
}
