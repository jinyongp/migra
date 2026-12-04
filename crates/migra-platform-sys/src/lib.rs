//! The native ABI boundary. Product and platform policy remain in safe Rust.

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;
