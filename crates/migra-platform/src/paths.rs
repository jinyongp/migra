//! Lossless lexical checks precede every native lookup. These checks do not
//! establish filesystem spelling, ancestry, or absence of aliasing.

use crate::{NativePath, RelativePath, RelativePathRejection as R};
use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Unix,
    Windows,
}

impl Encoding {
    pub const fn host() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }
}

pub fn validate_relative(path: &RelativePath, encoding: Encoding) -> Result<(), R> {
    if path.segments.is_empty() {
        return Err(R::EmptySegment);
    }
    let mut observed = None;
    // Mixed encodings are rejected independently of which one occurs first.
    for segment in &path.segments {
        let current = match segment {
            NativePath::Unix { .. } => Encoding::Unix,
            NativePath::Windows { .. } => Encoding::Windows,
        };
        if observed.is_some_and(|old| old != current) {
            return Err(R::MixedNativeEncoding);
        }
        observed = Some(current);
    }
    if observed != Some(encoding) {
        return Err(R::ForeignOperatingSystemEncoding);
    }
    for segment in &path.segments {
        match segment {
            NativePath::Unix { bytes } => unix_segment(bytes)?,
            NativePath::Windows { utf16 } => windows_segment(utf16)?,
        }
    }
    Ok(())
}

fn unix_segment(bytes: &[u8]) -> Result<(), R> {
    match bytes {
        [] => Err(R::EmptySegment),
        b"." => Err(R::CurrentDirectory),
        b".." => Err(R::ParentDirectory),
        _ if bytes.contains(&0) => Err(R::Nul),
        _ if bytes[0] == b'/' => Err(R::Rooted),
        _ if bytes.contains(&b'/') => Err(R::SeparatorWithinSegment),
        _ => Ok(()),
    }
}

fn windows_segment(units: &[u16]) -> Result<(), R> {
    if units.is_empty() {
        return Err(R::EmptySegment);
    }
    if units.contains(&0) {
        return Err(R::Nul);
    }
    if units == [46] {
        return Err(R::CurrentDirectory);
    }
    if units == [46, 46] {
        return Err(R::ParentDirectory);
    }
    if units.starts_with(&[92, 92]) || units.starts_with(&[47, 47]) {
        return Err(R::Unc);
    }
    if units[0] == 47 || units[0] == 92 {
        return Err(R::Rooted);
    }
    if units.get(1) == Some(&58) && units[0] <= 127 && (units[0] as u8).is_ascii_alphabetic() {
        return Err(R::DriveQualified);
    }
    if units.contains(&58) {
        return Err(R::AlternateDataStream);
    }
    if units.iter().any(|u| *u == 47 || *u == 92) {
        return Err(R::SeparatorWithinSegment);
    }
    // Win32 trims these characters and recognizes device names with extensions.
    // Reject that ambiguity instead of silently changing the requested filename.
    if matches!(units.last(), Some(32 | 46))
        || units
            .iter()
            .any(|u| *u < 32 || [34, 42, 60, 62, 63, 124].contains(u))
    {
        return Err(R::ReservedName);
    }
    let stem = units.split(|u| *u == 46).next().unwrap_or_default();
    let upper: Vec<u16> = stem
        .iter()
        .map(|u| if (97..=122).contains(u) { u - 32 } else { *u })
        .collect();
    let fixed = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if fixed
        .iter()
        .any(|name| upper.iter().copied().eq(name.encode_utf16()))
        || (upper.len() == 4
            && (upper[..3] == [67, 79, 77] || upper[..3] == [76, 80, 84])
            && ((49..=57).contains(&upper[3]) || [0xb9, 0xb2, 0xb3].contains(&upper[3])))
    {
        return Err(R::ReservedName);
    }
    Ok(())
}

/// Native strings preserve non-Unicode bytes/code units; no replacement decoding.
pub fn native_string(path: NativePath) -> Result<OsString, R> {
    match path {
        #[cfg(unix)]
        NativePath::Unix { bytes } => {
            use std::os::unix::ffi::OsStringExt;
            if bytes.contains(&0) {
                return Err(R::Nul);
            }
            Ok(OsString::from_vec(bytes))
        }
        #[cfg(windows)]
        NativePath::Windows { utf16 } => {
            use std::os::windows::ffi::OsStringExt;
            if utf16.contains(&0) {
                return Err(R::Nul);
            }
            Ok(OsString::from_wide(&utf16))
        }
        _ => Err(R::ForeignOperatingSystemEncoding),
    }
}

#[cfg(unix)]
pub fn native_path(path: &std::ffi::OsStr) -> NativePath {
    use std::os::unix::ffi::OsStrExt;
    NativePath::Unix {
        bytes: path.as_bytes().to_vec(),
    }
}

#[cfg(windows)]
pub fn native_path(path: &std::ffi::OsStr) -> NativePath {
    use std::os::windows::ffi::OsStrExt;
    NativePath::Windows {
        utf16: path.encode_wide().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn windows(name: &str) -> RelativePath {
        RelativePath {
            segments: vec![NativePath::Windows {
                utf16: name.encode_utf16().collect(),
            }],
        }
    }

    #[test]
    fn rejects_escaping_and_windows_aliases_without_normalizing() {
        for (name, expected) in [
            ("..", R::ParentDirectory),
            ("C:x", R::DriveQualified),
            ("file:y", R::AlternateDataStream),
            ("\\\\host", R::Unc),
            ("a/b", R::SeparatorWithinSegment),
            ("COM¹.txt", R::ReservedName),
            ("nul.log", R::ReservedName),
            ("x. ", R::ReservedName),
        ] {
            assert_eq!(
                validate_relative(&windows(name), Encoding::Windows),
                Err(expected)
            );
        }
        assert_eq!(
            validate_relative(&windows("release-α"), Encoding::Windows),
            Ok(())
        );
        assert_eq!(
            validate_relative(&windows("COM10"), Encoding::Windows),
            Ok(())
        );
    }

    #[test]
    fn unix_native_names_are_not_portable_dsl_paths() {
        let path = RelativePath {
            segments: vec![NativePath::Unix {
                bytes: b"C:\\native\xff".to_vec(),
            }],
        };
        assert_eq!(validate_relative(&path, Encoding::Unix), Ok(()));
        assert_eq!(
            validate_relative(&path, Encoding::Windows),
            Err(R::ForeignOperatingSystemEncoding)
        );
        let mixed = RelativePath {
            segments: vec![
                NativePath::Unix {
                    bytes: b"a".to_vec(),
                },
                NativePath::Windows { utf16: vec![98] },
            ],
        };
        assert_eq!(
            validate_relative(&mixed, Encoding::Unix),
            Err(R::MixedNativeEncoding)
        );
        assert_eq!(
            validate_relative(&RelativePath { segments: vec![] }, Encoding::Unix),
            Err(R::EmptySegment)
        );
    }
}
