//! The native release archive profile uses POSIX ustar regular files only.
use migra_contracts::{BlobRef, release::ArchiveMember};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, io::Read};

const BLOCK: usize = 512;
const CHUNK: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveError {
    InvalidHeader,
    UnexpectedMember,
    MissingMember,
    DigestMismatch,
    Budget,
    Source,
    Stage,
}

/// Visit only the exact signed member inventory. The caller owns a private,
/// unpublished stage, and may publish it only once this function succeeds.
/// The member sink is called at offset zero for empty files too.
pub fn unpack_ustar(
    input: impl Read,
    archive: &BlobRef,
    members: &[ArchiveMember],
    max_members: u64,
    max_output_bytes: u64,
    mut sink: impl FnMut(&ArchiveMember, u64, &[u8]) -> Result<(), ArchiveError>,
) -> Result<(), ArchiveError> {
    if members.is_empty() || members.len() as u64 > max_members {
        return Err(ArchiveError::Budget);
    }
    let len = length(archive)?;
    if len < (BLOCK * 2) as u64 || !len.is_multiple_of(BLOCK as u64) {
        return Err(ArchiveError::InvalidHeader);
    }
    let mut pending = BTreeMap::new();
    let mut remaining = max_output_bytes;
    for member in members {
        if !valid_path(&member.path.0) || pending.insert(member.path.0.as_str(), member).is_some() {
            return Err(ArchiveError::UnexpectedMember);
        }
        remaining = remaining
            .checked_sub(length(&member.blob)?)
            .ok_or(ArchiveError::Budget)?;
    }
    let mut reader = DigestReader {
        input,
        digest: Sha256::new(),
        remaining: len,
    };
    let mut block = [0; BLOCK];
    let mut contents = [0; CHUNK];
    loop {
        reader.exact(&mut block)?;
        if block.iter().all(|byte| *byte == 0) {
            break;
        }
        let (path, size) = header(&block)?;
        let member = pending
            .remove(path.as_str())
            .ok_or(ArchiveError::UnexpectedMember)?;
        if size != length(&member.blob)? {
            return Err(ArchiveError::DigestMismatch);
        }
        if size == 0 {
            sink(member, 0, &[])?;
        }
        let mut digest = Sha256::new();
        let mut offset = 0;
        while offset < size {
            let count = (size - offset).min(CHUNK as u64) as usize;
            let bytes = &mut contents[..count];
            reader.exact(bytes)?;
            digest.update(&*bytes);
            sink(member, offset, bytes)?;
            offset += count as u64;
        }
        if !matches_digest(&member.blob, digest.finalize().into()) {
            return Err(ArchiveError::DigestMismatch);
        }
        let padding = (BLOCK - (size % BLOCK as u64) as usize) % BLOCK;
        reader.zeroes(&mut block[..padding])?;
    }
    if !pending.is_empty() {
        return Err(ArchiveError::MissingMember);
    }
    reader.zeroes(&mut block)?;
    while reader.remaining != 0 {
        let count = reader.remaining.min(CHUNK as u64) as usize;
        reader.zeroes(&mut contents[..count])?;
    }
    if !matches_digest(archive, reader.digest.finalize().into()) {
        return Err(ArchiveError::DigestMismatch);
    }
    if reader
        .input
        .read(&mut block[..1])
        .map_err(|_| ArchiveError::Source)?
        != 0
    {
        return Err(ArchiveError::InvalidHeader);
    }
    Ok(())
}

struct DigestReader<R> {
    input: R,
    digest: Sha256,
    remaining: u64,
}

impl<R: Read> DigestReader<R> {
    fn exact(&mut self, bytes: &mut [u8]) -> Result<(), ArchiveError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(ArchiveError::InvalidHeader)?;
        self.input
            .read_exact(bytes)
            .map_err(|_| ArchiveError::Source)?;
        self.digest.update(bytes);
        Ok(())
    }

    fn zeroes(&mut self, bytes: &mut [u8]) -> Result<(), ArchiveError> {
        self.exact(bytes)?;
        if bytes.iter().any(|byte| *byte != 0) {
            return Err(ArchiveError::InvalidHeader);
        }
        Ok(())
    }
}

fn header(block: &[u8; BLOCK]) -> Result<(String, u64), ArchiveError> {
    if &block[257..265] != b"ustar\x0000"
        || !matches!(block[156], 0 | b'0')
        || block[157..257].iter().any(|byte| *byte != 0)
    {
        return Err(ArchiveError::InvalidHeader);
    }
    let computed = block[..148]
        .iter()
        .chain(&block[156..])
        .map(|byte| u64::from(*byte))
        .sum::<u64>()
        + 8 * u64::from(b' ');
    if octal(&block[148..156])? != computed {
        return Err(ArchiveError::InvalidHeader);
    }
    let name = text(&block[..100])?;
    let prefix = text(&block[345..500])?;
    let path = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    if !valid_path(&path) {
        return Err(ArchiveError::UnexpectedMember);
    }
    Ok((path, octal(&block[124..136])?))
}

fn valid_path(path: &str) -> bool {
    !path.contains(['\\', ':', '\0'])
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
}

fn text(field: &[u8]) -> Result<&str, ArchiveError> {
    let length = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    if field[length..].iter().any(|byte| *byte != 0) {
        return Err(ArchiveError::InvalidHeader);
    }
    std::str::from_utf8(&field[..length]).map_err(|_| ArchiveError::InvalidHeader)
}

fn octal(field: &[u8]) -> Result<u64, ArchiveError> {
    let value = std::str::from_utf8(field).map_err(|_| ArchiveError::InvalidHeader)?;
    let digits = value.trim_start_matches(' ').trim_end_matches(['\0', ' ']);
    if digits.is_empty() || !digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return Err(ArchiveError::InvalidHeader);
    }
    u64::from_str_radix(digits, 8).map_err(|_| ArchiveError::InvalidHeader)
}

fn length(blob: &BlobRef) -> Result<u64, ArchiveError> {
    blob.byte_length
        .0
        .parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == blob.byte_length.0)
        .ok_or(ArchiveError::InvalidHeader)
}

fn matches_digest(blob: &BlobRef, digest: [u8; 32]) -> bool {
    let mut actual = String::with_capacity(71);
    actual.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(actual, "{byte:02x}");
    }
    blob.digest.0 == actual
}

#[cfg(test)]
pub(crate) mod tests;
