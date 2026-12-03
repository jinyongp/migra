use std::collections::{BTreeMap, btree_map::Entry};
use std::time::Instant;

use migra_contracts::{BlobRef, Digest};
use migra_platform::{NativeChunk, NativeReadRange, PlatformTypes, ReadHandle};
use sha2::{Digest as _, Sha256};

use crate::{AssetSnapshot, ReleaseContext, ReleaseSelection};

const CHUNK_BYTES: u64 = 128 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReleaseAssetError {
    Budget,
    Duplicate,
    Integrity,
    Unavailable(BlobRef),
}

impl ReleaseSelection<'_> {
    /// Reads the archive, installer, SBOM and other selected blobs in bounded
    /// chunks. A consumer must hash the bytes it copies into the private stage
    /// again before publication because ordinary read handles can see changes.
    pub fn verify_asset_bytes<P: PlatformTypes>(
        &self,
        context: &ReleaseContext,
        assets: &mut [AssetSnapshot<P>],
    ) -> Result<(), ReleaseAssetError> {
        let mut inventory = ReleaseAssets::new(context, assets)?;
        for expected in self.asset_blobs() {
            inventory.verify(expected)?;
        }
        Ok(())
    }
}

pub(crate) struct ReleaseAssets<'a, P: PlatformTypes> {
    files: BTreeMap<(String, u64), (&'a mut P::Read, bool)>,
    remaining_bytes: u64,
    deadline: Option<Instant>,
}

impl<'a, P: PlatformTypes> ReleaseAssets<'a, P> {
    pub(crate) fn new(
        context: &ReleaseContext,
        assets: &'a mut [AssetSnapshot<P>],
    ) -> Result<Self, ReleaseAssetError> {
        let limit = |name| {
            context
                .budget
                .limits
                .iter()
                .find_map(|(key, value)| (key.as_str() == name && *value > 0).then_some(*value))
                .ok_or(ReleaseAssetError::Budget)
        };
        let remaining_bytes = limit("release.asset_bytes")?;
        if assets.len() as u64 > limit("release.asset_count")? {
            return Err(ReleaseAssetError::Budget);
        }
        let mut files = BTreeMap::new();
        for asset in assets {
            if asset.blob != asset.snapshot.blob {
                return Err(ReleaseAssetError::Integrity);
            }
            match files.entry(blob_key(&asset.blob)?) {
                Entry::Vacant(entry) => {
                    entry.insert((&mut asset.snapshot.read, false));
                }
                Entry::Occupied(_) => return Err(ReleaseAssetError::Duplicate),
            }
        }
        Ok(Self {
            files,
            remaining_bytes,
            deadline: context.deadline,
        })
    }

    pub(crate) fn verify(&mut self, expected: &BlobRef) -> Result<(), ReleaseAssetError> {
        let key = blob_key(expected)?;
        if self.files.get(&key).is_some_and(|(_, verified)| *verified) {
            return Ok(());
        }
        self.read_blob(expected, key, |_| {})
    }

    pub(crate) fn metadata(&mut self, expected: &BlobRef) -> Result<Vec<u8>, ReleaseAssetError> {
        let key = blob_key(expected)?;
        if key.1 > crate::signed_release::MAX_METADATA_BYTES as u64 {
            return Err(ReleaseAssetError::Budget);
        }
        let mut bytes = Vec::new();
        self.read_blob(expected, key, |chunk| bytes.extend_from_slice(chunk))?;
        Ok(bytes)
    }

    fn read_blob(
        &mut self,
        expected: &BlobRef,
        key: (String, u64),
        retain: impl FnMut(&[u8]),
    ) -> Result<(), ReleaseAssetError> {
        let (read, verified) = self
            .files
            .get_mut(&key)
            .ok_or_else(|| ReleaseAssetError::Unavailable(expected.clone()))?;
        let next_budget = self
            .remaining_bytes
            .checked_sub(key.1)
            .ok_or(ReleaseAssetError::Budget)?;
        if expired(self.deadline) {
            return Err(ReleaseAssetError::Budget);
        }
        let observed = read
            .observe()
            .map_err(|_| ReleaseAssetError::Unavailable(expected.clone()))?;
        if !observed.regular_file || observed.byte_length != key.1 {
            return Err(ReleaseAssetError::Integrity);
        }
        verify_chunks(
            expected,
            key.1,
            self.deadline,
            |range| {
                read.read(range)
                    .map_err(|_| ReleaseAssetError::Unavailable(expected.clone()))
            },
            retain,
        )?;
        self.remaining_bytes = next_budget;
        *verified = true;
        Ok(())
    }
}

fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|limit| Instant::now() >= limit)
}

fn blob_key(blob: &BlobRef) -> Result<(String, u64), ReleaseAssetError> {
    let length = blob
        .byte_length
        .0
        .parse::<u64>()
        .ok()
        .filter(|len| len.to_string() == blob.byte_length.0)
        .ok_or(ReleaseAssetError::Integrity)?;
    let hex = blob
        .digest
        .0
        .strip_prefix("sha256:")
        .filter(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(ReleaseAssetError::Integrity)?;
    Ok((hex.into(), length))
}

fn verify_chunks(
    expected: &BlobRef,
    length: u64,
    deadline: Option<Instant>,
    mut read: impl FnMut(NativeReadRange) -> Result<NativeChunk, ReleaseAssetError>,
    mut retain: impl FnMut(&[u8]),
) -> Result<(), ReleaseAssetError> {
    use std::fmt::Write;
    let mut offset = 0;
    let mut hash = Sha256::new();
    loop {
        if expired(deadline) {
            return Err(ReleaseAssetError::Budget);
        }
        let max_bytes = (length - offset).clamp(1, CHUNK_BYTES);
        let chunk = read(NativeReadRange { offset, max_bytes })?;
        let count = chunk.bytes.len() as u64;
        if chunk.offset != offset
            || count > max_bytes
            || count > length - offset
            || (!chunk.end && count == 0)
        {
            return Err(ReleaseAssetError::Integrity);
        }
        hash.update(&chunk.bytes);
        retain(&chunk.bytes);
        offset += count;
        if chunk.end {
            if offset != length {
                return Err(ReleaseAssetError::Integrity);
            }
            break;
        }
    }
    if expired(deadline) {
        return Err(ReleaseAssetError::Budget);
    }
    let mut digest = String::from("sha256:");
    for b in hash.finalize() {
        write!(digest, "{b:02x}").expect("writing to a String cannot fail");
    }
    if Digest(digest) != expected.digest {
        return Err(ReleaseAssetError::Integrity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{UInt64Decimal, codec::sha256};

    #[test]
    fn exact_bytes_and_eof_are_verified_across_short_reads() {
        let expected = BlobRef {
            digest: sha256(b"abcd"),
            byte_length: UInt64Decimal("4".into()),
        };
        let read = |bytes: &[u8], range: NativeReadRange| {
            let start = range.offset as usize;
            let end = (start + 2).min(bytes.len());
            Ok(NativeChunk {
                offset: range.offset,
                bytes: bytes[start..end].to_vec(),
                end: end == bytes.len(),
            })
        };
        assert_eq!(
            verify_chunks(&expected, 4, None, |range| read(b"abcd", range), |_| {}),
            Ok(())
        );
        for bytes in [b"abce".as_slice(), b"ab", b"abcde"] {
            assert_eq!(
                verify_chunks(&expected, 4, None, |range| read(bytes, range), |_| {}),
                Err(ReleaseAssetError::Integrity)
            );
        }
        assert_eq!(
            verify_chunks(
                &expected,
                4,
                None,
                |_| Ok(NativeChunk {
                    offset: 0,
                    bytes: vec![],
                    end: false,
                }),
                |_| {}
            ),
            Err(ReleaseAssetError::Integrity)
        );
        assert_eq!(
            verify_chunks(
                &expected,
                4,
                Some(Instant::now()),
                |_| panic!("expired reads must stop"),
                |_| {}
            ),
            Err(ReleaseAssetError::Budget)
        );
    }
}
