//! Stable set ordering and semantic hashing of portable retention closures.
use crate::errors::ObjectValidationError as Error;
use migra_contracts::{storage::*, storage_codec};

pub const DOMAIN: &str = storage_codec::STORED_CLOSURE_DOMAIN;

/// Construct a fixed closure digest. This does not prove availability, semantic
/// dependency completeness, protected-data recovery, or execution authority.
pub fn seal(closure: StoredClosure) -> Result<StoredClosure, Error> {
    storage_codec::seal_stored_closure(closure).map_err(|_| Error::InvalidDescriptor)
}
pub fn verify(closure: &StoredClosure) -> Result<StoredClosure, Error> {
    let normalized = seal(closure.clone())?;
    if normalized.digest != closure.digest {
        return Err(Error::DigestMismatch);
    }
    Ok(normalized)
}
pub fn members(closure: &StoredClosure) -> Vec<ResourceSubject> {
    let mut members = Vec::new();
    for artifact in closure
        .artifacts
        .iter()
        .chain(&closure.protected_dependencies)
    {
        let subject = ResourceSubject::Artifact {
            artifact: artifact.clone(),
        };
        if !members.contains(&subject) {
            members.push(subject);
        }
    }
    members.extend(
        closure
            .blobs
            .iter()
            .cloned()
            .map(|blob| ResourceSubject::Blob { blob }),
    );
    members.extend(
        closure
            .runtimes
            .iter()
            .cloned()
            .map(|requirement| ResourceSubject::RuntimeBytes { requirement }),
    );
    members
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{ArtifactRef, UInt64Decimal, codec};
    fn closure() -> StoredClosure {
        let root = ArtifactRef {
            kind: "migra.test".into(),
            format_revision: 1,
            digest: codec::sha256(b"root"),
            byte_length: UInt64Decimal("4".into()),
        };
        let artifacts = [b"a".as_slice(), b"b".as_slice()]
            .into_iter()
            .map(|bytes| ArtifactRef {
                digest: codec::sha256(bytes),
                ..root.clone()
            })
            .collect();
        StoredClosure {
            root,
            artifacts,
            blobs: vec![],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        }
    }
    #[test]
    fn set_order_does_not_change_a_closure_and_duplicate_members_are_rejected() {
        let first = seal(closure()).unwrap();
        let mut reordered = first.clone();
        reordered.artifacts.reverse();
        assert_eq!(verify(&reordered).unwrap(), first);
        let mut duplicate = first.clone();
        duplicate.artifacts.push(duplicate.artifacts[0].clone());
        assert_eq!(seal(duplicate).unwrap_err(), Error::InvalidDescriptor);
        let mut changed = first;
        changed.artifacts[0].digest = codec::sha256(b"changed");
        assert_eq!(verify(&changed).unwrap_err(), Error::DigestMismatch);
    }
}
