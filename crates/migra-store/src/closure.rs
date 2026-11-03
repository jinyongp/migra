//! Stable set ordering and semantic hashing of portable retention closures.
use crate::errors::ObjectValidationError as Error;
use migra_contracts::{codec, storage::*, storage_codec};
use serde_json::Value;

pub const DOMAIN: &str = "migra/stored-closure/1/jcs-rfc8785-v1";

/// Construct a fixed closure digest. This does not prove availability, semantic
/// dependency completeness, protected-data recovery, or execution authority.
pub fn seal(mut closure: StoredClosure) -> Result<StoredClosure, Error> {
    closure.digest = codec::sha256(b"");
    let mut value = serde_json::to_value(&closure).map_err(|_| Error::InvalidDescriptor)?;
    storage_codec::validate_stored_closure(&value).map_err(|_| Error::InvalidDescriptor)?;
    for field in ["artifacts", "blobs", "runtimes", "protected_dependencies"] {
        let array = value[field]
            .as_array_mut()
            .ok_or(Error::InvalidDescriptor)?;
        let mut entries = array
            .drain(..)
            .map(|entry| {
                codec::canonical_json(DOMAIN, &entry)
                    .map(|encoded| (encoded.bytes, entry))
                    .map_err(|_| Error::InvalidDescriptor)
            })
            .collect::<Result<Vec<_>, _>>()?;
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        array.extend(entries.into_iter().map(|(_, entry)| entry));
    }
    if closure.artifacts.contains(&closure.root)
        || closure.protected_dependencies.contains(&closure.root)
    {
        return Err(Error::InvalidDescriptor);
    }
    let mut manifest = value.clone();
    manifest
        .as_object_mut()
        .ok_or(Error::InvalidDescriptor)?
        .remove("digest");
    value["digest"] = Value::String(
        codec::canonical_json(DOMAIN, &manifest)
            .map_err(|_| Error::InvalidDescriptor)?
            .digest
            .0,
    );
    serde_json::from_value(value).map_err(|_| Error::InvalidDescriptor)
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
    use migra_contracts::{ArtifactRef, UInt64Decimal};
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
