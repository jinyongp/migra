//! Explicit scalar/reference conversion at the storage boundary.
use migra_contracts as wire;
use migra_core::{self as core, ScalarSemantics, StandardScalars};

pub(crate) const MUTATION_DOMAIN: &str = "migra/catalog-mutation/1/jcs-rfc8785-v1";
pub(crate) fn digest(value: &core::Digest) -> wire::Digest {
    wire::Digest(format!(
        "sha256:{}",
        value
            .bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}
pub(crate) fn artifact(value: &core::ArtifactRef) -> wire::ArtifactRef {
    wire::ArtifactRef {
        kind: value.kind.as_str().into(),
        format_revision: value.format_revision.get(),
        digest: digest(&value.digest),
        byte_length: wire::UInt64Decimal(value.byte_length.to_string()),
    }
}
pub(crate) fn blob(value: &core::BlobRef) -> wire::BlobRef {
    wire::BlobRef {
        digest: digest(&value.digest),
        byte_length: wire::UInt64Decimal(value.byte_length.to_string()),
    }
}
pub(crate) fn expected(value: core::ExpectedRevision) -> wire::storage::ExpectedRevision {
    match value {
        core::ExpectedRevision::Absent => wire::storage::ExpectedRevision::Absent {},
        core::ExpectedRevision::Exact { revision } => wire::storage::ExpectedRevision::Exact {
            revision: wire::Revision(revision.as_str().into()),
        },
    }
}
pub(crate) fn mutation_digest(value: &wire::Digest) -> core::Digest {
    fixed_digest(value, MUTATION_DOMAIN)
}
pub(crate) fn fixed_digest(value: &wire::Digest, domain: &str) -> core::Digest {
    // Only called on the digest returned by the fixed canonical SHA-256 backend.
    let mut bytes = [0; 32];
    for (index, pair) in value.0.as_bytes()[7..]
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        bytes[index] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    StandardScalars
        .digest(
            StandardScalars.name(domain.into()).expect("fixed domain"),
            core::DigestAlgorithm::Sha256,
            bytes,
        )
        .expect("fixed SHA-256 digest")
}
pub(crate) fn child(original: &core::OperationId, phase: &str) -> core::OperationId {
    let value = serde_json::json!({"operation": original.as_str(), "phase": phase});
    let digest = wire::codec::canonical_json("migra/storage-child/1/jcs-rfc8785-v1", &value)
        .expect("two validated string scalars are canonicalizable")
        .digest;
    StandardScalars
        .identity(format!("storage:{}", &digest.0[7..]))
        .expect("fixed child identity")
}
