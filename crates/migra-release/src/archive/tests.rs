use super::*;
use migra_contracts::{
    UInt64Decimal,
    codec::sha256,
    release::{ArchiveMemberRole, RelativePath},
};

pub(crate) fn blob(bytes: &[u8]) -> BlobRef {
    BlobRef {
        digest: sha256(bytes),
        byte_length: UInt64Decimal(bytes.len().to_string()),
    }
}

pub(crate) fn member(path: &str, bytes: &[u8]) -> ArchiveMember {
    ArchiveMember {
        path: RelativePath(path.into()),
        role: ArchiveMemberRole::Executable,
        blob: blob(bytes),
        executable: true,
    }
}

fn entry(bytes: &mut Vec<u8>, path: &str, payload: &[u8], kind: u8) {
    let mut header = [0; BLOCK];
    header[..path.len()].copy_from_slice(path.as_bytes());
    header[100..108].copy_from_slice(b"0000755\0");
    let length = format!("{:011o}\0", payload.len());
    header[124..136].copy_from_slice(length.as_bytes());
    header[148..156].fill(b' ');
    header[156] = kind;
    header[257..265].copy_from_slice(b"ustar\x0000");
    let check = format!(
        "{:06o}\0 ",
        header.iter().map(|byte| u64::from(*byte)).sum::<u64>()
    );
    header[148..156].copy_from_slice(check.as_bytes());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(payload);
    bytes.resize(bytes.len().next_multiple_of(BLOCK), 0);
}

pub(crate) fn archive(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (path, payload, kind) in entries {
        entry(&mut bytes, path, payload, *kind);
    }
    bytes.resize(bytes.len() + 2 * BLOCK, 0);
    bytes
}

#[test]
fn validates_exact_members_and_writes_bounded_chunks_to_the_stage() {
    let payload = vec![42; 71_123];
    let bytes = archive(&[("bin/migra", &payload, b'0'), ("extra.txt", b"", b'0')]);
    let members = [member("bin/migra", &payload), member("extra.txt", b"")];
    let mut writes = BTreeMap::<_, Vec<u8>>::new();
    unpack_ustar(
        bytes.as_slice(),
        &blob(&bytes),
        &members,
        2,
        75_000,
        |member, offset, chunk| {
            assert!(chunk.len() <= CHUNK);
            let entry = writes.entry(member.path.0.clone()).or_default();
            assert_eq!(offset, entry.len() as u64);
            entry.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(writes["bin/migra"], payload);
    assert!(writes["extra.txt"].is_empty());
}

#[test]
fn rejects_wrong_inventory_paths_types_digests_and_budgets() {
    let members = [member("migra", b"approved")];
    let cases = [
        (
            archive(&[("../migra", b"approved", b'0')]),
            ArchiveError::UnexpectedMember,
        ),
        (
            archive(&[("migra", b"approved", b'2')]),
            ArchiveError::InvalidHeader,
        ),
        (
            archive(&[("foreign", b"approved", b'0')]),
            ArchiveError::UnexpectedMember,
        ),
        (
            archive(&[("migra", b"replaced", b'0')]),
            ArchiveError::DigestMismatch,
        ),
        (
            archive(&[("migra", b"approved", b'0'), ("migra", b"approved", b'0')]),
            ArchiveError::UnexpectedMember,
        ),
        (archive(&[]), ArchiveError::MissingMember),
    ];
    for (archive, expected) in cases {
        assert_eq!(
            unpack_ustar(
                archive.as_slice(),
                &blob(&archive),
                &members,
                1,
                32,
                |_, _, _| Ok(())
            ),
            Err(expected)
        );
    }
    let bytes = archive(&[("migra", b"approved", b'0')]);
    assert_eq!(
        unpack_ustar(
            bytes.as_slice(),
            &blob(&bytes),
            &members,
            1,
            7,
            |_, _, _| Ok(())
        ),
        Err(ArchiveError::Budget)
    );
    let mut tail = bytes.clone();
    tail.extend(b"additional data");
    assert_eq!(
        unpack_ustar(
            tail.as_slice(),
            &blob(&bytes),
            &members,
            1,
            32,
            |_, _, _| Ok(())
        ),
        Err(ArchiveError::InvalidHeader)
    );
}
