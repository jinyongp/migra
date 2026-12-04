//! Retain an offline package using the asset handles admitted by release verification.
use crate::{
    VerifiedReleaseToken,
    native_materialization::{
        NativeMaterializationError as Error, SnapshotReader, context, digest, length, relative,
        stage_member,
    },
};
use migra_contracts::{BlobRef, codec::sha256};
#[cfg(unix)]
use migra_platform::unix::catalog::ManagedDirectory;
#[cfg(windows)]
use migra_platform::windows::catalog::ManagedDirectory;
use migra_platform::{
    FsMutation, NativeDurability, PlatformContext, PlatformErrorCode, ReadOpen, RootMode,
    read_only::ReadOnlyTypes,
};
use std::{collections::BTreeSet, io::Read};

const DESCRIPTOR: &str = "bundle.json";

pub fn retain_verified_bundle(
    state: &ManagedDirectory,
    verified: &VerifiedReleaseToken<ReadOnlyTypes>,
    ctx: &PlatformContext,
) -> Result<(), Error> {
    let (bundle, descriptor) = verified.bundle.as_ref().ok_or(Error::Integrity)?;
    let retained =
        state.open_private_child("release-cache", RootMode::CreatePrivateIfAbsent, ctx)?;
    let version = &verified.summary().version.0;
    let lock = sha256(version.as_bytes());
    let _writer = retained.acquire_resource_writer(&lock.0[7..], ctx)?;
    if bundle
        .assets
        .iter()
        .any(|item| item.path.0 == DESCRIPTOR || item.path.0.starts_with("bundle.json/"))
    {
        return Err(Error::Integrity);
    }
    let descriptor_blob = BlobRef {
        digest: sha256(descriptor),
        byte_length: migra_contracts::UInt64Decimal(descriptor.len().to_string()),
    };
    match retained.open_private_child(version, RootMode::ExistingReadOnly, ctx) {
        Ok(directory) => {
            verify(&directory, DESCRIPTOR, &descriptor_blob, ctx)?;
            for asset in &bundle.assets {
                verify(&directory, &asset.path.0, &asset.blob, ctx)?;
            }
            return durable(retained.sync_metadata(ctx)?, version);
        }
        Err(cause) if cause.code == PlatformErrorCode::Missing => {}
        Err(cause) => return Err(cause.into()),
    }

    let mut stage = retained.stage_directory(context(ctx))?;
    let mut directories = BTreeSet::new();
    let mut chunk = vec![0; 65_536];
    for asset in &bundle.assets {
        let name = &asset.path.0;
        let file = relative(name);
        let snapshot = verified
            ._assets
            .iter()
            .find(|item| item.blob == asset.blob)
            .ok_or(Error::Integrity)?;
        let size = length(&asset.blob.byte_length)?;
        let mut reader = SnapshotReader {
            reader: snapshot
                .snapshot
                .read
                .duplicate_reader(context(ctx), size)?,
            offset: 0,
            size,
        };
        stage_member(&mut stage, &mut directories, name, false)?;
        let mut offset = 0;
        while offset < size {
            let count = reader.read(&mut chunk).map_err(|_| Error::Integrity)?;
            if count == 0 || stage.append(&file, offset, &chunk[..count])? != count as u64 {
                return Err(Error::Integrity);
            }
            offset += count as u64;
        }
        if digest(stage.digest_registered(&file)?) != asset.blob.digest {
            return Err(Error::Integrity);
        }
    }
    stage_member(&mut stage, &mut directories, DESCRIPTOR, false)?;
    let marker = relative(DESCRIPTOR);
    if stage.append(&marker, 0, descriptor)? != descriptor.len() as u64
        || digest(stage.digest_registered(&marker)?) != descriptor_blob.digest
    {
        return Err(Error::Integrity);
    }
    durable(stage.sync()?, version)?;
    match retained.publish_directory(stage, relative(version)) {
        FsMutation::Applied { durability, .. } => durable(durability, version),
        FsMutation::Rejected { error } => Err(error.into()),
        _ => Err(Error::Unknown {
            directory_name: version.clone(),
        }),
    }
}

fn verify(
    root: &ManagedDirectory,
    name: &str,
    blob: &BlobRef,
    ctx: &PlatformContext,
) -> Result<(), Error> {
    let bytes = length(&blob.byte_length)?;
    let input = root.read_file(ReadOpen {
        relative: relative(name),
        expected_identity: None,
        max_bytes: bytes,
        ctx: context(ctx),
    })?;
    if input.observe()?.byte_length != bytes || digest(input.digest()?) != blob.digest {
        return Err(Error::Integrity);
    }
    Ok(())
}

pub(crate) fn durable(durability: NativeDurability, version: &str) -> Result<(), Error> {
    match durability {
        NativeDurability::Confirmed { .. } => Ok(()),
        _ => Err(Error::Unknown {
            directory_name: version.into(),
        }),
    }
}
