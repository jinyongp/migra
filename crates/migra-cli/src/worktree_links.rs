//! Private source-to-project links. The native source incarnation is the lookup key.
use crate::local_initialization::native;
use migra_app::foundation::CallContext;
use migra_contracts::{
    self as w, Digest, OpaqueId, Revision,
    worktree_links::{Link, LinkCatalog, Receipt},
};
use migra_core::ErrorCode;
use migra_host::local_roots::RegisteredLocalRoots;
use migra_platform::{
    FsMutation, NativeDurability, NativePath, NativeReadRange, PlatformError, PlatformErrorCode,
    RelativePath, Sha256Bytes,
    unix::source::{SourceDirectory, SourceExpected, SourcePublishRequest, SourceReaderGuard},
};

const BYTES: u64 = 524_288;
const FILE: &str = "worktree-links.json";
const DOMAIN: &str = "migra/worktree-links/1/jcs-rfc8785-v1";

pub(crate) struct RoutedSource {
    pub roots: RegisteredLocalRoots,
    pub link: Link,
    _guard: SourceReaderGuard,
}

pub(crate) fn route(
    roots: RegisteredLocalRoots,
    call: &CallContext,
) -> Result<Option<RoutedSource>, ErrorCode> {
    let files = roots.state().owned_files(&native(call)).map_err(platform)?;
    let (catalog, _) = read(&roots, &files, call)?;
    if !catalog
        .links
        .iter()
        .any(|link| link.source_root.0 == roots.source_id().as_str())
    {
        return Ok(None);
    }
    let guard = files
        .acquire_reader(roots.state(), &native(call))
        .map_err(platform)?;
    let (catalog, _) = read(&roots, &files, call)?;
    let link = catalog
        .links
        .into_iter()
        .find(|link| link.source_root.0 == roots.source_id().as_str())
        .ok_or(ErrorCode::Conflict)?;
    if !link.linked || link.worktree.0 != roots.worktree_id().as_str() {
        return Err(ErrorCode::Denied);
    }
    Ok(Some(RoutedSource {
        roots,
        link,
        _guard: guard,
    }))
}

pub(crate) fn list(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
) -> Result<Vec<Link>, ErrorCode> {
    let files = roots.state().owned_files(&native(call)).map_err(platform)?;
    Ok(read(roots, &files, call)?.0.links)
}

pub(crate) fn replay(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    id: &OpaqueId,
    meaning: &Digest,
) -> Result<Option<Link>, ErrorCode> {
    let files = roots.state().owned_files(&native(call)).map_err(platform)?;
    let (catalog, _) = read(roots, &files, call)?;
    match catalog
        .requests
        .into_iter()
        .find(|receipt| receipt.id == *id)
    {
        Some(receipt) if receipt.meaning == *meaning => {
            durable(roots, call)?;
            Ok(Some(receipt.result))
        }
        Some(_) => Err(ErrorCode::Conflict),
        None => Ok(None),
    }
}

pub(crate) enum Change {
    Link(Link),
    Unlink { project: OpaqueId, source: OpaqueId },
}

pub(crate) async fn change(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    id: &OpaqueId,
    meaning: &Digest,
    change: Change,
    expected: Option<&Revision>,
    admit: impl Future<Output = Result<(), ErrorCode>>,
) -> Result<(Link, bool), (ErrorCode, bool)> {
    let no_effect = |error| (error, false);
    let native = || native(call);
    let files = roots
        .state()
        .owned_files(&native())
        .map_err(|e| no_effect(platform(e)))?;
    let guard = files
        .acquire_writer(roots.state(), &native())
        .map_err(|e| no_effect(platform(e)))?;
    let (mut catalog, revision) = read(roots, &files, call).map_err(no_effect)?;
    if let Some(original) = catalog.requests.iter().find(|receipt| receipt.id == *id) {
        if original.meaning != *meaning {
            return Err(no_effect(ErrorCode::Conflict));
        }
        durable(roots, call).map_err(|code| (code, true))?;
        return Ok((original.result.clone(), true));
    }
    let (source, project) = match &change {
        Change::Link(link) => (&link.source_root, &link.project),
        Change::Unlink { project, source } => (source, project),
    };
    let index = catalog
        .links
        .iter()
        .position(|link| &link.source_root == source);
    let current = index.map(|position| &catalog.links[position]);
    if current.is_some_and(|link| &link.project != project) {
        return Err(no_effect(ErrorCode::Conflict));
    }
    if current.map(|link| &link.revision) != expected {
        return Err(no_effect(ErrorCode::Conflict));
    }
    let mut selected = match change {
        Change::Link(link) if current.is_none_or(|link| !link.linked) => link,
        Change::Unlink { .. } if current.is_some_and(|link| link.linked) => {
            let mut prior = current.expect("checked current link").clone();
            prior.linked = false;
            prior
        }
        _ => return Err(no_effect(ErrorCode::Conflict)),
    };
    admit.await.map_err(no_effect)?;
    selected.revision = Revision(
        w::codec::canonical_json(
            "migra/worktree-link-revision/1/jcs-rfc8785-v1",
            &serde_json::json!({"request": id, "meaning": meaning}),
        )
        .map_err(|_| no_effect(ErrorCode::InvalidInput))?
        .digest
        .0,
    );
    match index {
        Some(index) => catalog.links[index] = selected.clone(),
        None => catalog.links.push(selected.clone()),
    }
    catalog
        .links
        .sort_by(|left, right| left.source_root.0.cmp(&right.source_root.0));
    catalog.requests.push(Receipt {
        id: id.clone(),
        meaning: meaning.clone(),
        result: selected.clone(),
    });
    let value = serde_json::to_value(&catalog).map_err(|_| no_effect(ErrorCode::Internal))?;
    let bytes = w::codec::canonical_json(DOMAIN, &value)
        .map_err(|_| no_effect(ErrorCode::IntegrityFailed))?
        .bytes;
    if bytes.len() as u64 > BYTES {
        return Err(no_effect(ErrorCode::BudgetExceeded));
    }
    let mut stage = files
        .stage_file(native())
        .map_err(|e| no_effect(platform(e)))?;
    stage
        .append(0, &bytes)
        .map_err(|e| no_effect(platform(e)))?;
    let digest = stage.digest().map_err(|e| no_effect(platform(e)))?;
    stage.sync().map_err(|e| no_effect(platform(e)))?;
    let expected = revision.map_or(SourceExpected::Absent, |revision| SourceExpected::Exact {
        revision,
    });
    match files.compare_publish(
        stage,
        &guard,
        SourcePublishRequest {
            relative: path(),
            root_scope: roots.host_id().as_str().as_bytes(),
            expected,
            expected_sha256: digest,
            ctx: native(),
        },
    ) {
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { .. },
            ..
        } => Ok((selected, false)),
        FsMutation::Rejected { error } if !error.may_have_mutated => {
            Err(no_effect(platform(error)))
        }
        _ => Err((ErrorCode::Unavailable, true)),
    }
}

fn read(
    roots: &RegisteredLocalRoots,
    files: &SourceDirectory,
    call: &CallContext,
) -> Result<(LinkCatalog, Option<Sha256Bytes>), ErrorCode> {
    let source = match files.read(path(), BYTES, native(call)) {
        Ok(source) => source,
        Err(error) if error.code == PlatformErrorCode::Missing => {
            return Ok((
                LinkCatalog {
                    host: OpaqueId(roots.host_id().as_str().into()),
                    links: vec![],
                    requests: vec![],
                },
                None,
            ));
        }
        Err(error) => return Err(platform(error)),
    };
    source.require_private().map_err(platform)?;
    let digest = source.digest().map_err(platform)?;
    let observation = source
        .observe(roots.host_id().as_str().as_bytes(), digest)
        .map_err(platform)?;
    let bytes = read_all(&source)?;
    let value = w::codec::parse_json(
        &bytes,
        &w::commands::CodecLimits {
            max_bytes: w::UInt64Decimal(BYTES.to_string()),
            max_depth: 16,
            max_items: w::UInt64Decimal(BYTES.to_string()),
        },
    )
    .map_err(|_| ErrorCode::IntegrityFailed)?;
    let canonical =
        w::codec::canonical_json(DOMAIN, &value).map_err(|_| ErrorCode::IntegrityFailed)?;
    let catalog: LinkCatalog =
        serde_json::from_value(value).map_err(|_| ErrorCode::IntegrityFailed)?;
    if catalog.host.0 != roots.host_id().as_str()
        || canonical.bytes != bytes
        || catalog
            .links
            .windows(2)
            .any(|links| links[0].source_root.0 >= links[1].source_root.0)
    {
        return Err(ErrorCode::IntegrityFailed);
    }
    Ok((catalog, Some(observation.revision)))
}

fn read_all(source: &migra_platform::unix::source::SourceFile) -> Result<Vec<u8>, ErrorCode> {
    let mut bytes = Vec::with_capacity(source.byte_length() as usize);
    while (bytes.len() as u64) < source.byte_length() {
        let chunk = source
            .read_chunk(NativeReadRange {
                offset: bytes.len() as u64,
                max_bytes: 65_536.min(source.byte_length() - bytes.len() as u64),
            })
            .map_err(platform)?;
        if chunk.bytes.is_empty() || chunk.offset != bytes.len() as u64 {
            return Err(ErrorCode::IntegrityFailed);
        }
        bytes.extend(chunk.bytes);
    }
    Ok(bytes)
}

pub(crate) fn match_project(
    roots: &RegisteredLocalRoots,
    project: &OpaqueId,
    call: &CallContext,
) -> Result<(), ErrorCode> {
    let file = roots
        .source()
        .read(
            RelativePath {
                segments: vec![NativePath::Unix {
                    bytes: b"migra.toml".to_vec(),
                }],
            },
            BYTES,
            native(call),
        )
        .map_err(platform)?;
    let bytes = read_all(&file)?;
    let document = migra_authoring::toml::read(&bytes, Default::default())
        .map_err(|_| ErrorCode::InvalidInput)?;
    match document.document {
        w::documents::AuthoredDocument::Project(document) if document.project_id == *project => {
            Ok(())
        }
        _ => Err(ErrorCode::Conflict),
    }
}

pub(crate) fn initialization_fence(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
) -> Result<SourceReaderGuard, ErrorCode> {
    let files = roots.state().owned_files(&native(call)).map_err(platform)?;
    let guard = files
        .acquire_reader(roots.state(), &native(call))
        .map_err(platform)?;
    let (catalog, _) = read(roots, &files, call)?;
    if catalog
        .links
        .iter()
        .any(|link| link.source_root.0 == roots.source_id().as_str())
    {
        return Err(ErrorCode::Conflict);
    }
    Ok(guard)
}

fn path() -> RelativePath {
    RelativePath {
        segments: vec![NativePath::Unix {
            bytes: FILE.as_bytes().to_vec(),
        }],
    }
}

fn platform(error: PlatformError) -> ErrorCode {
    crate::local_errors::native(&error.code)
}

fn durable(roots: &RegisteredLocalRoots, call: &CallContext) -> Result<(), ErrorCode> {
    match roots
        .state()
        .sync_metadata(&native(call))
        .map_err(platform)?
    {
        NativeDurability::Confirmed { .. } => Ok(()),
        _ => Err(ErrorCode::Unavailable),
    }
}
