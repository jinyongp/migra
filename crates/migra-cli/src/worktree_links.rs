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
    FsMutation, NativeDurability, NativeReadRange, PlatformError, PlatformErrorCode, RelativePath,
    Sha256Bytes,
    local::{
        catalog::ResourceReaderGuard,
        source::{
            SourceDirectory, SourceExpected, SourceFile, SourcePublishRequest, SourceReaderGuard,
        },
    },
    paths::native_path,
};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

const BYTES: u64 = 524_288;
const FILE: &str = "worktree-links.json";
const DOMAIN: &str = "migra/worktree-links/1/jcs-rfc8785-v1";

/// How long to pause before trying again what another command holds.
const PAUSE: Duration = Duration::from_millis(20);

/// Another command holds the links only while it reads or changes them.
pub(crate) fn waiting<T>(
    call: &CallContext,
    mut attempt: impl FnMut() -> Result<T, PlatformError>,
) -> Result<T, ErrorCode> {
    loop {
        match attempt() {
            Err(error)
                if error.code == PlatformErrorCode::Busy
                    && (call.deadline).is_some_and(|end| Instant::now() + PAUSE < end) =>
            {
                std::thread::sleep(PAUSE);
            }
            result => return result.map_err(platform),
        }
    }
}

/// The lock that a command holds while it runs in a linked folder.
fn use_key(source: &OpaqueId) -> String {
    let digest = w::codec::sha256(format!("worktree-link:{}", source.0).as_bytes());
    digest.0[7..].into()
}

enum Use {
    Folder(#[allow(dead_code, reason = "held")] ResourceReaderGuard),
    /// Migra 0.5.0 and older made no lock for the folder.
    AllLinks(#[allow(dead_code, reason = "held")] SourceReaderGuard),
}

pub(crate) struct RoutedSource {
    pub link: Link,
    used: Mutex<Option<Use>>,
}
impl RoutedSource {
    /// Lets this command change the link that it was started through.
    pub(crate) fn release(&self) {
        *self.used.lock().unwrap_or_else(|held| held.into_inner()) = None;
    }
}

pub(crate) fn route(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
) -> Result<Option<RoutedSource>, ErrorCode> {
    let files = roots.state().owned_files(&native(call)).map_err(platform)?;
    let (catalog, _) = read(roots, &files, call)?;
    if !catalog
        .links
        .iter()
        .any(|link| link.source_root.0 == roots.source_id().as_str())
    {
        return Ok(None);
    }
    // Locks are named after the native identity of the home. A command that only
    // reads makes none, so a home that was just restored can have none yet.
    let optional = |code| match code {
        ErrorCode::NotFound => Ok(None),
        code => Err(code),
    };
    let all = waiting(call, || files.acquire_reader(roots.state(), &native(call)))
        .map(Some)
        .or_else(optional)?;
    let (catalog, _) = read(roots, &files, call)?;
    let link = catalog
        .links
        .into_iter()
        .find(|link| link.source_root.0 == roots.source_id().as_str())
        .ok_or(ErrorCode::Conflict)?;
    if !link.linked || link.worktree.0 != roots.worktree_id().as_str() {
        return Err(ErrorCode::Denied);
    }
    let key = use_key(&link.source_root);
    let used = match (roots.state()).acquire_resource_reader(&key, &native(call)) {
        Ok(folder) => Some(Use::Folder(folder)),
        Err(error) if error.code == PlatformErrorCode::Missing => all.map(Use::AllLinks),
        Err(error) => return Err(platform(error)),
    };
    Ok(Some(RoutedSource {
        link,
        used: Mutex::new(used),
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

/// Whether the folder of `current` is already linked as `wanted` says.
pub(crate) fn same(current: &Link, wanted: &Link) -> bool {
    current.linked
        && current.project == wanted.project
        && current.anchor == wanted.anchor
        && current.path.0 == wanted.path.0
}

/// Changes one link. A `request` is one that the user named: it is kept, and
/// gets the same answer again.
pub(crate) async fn change(
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    request: Option<&OpaqueId>,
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
    let guard =
        waiting(call, || files.acquire_writer(roots.state(), &native())).map_err(no_effect)?;
    let (mut catalog, revision) = read(roots, &files, call).map_err(no_effect)?;
    let original = request.and_then(|id| catalog.requests.iter().find(|row| row.id == *id));
    if let Some(original) = original {
        if original.meaning != *meaning {
            return Err(no_effect(ErrorCode::Conflict));
        }
        durable(roots, call).map_err(|code| (code, true))?;
        return Ok((original.result.clone(), true));
    }
    let source = match &change {
        Change::Link(link) => link.source_root.clone(),
        Change::Unlink { source, .. } => source.clone(),
    };
    let index = catalog
        .links
        .iter()
        .position(|link| link.source_root == source);
    let current = index.map(|position| &catalog.links[position]);
    if current.map(|link| &link.revision) != expected {
        return Err(no_effect(ErrorCode::Conflict));
    }
    let mut selected = match change {
        Change::Link(link) if current.is_none_or(|current| !same(current, &link)) => link,
        Change::Unlink { project, .. }
            if current.is_some_and(|link| link.linked && link.project == project) =>
        {
            let mut prior = current.expect("checked current link").clone();
            prior.linked = false;
            prior
        }
        _ => return Err(no_effect(ErrorCode::Conflict)),
    };
    // No command runs in the folder while its link changes.
    let _unused = roots
        .state()
        .acquire_resource_writer(&use_key(&source), &native())
        .map_err(|error| match error.code {
            PlatformErrorCode::Busy => no_effect(ErrorCode::Conflict),
            _ => no_effect(platform(error)),
        })?;
    admit.await.map_err(no_effect)?;
    let id = request.map_or_else(|| call.correlation_id.as_str(), |id| id.0.as_str());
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
    if let Some(id) = request {
        catalog.requests.push(Receipt {
            id: id.clone(),
            meaning: meaning.clone(),
            result: selected.clone(),
        });
    }
    let encode = |catalog: &LinkCatalog| {
        let value = serde_json::to_value(catalog).map_err(|_| no_effect(ErrorCode::Internal))?;
        w::codec::canonical_json(DOMAIN, &value)
            .map(|document| document.bytes)
            .map_err(|_| no_effect(ErrorCode::IntegrityFailed))
    };
    let mut bytes = encode(&catalog)?;
    if bytes.len() as u64 > BYTES {
        // Make room for this one: links of folders that are gone have no use.
        let gone = |link: &Link| {
            link.source_root != selected.source_root && !std::path::Path::new(&link.path.0).exists()
        };
        catalog.requests.retain(|receipt| !gone(&receipt.result));
        catalog.links.retain(|link| !gone(link));
        bytes = encode(&catalog)?;
    }
    if bytes.len() as u64 > BYTES {
        return Err(no_effect(ErrorCode::BudgetExceeded));
    }
    let blob = w::raw_core::blob(&crate::archive_file::blob_ref(&bytes))
        .map_err(|_| no_effect(ErrorCode::IntegrityFailed))?;
    let mut stage = files
        .stage_file(native())
        .map_err(|e| no_effect(platform(e)))?;
    stage
        .append(0, &bytes)
        .map_err(|e| no_effect(platform(e)))?;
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
            expected_sha256: *blob.digest.bytes(),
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

pub(crate) fn read_all(source: &SourceFile) -> Result<Vec<u8>, ErrorCode> {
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
                segments: vec![native_path("migra.toml".as_ref())],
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
    let guard = waiting(call, || files.acquire_reader(roots.state(), &native(call)))?;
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
        segments: vec![native_path(FILE.as_ref())],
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
