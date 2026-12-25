//! Large `migra.data` documents saved as a small parent and ordered pages.
//!
//! A whole database schema can exceed the 1 MiB / 10,000 item limit of one
//! artifact, and so can one table of it. The parent keeps every field of the
//! document except the paged values, which it leaves empty, and names its pages
//! and the digest of the whole document under `pages`. The pages hold the JSON
//! text of those values, cut anywhere. Reading joins it back in order and
//! checks that digest, so a missing, reordered or foreign page is refused.
//!
//! References inside `migra.data` are data, not dependencies: whoever keeps
//! the parent also keeps [`Paged::pages`], as a plan does through its
//! published material.
use crate::{build_artifacts as objects, initialization_command::Publications};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
};
use migra_core as c;
use migra_store::management::LocalManagementStore;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const DOMAIN: &str = "migra/data-pages/1/jcs-rfc8785-v1";
const PAGE_KIND: &str = "migra.data_page";
/// The text of one page, which stays well inside the artifact limits.
const PAGE_BYTES: usize = 768 * 1024;
/// Enough for the 10,000 schema objects a SQLite catalog may hold.
const MAX_PAGES: usize = 256;

pub(crate) struct Paged {
    pub parent: FrozenProtocolArtifact,
    pub pages: Vec<FrozenProtocolArtifact>,
}

impl Paged {
    pub fn artifact(&self) -> &w::ArtifactRef {
        self.parent.artifact()
    }

    /// The pages, then the parent naming them.
    pub fn into_material(self) -> impl Iterator<Item = FrozenProtocolArtifact> {
        self.pages.into_iter().chain([self.parent])
    }
}

/// The arrays of a SQLite catalog stored at `at`.
pub(crate) fn catalog(at: &str) -> [String; 5] {
    [
        "objects",
        "columns",
        "indexes",
        "foreign_keys",
        "unsupported",
    ]
    .map(|field| format!("{at}/{field}"))
}

/// The arrays of a PostgreSQL catalog stored at `at`. `unsupported` stays in
/// the parent, where the documentation tells users to look for it.
pub(crate) fn postgres_catalog(at: &str) -> [String; 2] {
    ["objects", "external_dependencies"].map(|field| format!("{at}/{field}"))
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(c::ErrorCode::IntegrityFailed, "build.artifact-format")
}

fn digest(value: &Value, publications: &Publications) -> Result<String, PortError> {
    w::codec::canonical_json(DOMAIN, value)
        .map(|doc| doc.digest.0)
        .map_err(|_| invalid(publications))
}

/// Freeze `value` with the arrays, objects and strings at the `parts` JSON
/// pointers moved into pages. A pointer with no value is skipped.
pub(crate) fn freeze<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    mut value: Value,
    parts: &[String],
    publications: &Publications,
) -> Result<Paged, PortError> {
    if value.get("pages").is_some() {
        return Err(invalid(publications));
    }
    let source = digest(&value, publications)?;
    let mut pages = vec![];
    let mut finish = |parts: Vec<Value>| {
        if pages.len() == MAX_PAGES {
            return Err(publications.error(c::ErrorCode::BudgetExceeded, "build.data-pages"));
        }
        let page = json!({"kind":PAGE_KIND,"version":2,"source_id":source,
            "page":pages.len(),"parts":parts});
        pages.push(objects::freeze(registry, "migra.data", page, publications)?);
        Ok(())
    };
    let mut page: Vec<Value> = vec![];
    let mut used = 0;
    for at in parts {
        let Some(part) = value.pointer_mut(at) else {
            continue;
        };
        let empty = match part {
            Value::Array(_) => json!([]),
            Value::Object(_) => json!({}),
            Value::String(_) => json!(""),
            _ => return Err(invalid(publications)),
        };
        let part = std::mem::replace(part, empty);
        let text = serde_json::to_string(&part).map_err(|_| invalid(publications))?;
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let (chunk, bytes) = fitting(rest, PAGE_BYTES - used);
            if chunk.is_empty() {
                finish(std::mem::take(&mut page))?;
                used = 0;
                continue;
            }
            page.push(json!({"at":at,"text":chunk}));
            used += bytes;
            rest = &rest[chunk.len()..];
        }
    }
    if !page.is_empty() {
        finish(page)?;
    }
    value["pages"] = json!({
        "digest": source,
        "refs": pages.iter().map(|page| page.artifact()).collect::<Vec<_>>(),
    });
    Ok(Paged {
        parent: objects::freeze(registry, "migra.data", value, publications)?,
        pages,
    })
}

/// The longest start of the JSON `text` that takes at most `room` bytes as a
/// JSON string itself, and the bytes it takes. JSON text has no control
/// characters, so only its quotes and backslashes are escaped.
fn fitting(text: &str, room: usize) -> (&str, usize) {
    let mut used = 0;
    for (at, ch) in text.char_indices() {
        let bytes = match ch {
            '"' | '\\' => 2,
            _ => ch.len_utf8(),
        };
        if used + bytes > room {
            return (&text[..at], used);
        }
        used += bytes;
    }
    (text, used)
}

/// Read a document frozen by [`freeze`] with its pages joined back, and the
/// pages for a plan to keep. A document without `pages` is returned as is.
pub(crate) async fn read<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Value, Vec<FrozenProtocolArtifact>), PortError> {
    let value = load(stores, registry, reference, call, publications).await?;
    join(stores, registry, value, call, publications).await
}

async fn load<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    reference: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Value, PortError> {
    let ArtifactDocument::Data(value) =
        objects::document(stores, registry, reference, call, publications).await?
    else {
        return Err(invalid(publications));
    };
    serde_json::to_value(value).map_err(|_| invalid(publications))
}

/// Join the pages of an already read parent document.
pub(crate) async fn join<E: Fn(CodecFailure) -> CodecError>(
    stores: &LocalManagementStore,
    registry: &BuiltinRegistry<E>,
    mut value: Value,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Value, Vec<FrozenProtocolArtifact>), PortError> {
    let Some(paging) = paging(&mut value, publications)? else {
        return Ok((value, vec![]));
    };
    let mut loaded = vec![];
    for reference in &paging.refs {
        loaded.push(load(stores, registry, reference, call, publications).await?);
    }
    merge(registry, value, &paging, loaded, publications)
}

struct Paging {
    source: String,
    refs: Vec<w::ArtifactRef>,
}

/// Remove and read the `pages` field of a parent, if it has one.
fn paging(value: &mut Value, publications: &Publications) -> Result<Option<Paging>, PortError> {
    let Some(paging) = value.as_object_mut().and_then(|map| map.remove("pages")) else {
        return Ok(None);
    };
    let Value::Object(mut paging) = paging else {
        return Err(invalid(publications));
    };
    let (Some(Value::String(source)), Some(refs)) =
        (paging.remove("digest"), paging.remove("refs"))
    else {
        return Err(invalid(publications));
    };
    let refs: Vec<w::ArtifactRef> =
        serde_json::from_value(refs).map_err(|_| invalid(publications))?;
    if !paging.is_empty() || refs.len() > MAX_PAGES {
        return Err(invalid(publications));
    }
    Ok(Some(Paging { source, refs }))
}

/// Put the `loaded` pages, read in the order of `paging.refs`, back into the
/// parent `value` and check the whole document against its digest.
fn merge<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    mut value: Value,
    paging: &Paging,
    loaded: Vec<Value>,
    publications: &Publications,
) -> Result<(Value, Vec<FrozenProtocolArtifact>), PortError> {
    let Paging { source, refs } = paging;
    if loaded.len() != refs.len() {
        return Err(invalid(publications));
    }
    let mut pages = vec![];
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    for (index, (reference, page)) in refs.iter().zip(loaded).enumerate() {
        let version = page["version"].as_u64();
        if page["kind"] != PAGE_KIND
            || !matches!(version, Some(1 | 2))
            || page["page"] != json!(index)
            || page["source_id"] != source.as_str()
        {
            return Err(invalid(publications));
        }
        for part in page["parts"]
            .as_array()
            .ok_or_else(|| invalid(publications))?
        {
            let at = part["at"].as_str().ok_or_else(|| invalid(publications))?;
            if version == Some(2) {
                let text = part["text"].as_str().ok_or_else(|| invalid(publications))?;
                texts.entry(at.to_owned()).or_default().push_str(text);
                continue;
            }
            // Migra 0.4.0 wrote the elements of arrays.
            let (Some(Value::Array(target)), Some(values)) =
                (value.pointer_mut(at), part["values"].as_array())
            else {
                return Err(invalid(publications));
            };
            target.extend(values.iter().cloned());
        }
        let frozen = objects::freeze(registry, "migra.data", page, publications)?;
        if frozen.artifact() != reference {
            return Err(invalid(publications));
        }
        pages.push(frozen);
    }
    for (at, text) in texts {
        let part = serde_json::from_str(&text).map_err(|_| invalid(publications))?;
        *value
            .pointer_mut(&at)
            .ok_or_else(|| invalid(publications))? = part;
    }
    if digest(&value, publications)? != *source {
        return Err(invalid(publications));
    }
    Ok((value, pages))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history_input::items;
    use migra_contracts::{diagnostic_archive::DiagnosticArchive, diagnostics::DiagnosticCatalog};
    use std::sync::Arc;

    fn registry() -> BuiltinRegistry<impl Fn(CodecFailure) -> CodecError> {
        BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap()
    }

    fn publications() -> Publications {
        let catalog = Arc::new(DiagnosticCatalog::builtin().unwrap());
        let facts = catalog.input_facts(
            w::OpaqueId("data-pages-test".into()),
            w::Program::Migra,
            vec!["inspect".into()],
        );
        Publications::new(
            catalog,
            Arc::new(DiagnosticArchive::new(4096, 8 * 1024 * 1024)),
            facts,
        )
        .unwrap()
    }

    fn data(frozen: &FrozenProtocolArtifact) -> Value {
        serde_json::from_slice(frozen.bytes()).unwrap()
    }

    /// Publication reads an artifact's references within the artifact limits.
    fn publishable(frozen: &FrozenProtocolArtifact) {
        migra_contracts::protocol::ProtocolCodec::new(&registry())
            .artifact_references(frozen.artifact(), frozen.bytes(), objects::limits())
            .unwrap();
    }

    /// A catalog of `tables` tables with ten columns each, larger than one
    /// artifact by both bytes and items.
    fn observation(tables: usize) -> Value {
        let objects: Vec<_> = (0..tables)
            .map(|table| {
                json!({"type":"table","name":format!("t{table}"),"tbl_name":format!("t{table}"),
                    "sql":format!("CREATE TABLE t{table}({})", "c TEXT NOT NULL, ".repeat(10))})
            })
            .collect();
        let columns: Vec<_> = (0..tables * 10)
            .map(|column| {
                json!({"table":format!("t{}", column / 10),"cid":(column % 10).to_string(),
                    "name":format!("c{column}"),"type":"TEXT","notnull":true,"default":"x",
                    "pk":"0","hidden":"0"})
            })
            .collect();
        json!({"kind":"sqlite_observation","version":1,"state":{
            "authority_presence":"absent","objects":[],
            "catalog":{"format_revision":1,"objects":objects,"columns":columns,
                "indexes":[],"foreign_keys":[],"unsupported":[]}}})
    }

    fn arrays() -> Vec<String> {
        let mut arrays = vec!["/state/objects".to_owned()];
        arrays.extend(catalog("/state/catalog"));
        arrays
    }

    fn split(value: &Value) -> (Value, Paging, Vec<Value>) {
        let paged = freeze(&registry(), value.clone(), &arrays(), &publications()).unwrap();
        let mut parent = data(&paged.parent);
        let paging = paging(&mut parent, &publications()).unwrap().unwrap();
        let loaded = paged.pages.iter().map(data).collect();
        (parent, paging, loaded)
    }

    #[test]
    fn a_large_catalog_is_paged_within_artifact_limits_and_joined_back() {
        let value = observation(1_500);
        let limits = objects::limits();
        let too_large = serde_json::to_vec(&value).unwrap().len() as u64
            > limits.max_bytes.0.parse::<u64>().unwrap();
        assert!(too_large && items(&value) > 10_000);
        let paged = freeze(&registry(), value.clone(), &arrays(), &publications()).unwrap();
        assert!(paged.pages.len() > 2);
        for frozen in paged.pages.iter().chain([&paged.parent]) {
            assert!(frozen.bytes().len() <= 1024 * 1024);
            assert!(items(&data(frozen)) <= 10_000);
            publishable(frozen);
        }
        let parent = data(&paged.parent);
        assert_eq!(parent["state"]["catalog"]["columns"], json!([]));
        assert_eq!(parent["state"]["catalog"]["format_revision"], 1);
        let (parent, paging, loaded) = split(&value);
        let (joined, pages) = merge(&registry(), parent, &paging, loaded, &publications()).unwrap();
        assert_eq!(joined, value);
        assert_eq!(
            pages.iter().map(|page| page.artifact()).collect::<Vec<_>>(),
            paging.refs.iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn external_history_rows_are_paged_within_publication_limits() {
        let rows: Vec<Value> = (1..=10_000)
            .map(|id| json!({"id":id,"name":format!("{id:04}_file.sql"),"applied_at":"2026-12-10 00:00:00"}))
            .collect();
        let header = serde_json::Map::from_iter([("table".to_owned(), json!("d1_migrations"))]);
        let pages = crate::history_input::pages(
            &registry(),
            "wrangler_ledger",
            "source",
            header,
            "rows",
            rows,
            &publications(),
        )
        .unwrap();
        assert!(pages.len() > 1);
        for page in &pages {
            publishable(page);
        }
    }

    #[test]
    fn a_small_document_keeps_one_page_and_freezes_the_same_way_again() {
        let value = observation(2);
        let first = freeze(&registry(), value.clone(), &arrays(), &publications()).unwrap();
        let again = freeze(&registry(), value.clone(), &arrays(), &publications()).unwrap();
        assert_eq!(first.pages.len(), 1);
        assert_eq!(first.artifact(), again.artifact());
        let (parent, paging, loaded) = split(&value);
        assert_eq!(
            merge(&registry(), parent, &paging, loaded, &publications())
                .unwrap()
                .0,
            value
        );
        // A document written before pages is read as it is.
        let mut plain = value.clone();
        assert!(paging_of(&mut plain).is_none());
        assert_eq!(plain, value);
    }

    fn paging_of(value: &mut Value) -> Option<Paging> {
        paging(value, &publications()).unwrap()
    }

    #[test]
    fn reordered_missing_altered_or_foreign_pages_are_refused() {
        let value = observation(1_500);
        let (parent, paging, loaded) = split(&value);
        let refused = |loaded: Vec<Value>| {
            merge(
                &registry(),
                parent.clone(),
                &paging,
                loaded,
                &publications(),
            )
            .is_err()
        };
        let mut reordered = loaded.clone();
        reordered.swap(0, 1);
        assert!(refused(reordered));
        assert!(refused(loaded[..loaded.len() - 1].to_vec()));
        let mut altered = loaded.clone();
        let text = &mut altered[1]["parts"][0]["text"];
        *text = json!(text.as_str().unwrap().replacen("TEXT", "BLOB", 1));
        assert!(altered != loaded && refused(altered));
        let (_, _, foreign) = split(&observation(1_501));
        let mut mixed = loaded.clone();
        mixed[0] = foreign[0].clone();
        assert!(refused(mixed));
        // A forged page list that still names real pages fails the digest.
        let mut shorter = Paging {
            source: paging.source.clone(),
            refs: paging.refs.clone(),
        };
        shorter.refs.pop();
        let mut loaded = loaded;
        loaded.pop();
        assert!(
            merge(
                &registry(),
                parent.clone(),
                &shorter,
                loaded,
                &publications()
            )
            .is_err()
        );
    }

    #[test]
    fn values_larger_than_a_page_are_split() {
        let columns: Vec<_> = (0..1_600)
            .map(|at| json!({"name":format!("c\"{at}\\\n"),"type":"text","default":"'é'"}))
            .collect();
        let value = json!({"kind":"wide","catalog":{"objects":[{"columns":columns}]},
            "map":{"a":{"b":1}},"text":"é\"\n".repeat(400_000)});
        let parts = ["/catalog/objects", "/map", "/text", "/missing"].map(str::to_owned);
        let paged = freeze(&registry(), value.clone(), &parts, &publications()).unwrap();
        assert!(paged.pages.len() > 2);
        for frozen in paged.pages.iter().chain([&paged.parent]) {
            assert!(frozen.bytes().len() <= 1024 * 1024);
            publishable(frozen);
        }
        let mut parent = data(&paged.parent);
        let paging = paging_of(&mut parent).unwrap();
        assert_eq!(
            parent,
            json!({"kind":"wide","catalog":{"objects":[]},"map":{},"text":""})
        );
        let loaded = paged.pages.iter().map(data).collect();
        let joined = merge(&registry(), parent, &paging, loaded, &publications()).unwrap();
        assert_eq!(joined.0, value);
    }

    /// Databases adopted by Migra 0.4.0 keep pages of array elements.
    #[test]
    fn pages_of_the_first_version_are_read() {
        let value = observation(3);
        let source = digest(&value, &publications()).unwrap();
        let mut parent = value.clone();
        let mut pages = vec![];
        for at in ["/state/catalog/objects", "/state/catalog/columns"] {
            let values = std::mem::take(parent.pointer_mut(at).unwrap().as_array_mut().unwrap());
            for chunk in values.chunks(7) {
                pages.push(json!({"kind":PAGE_KIND,"version":1,"source_id":source,
                    "page":pages.len(),"parts":[{"at":at,"values":chunk}]}));
            }
        }
        let refs = (pages.iter())
            .map(|page| {
                objects::freeze(&registry(), "migra.data", page.clone(), &publications())
                    .unwrap()
                    .artifact()
                    .clone()
            })
            .collect();
        let paging = Paging { source, refs };
        assert!(pages.len() > 2);
        let joined = merge(&registry(), parent, &paging, pages, &publications()).unwrap();
        assert_eq!(joined.0, value);
    }

    #[test]
    fn a_record_over_the_limits_is_called_too_large() {
        let refusal = |value| {
            let error = objects::freeze(&registry(), "migra.data", value, &publications())
                .err()
                .unwrap();
            let diagnostics = format!("{:?}", error.diagnostics);
            (error.code, diagnostics.contains("build.artifact-size"))
        };
        let large = (c::ErrorCode::BudgetExceeded, true);
        assert_eq!(
            refusal(json!({"kind":"rows","rows":vec![1; 10_000]})),
            large
        );
        assert_eq!(refusal(json!({"text":"x".repeat(1024 * 1024)})), large);
        let damaged = (c::ErrorCode::IntegrityFailed, false);
        assert_eq!(refusal(json!({"kind":null})), damaged);
    }

    #[test]
    fn a_reserved_pages_field_is_refused() {
        let mut value = observation(1);
        value["pages"] = json!({});
        assert!(freeze(&registry(), value, &arrays(), &publications()).is_err());
    }
}
