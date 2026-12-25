//! A complete, generation-bound runtime retention view. This is a proposal
//! input, never permission to unlink: tombstone preparation repeats the checks
//! inside the catalog transaction immediately before native deletion.
use crate::catalog::{self, CatalogSession};
use migra_app::foundation::CallContext;
use migra_catalog::{CatalogScanRequest, CatalogView};
use migra_contracts::{self as wire, codec, storage::*, storage_codec};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
pub struct RetentionLimits {
    pub page_size: u32,
    pub max_pages: u64,
    pub max_records: u64,
    pub max_bytes: u64,
    pub max_edges: u64,
}
pub struct RetentionSnapshot {
    view: CatalogViewKind,
    generation: wire::Revision,
    resources: BTreeMap<Vec<u8>, ResourceRecord>,
    pins: Vec<PinRecord>,
    content: Vec<(CatalogKey, Vec<ResourceSubject>)>,
    tombstones: Vec<TombstoneRecord>,
    max_edges: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetentionBlocker {
    MissingResource,
    ChangedRevision { observed: wire::Revision },
    Unavailable,
    Pin { id: wire::OpaqueId },
    ResourceReference { subject: ResourceSubject },
    CatalogReference { key: CatalogKey },
    Tombstone { id: wire::OpaqueId },
}
pub struct CandidateRetention {
    pub candidate: PruneCandidate,
    pub blockers: Vec<RetentionBlocker>,
}
pub struct RetentionAssessment {
    pub generation: wire::Revision,
    pub candidates: Vec<CandidateRetention>,
    pub scope_digest: wire::Digest,
}
fn invalid(message: &str) -> CatalogError {
    catalog::failure(CatalogErrorCode::Invalid, message)
}
fn exhausted(message: &str) -> CatalogError {
    catalog::failure(CatalogErrorCode::BudgetExceeded, message)
}
fn corrupt(message: &str) -> CatalogError {
    catalog::failure(CatalogErrorCode::Corrupt, message)
}
fn key(subject: &ResourceSubject) -> Result<Vec<u8>, CatalogError> {
    storage_codec::resource_identity(subject)
        .map(|v| v.bytes)
        .map_err(|_| invalid("The retention subject cannot be encoded."))
}
fn live(state: &ResourceState) -> bool {
    !matches!(
        state,
        ResourceState::Deleted { .. } | ResourceState::NotMaterialized { .. }
    )
}
impl RetentionSnapshot {
    pub fn scan<V: CatalogView + Send>(
        catalog: &CatalogSession<V>,
        limits: RetentionLimits,
        call: &CallContext,
    ) -> Result<Self, CatalogError> {
        if !matches!(catalog.scope(), CatalogViewKind::Runtime { .. })
            || limits.page_size == 0
            || limits.max_pages == 0
            || limits.max_records == 0
            || limits.max_bytes == 0
            || limits.max_edges == 0
        {
            return Err(invalid(
                "Retention scanning requires a runtime view and positive bounds.",
            ));
        }
        let mut generation = None;
        let mut rows = Vec::new();
        let mut seen_rows = BTreeSet::new();
        let mut pages = 0u64;
        let mut bytes = 0u64;
        // These are every runtime namespace that can retain ordinary resources.
        // Operation results are journals, not authoritative reference roots.
        for namespace in [
            CatalogNamespace::Installation,
            CatalogNamespace::Selection,
            CatalogNamespace::Resource,
            CatalogNamespace::Pin,
            CatalogNamespace::Tombstone,
        ] {
            let mut cursor = None;
            let mut seen_cursors = BTreeSet::new();
            loop {
                if call
                    .deadline
                    .is_some_and(|d| d <= std::time::Instant::now())
                {
                    return Err(exhausted("The retention scan deadline expired."));
                }
                pages = pages
                    .checked_add(1)
                    .ok_or_else(|| exhausted("Retention page budget exceeded."))?;
                if pages > limits.max_pages {
                    return Err(exhausted("Retention page budget exceeded."));
                }
                let page = catalog.scan(CatalogScanRequest {
                    namespace,
                    limit: limits.page_size,
                    cursor,
                    ctx: catalog::context(catalog::read_identity(call), call),
                })?;
                if let Some(original) = &generation {
                    if original != &page.generation {
                        return Err(catalog::failure(
                            CatalogErrorCode::Conflict,
                            "The retention catalog generation changed during scanning.",
                        ));
                    }
                } else {
                    generation = Some(page.generation.clone());
                }
                if page.records.len() > limits.page_size as usize {
                    return Err(corrupt("The retention page exceeded its requested limit."));
                }
                for row in page.records {
                    let value = serde_json::to_value(&row)
                        .map_err(|_| corrupt("Invalid retention record."))?;
                    let encoded =
                        codec::canonical_json("migra/retention-row/1/jcs-rfc8785-v1", &value)
                            .map_err(|_| corrupt("Invalid retention record."))?;
                    bytes = bytes
                        .checked_add(encoded.bytes.len() as u64)
                        .ok_or_else(|| exhausted("Retention byte budget exceeded."))?;
                    if bytes > limits.max_bytes || rows.len() as u64 >= limits.max_records {
                        return Err(exhausted(
                            "The retention record or byte budget was exceeded.",
                        ));
                    }
                    storage_codec::validate_catalog_record(&value)
                        .map_err(|_| corrupt("The retention record violates its fixed schema."))?;
                    let belongs = matches!(
                        (&namespace, &row.key),
                        (
                            CatalogNamespace::Installation,
                            CatalogKey::Installation { .. }
                        ) | (CatalogNamespace::Selection, CatalogKey::Selection { .. })
                            | (CatalogNamespace::Resource, CatalogKey::Resource { .. })
                            | (CatalogNamespace::Pin, CatalogKey::Pin { .. })
                            | (CatalogNamespace::Tombstone, CatalogKey::Tombstone { .. })
                    );
                    let identity = serde_json::to_vec(&row.key)
                        .map_err(|_| corrupt("Invalid retention key."))?;
                    if !belongs || !seen_rows.insert(identity) {
                        return Err(corrupt(
                            "The retention scan repeated a key or crossed a namespace.",
                        ));
                    }
                    rows.push(row);
                }
                cursor = page.next_cursor;
                if let Some(next) = &cursor {
                    if next.is_empty() || !seen_cursors.insert(next.clone()) {
                        return Err(corrupt("The retention scan cursor did not advance."));
                    }
                } else {
                    break;
                }
            }
        }
        Self::from_rows(
            catalog.scope().clone(),
            generation.expect("five positive namespace scans"),
            rows,
            limits.max_edges,
        )
    }
    fn from_rows(
        view: CatalogViewKind,
        generation: wire::Revision,
        rows: Vec<CatalogRecord>,
        max_edges: u64,
    ) -> Result<Self, CatalogError> {
        let mut snapshot = Self {
            view,
            generation,
            resources: BTreeMap::new(),
            pins: vec![],
            content: vec![],
            tombstones: vec![],
            max_edges,
        };
        let mut edges = 0u64;
        for row in rows {
            match (row.key, row.body) {
                (CatalogKey::Resource { subject }, CatalogBody::Resource { value })
                    if subject == value.subject && row.revision == value.revision =>
                {
                    edges = edges.saturating_add(value.closure_members.len() as u64);
                    if snapshot.resources.insert(key(&subject)?, value).is_some() {
                        return Err(corrupt("The retention scan repeated a resource."));
                    }
                }
                (CatalogKey::Pin { id }, CatalogBody::Pin { value })
                    if id == value.id && row.revision == value.revision =>
                {
                    if matches!(&value.state, PinState::Released { release_evidence } if release_evidence.is_empty())
                    {
                        return Err(corrupt(
                            "A released pin lacks its original release evidence.",
                        ));
                    }
                    edges = edges.saturating_add(1);
                    snapshot.pins.push(value);
                }
                (CatalogKey::Tombstone { id }, CatalogBody::Tombstone { value })
                    if id == value.id && row.revision == value.revision =>
                {
                    snapshot.tombstones.push(value)
                }
                (
                    key @ (CatalogKey::Installation { .. } | CatalogKey::Selection { .. }),
                    CatalogBody::Content {
                        payload,
                        references,
                        ..
                    },
                ) => {
                    let mut roots = references;
                    roots.push(ResourceSubject::Artifact { artifact: payload });
                    edges = edges.saturating_add(roots.len() as u64);
                    snapshot.content.push((key, roots));
                }
                _ => {
                    return Err(corrupt(
                        "The retention record identity or body differs from its key.",
                    ));
                }
            }
            if edges > max_edges {
                return Err(exhausted("Retention edge budget exceeded."));
            }
        }
        // A missing member never proves that an existing dependency is free.
        // Only what an installation provides can be absent while a record of a
        // run names it.
        for resource in snapshot.resources.values().filter(|r| live(&r.state)) {
            for member in &resource.closure_members {
                if !member.installed() {
                    snapshot.require_live(member)?;
                }
            }
        }
        for pin in snapshot
            .pins
            .iter()
            .filter(|p| !matches!(p.state, PinState::Released { .. }))
        {
            snapshot.require_live(&pin.subject)?;
        }
        for (_, roots) in &snapshot.content {
            for root in roots {
                snapshot.require_live(root)?;
            }
        }
        Ok(snapshot)
    }
    fn require_live(&self, subject: &ResourceSubject) -> Result<(), CatalogError> {
        if self
            .resources
            .get(&key(subject)?)
            .is_none_or(|r| !live(&r.state))
        {
            return Err(corrupt(
                "The retained resource graph is incomplete or unavailable.",
            ));
        }
        Ok(())
    }
    fn closure(
        &self,
        root: &ResourceSubject,
        work: &mut u64,
    ) -> Result<BTreeSet<Vec<u8>>, CatalogError> {
        let mut pending = vec![key(root)?];
        let mut found = BTreeSet::new();
        let mut edges = 0u64;
        while let Some(next) = pending.pop() {
            spend(work, 1)?;
            if !found.insert(next.clone()) {
                continue;
            }
            let resource = self
                .resources
                .get(&next)
                .ok_or_else(|| corrupt("The retained resource graph is incomplete."))?;
            for member in &resource.closure_members {
                spend(work, 1)?;
                edges = edges.saturating_add(1);
                if edges > self.max_edges {
                    return Err(exhausted("Retention traversal budget exceeded."));
                }
                let next = key(member)?;
                if !member.installed() || self.resources.contains_key(&next) {
                    pending.push(next);
                }
            }
        }
        Ok(found)
    }
    pub fn assess(
        &self,
        candidates: Vec<PruneCandidate>,
    ) -> Result<RetentionAssessment, CatalogError> {
        if candidates.is_empty() {
            return Err(invalid("Prune candidates require a positive scope."));
        }
        if candidates.len() as u64 > self.max_edges {
            return Err(exhausted("Prune candidates exceed the work budget."));
        }
        let mut work = self.max_edges;
        let mut identities = BTreeSet::new();
        for candidate in &candidates {
            if !identities.insert(key(&candidate.subject)?) {
                return Err(invalid("Prune candidates repeat a resource."));
            }
        }
        let digest = codec::canonical_json("migra/prune-scope/1/jcs-rfc8785-v1",
            &serde_json::json!({"view":self.view,"generation":self.generation,"candidates":candidates}))
            .map_err(|_| invalid("The prune scope cannot be encoded."))?.digest;
        let mut result: Vec<_> = candidates
            .into_iter()
            .map(|candidate| CandidateRetention {
                candidate,
                blockers: vec![],
            })
            .collect();
        for item in &mut result {
            let id = key(&item.candidate.subject)?;
            match self.resources.get(&id) {
                None => item.blockers.push(RetentionBlocker::MissingResource),
                Some(resource) => {
                    if resource.revision != item.candidate.expected_resource_revision {
                        item.blockers.push(RetentionBlocker::ChangedRevision {
                            observed: resource.revision.clone(),
                        });
                    }
                    if !matches!(
                        resource.state,
                        ResourceState::Available {} | ResourceState::NotMaterialized { .. }
                    ) {
                        item.blockers.push(RetentionBlocker::Unavailable);
                    }
                }
            }
        }
        // Traverse each retaining root once, then fan out to all candidates.
        for pin in self
            .pins
            .iter()
            .filter(|p| !matches!(p.state, PinState::Released { .. }))
        {
            let closure = self.closure(&pin.subject, &mut work)?;
            block(
                &mut result,
                &closure,
                RetentionBlocker::Pin { id: pin.id.clone() },
                &mut work,
            )?;
        }
        for (catalog_key, roots) in &self.content {
            for root in roots {
                block(
                    &mut result,
                    &self.closure(root, &mut work)?,
                    RetentionBlocker::CatalogReference {
                        key: catalog_key.clone(),
                    },
                    &mut work,
                )?;
            }
        }
        for resource in self.resources.values().filter(|r| live(&r.state)) {
            for member in &resource.closure_members {
                let members = BTreeSet::from([key(member)?]);
                block(
                    &mut result,
                    &members,
                    RetentionBlocker::ResourceReference {
                        subject: resource.subject.clone(),
                    },
                    &mut work,
                )?;
            }
        }
        for tombstone in &self.tombstones {
            if matches!(
                tombstone.state,
                TombstoneState::Prepared {} | TombstoneState::DeleteUnknown { .. }
            ) {
                block(
                    &mut result,
                    &BTreeSet::from([key(&tombstone.subject)?]),
                    RetentionBlocker::Tombstone {
                        id: tombstone.id.clone(),
                    },
                    &mut work,
                )?;
            }
        }
        Ok(RetentionAssessment {
            generation: self.generation.clone(),
            candidates: result,
            scope_digest: digest,
        })
    }
}
fn spend(work: &mut u64, amount: u64) -> Result<(), CatalogError> {
    *work = work
        .checked_sub(amount)
        .ok_or_else(|| exhausted("Retention assessment work budget exceeded."))?;
    Ok(())
}
fn block(
    items: &mut [CandidateRetention],
    members: &BTreeSet<Vec<u8>>,
    reason: RetentionBlocker,
    work: &mut u64,
) -> Result<(), CatalogError> {
    spend(work, items.len() as u64)?;
    for item in items {
        if members.contains(&key(&item.candidate.subject)?) && !item.blockers.contains(&reason) {
            item.blockers.push(reason.clone());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
