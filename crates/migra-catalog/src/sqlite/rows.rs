use super::*;
use migra_contracts::{
    storage::{PinRecord, PinState, ResourceSubject},
    storage_codec,
};

pub(super) fn stale(observed: Revision) -> CatalogError {
    let mut error = failure(
        CatalogErrorCode::Conflict,
        CatalogPhase::TransactionOpen,
        "The catalog generation changed.",
    );
    error.observed_revision = Some(observed);
    error
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(super) fn unhex(raw: &str) -> Option<Vec<u8>> {
    if raw.len() % 2 != 0
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    raw.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            Some(digit(pair[0]) * 16 + digit(pair[1]))
        })
        .collect()
}

pub(super) fn key_bytes(key: &CatalogKey) -> Result<Vec<u8>, CatalogError> {
    let bytes = encode(key)?;
    if bytes.len() > MAX_KEY {
        return Err(failure(
            CatalogErrorCode::BudgetExceeded,
            CatalogPhase::TransactionOpen,
            "The catalog key exceeds its byte limit.",
        ));
    }
    Ok(bytes)
}

fn namespace(key: &CatalogKey) -> CatalogNamespace {
    use CatalogNamespace as N;
    match key {
        CatalogKey::Project { key } => match key {
            ProjectRecordKey::Draft { .. } => N::Draft,
            ProjectRecordKey::Context { .. } => N::Context,
            ProjectRecordKey::CompileAttempt { .. } => N::CompileAttempt,
            ProjectRecordKey::RequestReceipt { .. } => N::RequestReceipt,
            ProjectRecordKey::ArtifactIndex { .. } => N::ArtifactIndex,
            ProjectRecordKey::ArtifactNamedRef { .. } => N::ArtifactNamedRef,
            ProjectRecordKey::Projection { .. } => N::Projection,
            ProjectRecordKey::Environment { .. } => N::Environment,
            ProjectRecordKey::Target { .. } => N::Target,
            ProjectRecordKey::EnvironmentName { .. } => N::EnvironmentName,
            ProjectRecordKey::TargetName { .. } => N::TargetName,
            ProjectRecordKey::BindingName { .. } => N::BindingName,
            ProjectRecordKey::ContextForWorktree { .. } => N::ContextForWorktree,
            ProjectRecordKey::Binding { .. } => N::Binding,
            ProjectRecordKey::Scope { .. } => N::Scope,
            ProjectRecordKey::Graph { .. } => N::Graph,
            ProjectRecordKey::SupportEntry { .. } => N::SupportEntry,
            ProjectRecordKey::Waiver { .. } => N::Waiver,
            ProjectRecordKey::Squash { .. } => N::Squash,
        },
        CatalogKey::Installation { .. } => N::Installation,
        CatalogKey::Selection { .. } => N::Selection,
        CatalogKey::Resource { .. } => N::Resource,
        CatalogKey::Pin { .. } => N::Pin,
        CatalogKey::Tombstone { .. } => N::Tombstone,
        CatalogKey::Operation { .. } => N::Operation,
    }
}

fn namespace_text(namespace: CatalogNamespace) -> Result<String, CatalogError> {
    serde_json::to_value(namespace)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| {
            failure(
                CatalogErrorCode::Internal,
                CatalogPhase::TransactionOpen,
                "The catalog namespace could not be encoded.",
            )
        })
}

fn scope(key: &CatalogKey, view: &CatalogViewKind) -> Result<(), CatalogError> {
    if matches!(
        (key, view),
        (CatalogKey::Project { .. }, CatalogViewKind::Runtime { .. })
            | (
                CatalogKey::Installation { .. } | CatalogKey::Selection { .. },
                CatalogViewKind::Project { .. }
            )
    ) {
        return Err(failure(
            CatalogErrorCode::Invalid,
            CatalogPhase::TransactionOpen,
            "The catalog key is outside this authority view.",
        ));
    }
    Ok(())
}

fn validate(record: &CatalogRecord, view: &CatalogViewKind) -> Result<(), CatalogError> {
    scope(&record.key, view)?;
    let value = serde_json::to_value(record).map_err(|_| {
        failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The catalog record is invalid.",
        )
    })?;
    storage_codec::validate_catalog_record(&value).map_err(|_| {
        failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The catalog record violates its fixed schema.",
        )
    })?;
    let consistent = match (&record.key, &record.body) {
        (CatalogKey::Resource { subject }, CatalogBody::Resource { value }) => {
            value.subject == *subject && value.revision == record.revision
        }
        (CatalogKey::Pin { id }, CatalogBody::Pin { value }) => {
            value.id == *id && value.revision == record.revision
        }
        (CatalogKey::Tombstone { id }, CatalogBody::Tombstone { value }) => {
            value.id == *id && value.revision == record.revision
        }
        (
            CatalogKey::Operation { .. },
            CatalogBody::Operation {
                value: CatalogOperationObservation::Committed { commit, .. },
            },
        ) => {
            record.revision.0 == format!("{}:journal", commit.generation.0)
                && commit.changed.iter().all(|row| {
                    !matches!(row.key, CatalogKey::Operation { .. }) && validate(row, view).is_ok()
                })
        }
        (
            CatalogKey::Project { .. }
            | CatalogKey::Installation { .. }
            | CatalogKey::Selection { .. },
            CatalogBody::Content { .. },
        ) => true,
        _ => false,
    };
    if !consistent {
        return Err(failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The catalog key, body and revision disagree.",
        ));
    }
    if let CatalogBody::Pin { value } = &record.body {
        if let (
            CatalogViewKind::Project { project_id },
            migra_contracts::storage::PinOwner::ProjectLock {
                project_id: owner, ..
            },
        ) = (view, &value.owner)
        {
            if project_id != owner {
                return Err(failure(
                    CatalogErrorCode::Invalid,
                    CatalogPhase::TransactionOpen,
                    "The pin owner is outside this project.",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn get(
    connection: &Connection,
    key: &CatalogKey,
    view: &CatalogViewKind,
    budget: &Budget,
) -> Result<Option<CatalogRecord>, CatalogError> {
    scope(key, view)?;
    let key_bytes = key_bytes(key)?;
    budget.charge(1, key_bytes.len() as u64)?;
    let size: Option<i64> = connection
        .query_row(
            "SELECT length(record) FROM catalog_rows WHERE key=?1",
            [&key_bytes],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let Some(size) = size else {
        return Ok(None);
    };
    let size = u64::try_from(size).map_err(|_| {
        failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The stored catalog length is invalid.",
        )
    })?;
    budget.charge(0, size)?;
    let bytes: Vec<u8> = connection
        .query_row(
            "SELECT record FROM catalog_rows WHERE key=?1",
            [&key_bytes],
            |row| row.get(0),
        )
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let record: CatalogRecord = decode(&bytes)?;
    validate(&record, view)?;
    if record.key != *key {
        return Err(failure(
            CatalogErrorCode::Corrupt,
            CatalogPhase::Recovery,
            "The catalog lookup returned a different key.",
        ));
    }
    Ok(Some(record))
}

pub(super) fn page(
    connection: &Connection,
    namespace: CatalogNamespace,
    after: &[u8],
    limit: u64,
    view: &CatalogViewKind,
    budget: &Budget,
) -> Result<Vec<CatalogRecord>, CatalogError> {
    if limit > budget.rows.get() {
        return Err(failure(
            CatalogErrorCode::BudgetExceeded,
            CatalogPhase::TransactionOpen,
            "The requested catalog page exceeds its row budget.",
        ));
    }
    let mut query = connection.prepare_cached("SELECT key,length(record) FROM catalog_rows WHERE namespace=?1 AND key>?2 ORDER BY key LIMIT ?3").map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let limit = i64::try_from(limit).map_err(|_| {
        failure(
            CatalogErrorCode::BudgetExceeded,
            CatalogPhase::BeforeTransaction,
            "The catalog page limit exceeds the engine range.",
        )
    })?;
    let mut rows = query
        .query(params![namespace_text(namespace)?, after, limit])
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let mut records = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?
    {
        let length: i64 = row
            .get(1)
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        let length = u64::try_from(length).map_err(|_| {
            failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The stored catalog length is invalid.",
            )
        })?;
        if length > budget.bytes.get() {
            return Err(failure(
                CatalogErrorCode::BudgetExceeded,
                CatalogPhase::TransactionOpen,
                "The catalog page exceeds its byte budget.",
            ));
        }
        let key_bytes: Vec<u8> = row
            .get(0)
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        if key_bytes.len() > MAX_KEY {
            return Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The stored catalog key exceeds its limit.",
            ));
        }
        let key: CatalogKey = decode(&key_bytes)?;
        if namespace != self::namespace(&key) {
            return Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The catalog namespace index disagrees with its key.",
            ));
        }
        records.push(get(connection, &key, view, budget)?.ok_or_else(|| {
            failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "A catalog record disappeared within one snapshot.",
            )
        })?);
    }
    Ok(records)
}

pub(super) fn set(
    connection: &Connection,
    record: &CatalogRecord,
    view: &CatalogViewKind,
    budget: &Budget,
) -> Result<(), CatalogError> {
    validate(record, view).map_err(|mut e| {
        e.code = CatalogErrorCode::Invalid;
        e
    })?;
    let key = key_bytes(&record.key)?;
    let bytes = encode(record)?;
    budget.charge(1, bytes.len() as u64 + key.len() as u64)?;
    connection.execute("INSERT INTO catalog_rows(key,namespace,record) VALUES (?1,?2,?3) ON CONFLICT(key) DO UPDATE SET record=excluded.record", params![&key, namespace_text(namespace(&record.key))?, bytes]).map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    connection
        .execute("DELETE FROM catalog_edges WHERE owner=?1", [&key])
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let edge = |subject: &ResourceSubject, kind: &str| -> Result<(), CatalogError> {
        let bytes = encode(subject)?;
        budget.charge(0, bytes.len() as u64)?;
        connection
            .execute(
                "INSERT OR IGNORE INTO catalog_edges(owner,subject,kind) VALUES (?1,?2,?3)",
                params![&key, bytes, kind],
            )
            .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
        Ok(())
    };
    match &record.body {
        CatalogBody::Pin { value } if !matches!(value.state, PinState::Released { .. }) => {
            edge(&value.subject, "pin")?
        }
        CatalogBody::Resource { value }
            if matches!(
                value.state,
                ResourceState::Available {} | ResourceState::Reserved { .. }
            ) =>
        {
            for member in &value.closure_members {
                edge(member, "reference")?;
            }
        }
        CatalogBody::Tombstone { value } => edge(&value.subject, "tombstone")?,
        CatalogBody::Content { references, .. } => {
            for member in references {
                edge(member, "content")?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn related(
    connection: &Connection,
    subject: &ResourceSubject,
    kind: &str,
    view: &CatalogViewKind,
    budget: &Budget,
) -> Result<Vec<CatalogRecord>, CatalogError> {
    let mut query = connection
        .prepare_cached(
            "SELECT owner FROM catalog_edges WHERE kind=?1 AND subject=?2 ORDER BY owner LIMIT ?3",
        )
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let limit = budget.rows.get().saturating_add(1).min(i64::MAX as u64) as i64;
    let mut rows = query
        .query(params![kind, encode(subject)?, limit])
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?;
    let mut records = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| sql_error(e, CatalogPhase::TransactionOpen))?
    {
        let bytes: Vec<u8> = row
            .get(0)
            .map_err(|e| sql_error(e, CatalogPhase::Recovery))?;
        let key: CatalogKey = decode(&bytes)?;
        records.push(get(connection, &key, view, budget)?.ok_or_else(|| {
            failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "A catalog relationship has no owner record.",
            )
        })?);
    }
    Ok(records)
}

pub(super) fn pins(records: Vec<CatalogRecord>) -> Result<Vec<PinRecord>, CatalogError> {
    records
        .into_iter()
        .map(|r| match r.body {
            CatalogBody::Pin { value } => Ok(value),
            _ => Err(failure(
                CatalogErrorCode::Corrupt,
                CatalogPhase::Recovery,
                "The pin index has the wrong record kind.",
            )),
        })
        .collect()
}
