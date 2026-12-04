//! The bootstrap record remains immutable. Scope changes live in their own
//! authority records and use the same database guard as migration effects.
use super::*;
use migra_app::execution::{ArtifactRef, BootstrapContext, BootstrapRecord};
use migra_contracts as w;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const BOOTSTRAP_MEMBERS: &str = "migra.scope-bootstrap-members";
const PREFIX: &str = "migra.scope-admission.";
const READ: &str = r#"SELECT id_left, revision, record FROM "_migra"."records" WHERE namespace = 'admission' AND id_right = '' AND (id_left = $1 OR id_left = $2 OR ($3 AND pg_catalog.starts_with(id_left, $4))) LIMIT 129"#;
const EMPTY_SCHEMAS: &str = r#"SELECT COUNT(*) = pg_catalog.cardinality($1)
 AND NOT EXISTS (
     SELECT FROM pg_catalog.pg_depend d
     JOIN pg_catalog.pg_namespace owned ON owned.oid = d.refobjid
     WHERE d.refclassid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
       AND owned.nspname = ANY($1)
 )
 FROM pg_catalog.pg_namespace present WHERE present.nspname = ANY($1)"#;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeAdmission {
    pub project_id: w::OpaqueId,
    pub scope_id: w::OpaqueId,
    pub revision: w::Revision,
    pub extent: w::ArtifactRef,
    pub schemas: Vec<String>,
    pub graphs: Vec<w::OpaqueId>,
}

pub(crate) struct ActiveScopes {
    bootstrap_schemas: Option<Vec<String>>,
    scopes: Vec<(i64, ScopeAdmission)>,
}

pub(super) fn reserved(id: &str) -> bool {
    id == BOOTSTRAP_MEMBERS || id.starts_with(PREFIX)
}

fn malformed() -> DriverFailure {
    failure(DriverFailureCode::InvalidReply, DriverStage::Executing)
}

fn key(project: &str, scope: &str) -> String {
    let digest = w::codec::sha256(format!("{project}\0{scope}").as_bytes());
    format!("{PREFIX}{}", &digest.0[7..])
}

pub(super) fn valid_members(schemas: &[String]) -> bool {
    !schemas.is_empty()
        && schemas.len() <= 128
        && schemas.iter().all(|schema| {
            !schema.starts_with("pg_")
                && !matches!(schema.as_str(), "_migra" | "information_schema")
                && crate::sql::Identifier::new(schema.clone()).is_ok()
        })
        && schemas.iter().collect::<BTreeSet<_>>().len() == schemas.len()
}

fn valid(record: &ScopeAdmission) -> bool {
    let extent = w::codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "type": "postgresql.schemas", "version": 1, "names": record.schemas,
        }),
    );
    w::raw_core::identity::<migra_app::execution::identity::Project>(&record.project_id).is_ok()
        && w::raw_core::identity::<migra_app::execution::identity::Scope>(&record.scope_id).is_ok()
        && w::raw_core::revision(&record.revision).is_ok()
        && record.extent.kind == "migra.data"
        && w::raw_core::artifact(&record.extent).is_ok()
        && extent.is_ok_and(|value| {
            value.digest == record.extent.digest
                && value.bytes.len().to_string() == record.extent.byte_length.0
        })
        && valid_members(&record.schemas)
        && !record.graphs.is_empty()
        && record.graphs.len() <= 128
        && record
            .graphs
            .iter()
            .all(|id| w::raw_core::identity::<migra_app::execution::identity::Graph>(id).is_ok())
        && record.graphs.iter().collect::<BTreeSet<_>>().len() == record.graphs.len()
}

pub(super) async fn seed(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    deadline: Instant,
) -> Result<(), DriverFailure> {
    if !valid_members(schemas) {
        return Err(malformed());
    }
    let statement = transaction
        .prepare(
            super::records::INSERT_RECORD,
            &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA],
            deadline,
        )
        .await?;
    let bytes = serde_json::to_vec(schemas).map_err(|_| malformed())?;
    let reply = transaction
        .execute(
            &statement,
            &[&"admission", &BOOTSTRAP_MEMBERS, &"", &bytes],
            deadline,
        )
        .await?;
    if reply.affected_rows == 1 {
        Ok(())
    } else {
        Err(malformed())
    }
}

pub(crate) async fn read(
    transaction: &mut PgTransaction<'_>,
    expected: Option<&BootstrapContext>,
    deadline: Instant,
) -> Result<ActiveScopes, DriverFailure> {
    let selected = expected.map_or_else(String::new, |context| {
        key(context.project_id.as_str(), context.scope_id.as_str())
    });
    let all = expected.is_none();
    let statement = transaction
        .prepare(
            READ,
            &[Type::TEXT, Type::TEXT, Type::BOOL, Type::TEXT],
            deadline,
        )
        .await?;
    let result = transaction
        .query(
            &statement,
            &[&BOOTSTRAP_MEMBERS, &selected, &all, &PREFIX],
            QueryLimits {
                rows: 128,
                cell_bytes: 32 * 1024,
                total_bytes: 512 * 1024,
            },
            deadline,
        )
        .await?;
    let mut bootstrap_schemas = None;
    let mut scopes = Vec::new();
    for row in result.rows() {
        let [
            QueryValue::Text(id),
            QueryValue::Int64(revision),
            QueryValue::Bytes(bytes),
        ] = row.as_slice()
        else {
            return Err(malformed());
        };
        if id == BOOTSTRAP_MEMBERS {
            let schemas: Vec<String> = serde_json::from_slice(bytes).map_err(|_| malformed())?;
            if *revision != 1
                || !valid_members(&schemas)
                || bootstrap_schemas.replace(schemas).is_some()
            {
                return Err(malformed());
            }
        } else {
            let scope: ScopeAdmission = serde_json::from_slice(bytes).map_err(|_| malformed())?;
            if *revision < 1 || !valid(&scope) || key(&scope.project_id.0, &scope.scope_id.0) != *id
            {
                return Err(malformed());
            }
            scopes.push((*revision, scope));
        }
    }
    Ok(ActiveScopes {
        bootstrap_schemas,
        scopes,
    })
}

impl ActiveScopes {
    fn current(
        &self,
        bootstrap: &BootstrapRecord,
        expected: &BootstrapContext,
    ) -> Result<Option<ScopeAdmission>, DriverFailure> {
        if let Some((_, active)) = self
            .scopes
            .iter()
            .find(|(_, scope)| scope.scope_id.0 == expected.scope_id.as_str())
        {
            return Ok(Some(active.clone()));
        }
        if bootstrap.binding.context.scope_id != expected.scope_id {
            return Ok(None);
        }
        let context = &bootstrap.binding.context;
        let graph = context.graph_id.as_ref().ok_or_else(malformed)?;
        let schemas = self.bootstrap_schemas.clone().ok_or_else(malformed)?;
        let extent = w::semantic_json::artifact_ref(
            bootstrap
                .binding
                .target
                .requested_scope
                .as_ref()
                .ok_or_else(malformed)?,
        )
        .map_err(|_| malformed())?;
        let admission = ScopeAdmission {
            project_id: w::OpaqueId(context.project_id.as_str().into()),
            scope_id: w::OpaqueId(context.scope_id.as_str().into()),
            revision: w::Revision(extent.digest.0.clone()),
            extent,
            schemas,
            graphs: vec![w::OpaqueId(graph.as_str().into())],
        };
        if !valid(&admission) {
            return Err(malformed());
        }
        Ok(Some(admission))
    }

    pub(crate) fn matches(
        &self,
        bootstrap: &BootstrapRecord,
        expected: &BootstrapContext,
        extent: &ArtifactRef,
        schemas: Option<&[String]>,
    ) -> bool {
        if bootstrap.binding.context.project_id != expected.project_id {
            return false;
        }
        if let Some((_, scope)) = self
            .scopes
            .iter()
            .find(|(_, scope)| scope.scope_id.0 == expected.scope_id.as_str())
        {
            let recorded = w::raw_core::artifact(&scope.extent).ok();
            return scope.project_id.0 == expected.project_id.as_str()
                && recorded.as_ref() == Some(extent)
                && schemas.is_none_or(|names| scope.schemas == names)
                && expected
                    .graph_id
                    .as_ref()
                    .is_none_or(|graph| scope.graphs.iter().any(|id| id.0 == graph.as_str()));
        }
        crate::observation::authority_scope_matches(bootstrap, expected, extent)
            && self
                .bootstrap_schemas
                .as_ref()
                .is_none_or(|registered| schemas.is_none_or(|names| registered == names))
    }

    pub(super) fn transition(
        &self,
        bootstrap: &BootstrapRecord,
        previous: Option<&ScopeAdmission>,
        next: &ScopeAdmission,
    ) -> Option<Option<i64>> {
        let origin = &bootstrap.binding.context;
        let bootstrap_schemas = self.bootstrap_schemas.as_ref()?;
        if !valid(next) || next.project_id.0 != origin.project_id.as_str() {
            return None;
        }
        let actual = self
            .scopes
            .iter()
            .find(|(_, scope)| scope.scope_id == next.scope_id);
        if let Some((_, actual)) = actual {
            if previous != Some(actual) {
                return None;
            }
        } else if next.scope_id.0 == origin.scope_id.as_str() {
            let previous = previous?;
            if !valid(previous)
                || previous.project_id != next.project_id
                || previous.scope_id != next.scope_id
                || w::raw_core::artifact(&previous.extent).ok().as_ref()
                    != bootstrap.binding.target.requested_scope.as_ref()
                || &previous.schemas != bootstrap_schemas
                || previous.revision.0 != previous.extent.digest.0
                || !origin.graph_id.as_ref().is_some_and(|graph| {
                    previous.graphs.len() == 1 && previous.graphs[0].0 == graph.as_str()
                })
            {
                return None;
            }
        } else if previous.is_some() {
            return None;
        }
        if previous.is_some_and(|old| old.graphs != next.graphs || old.revision == next.revision) {
            return None;
        }
        let other_scopes = self
            .scopes
            .iter()
            .filter(|(_, scope)| scope.scope_id != next.scope_id)
            .flat_map(|(_, scope)| scope.schemas.iter());
        let another_bootstrap = next.scope_id.0 != origin.scope_id.as_str()
            && !self
                .scopes
                .iter()
                .any(|(_, scope)| scope.scope_id.0 == origin.scope_id.as_str());
        let unclaimed = other_scopes
            .chain(bootstrap_schemas.iter().filter(|_| another_bootstrap))
            .all(|schema| !next.schemas.contains(schema));
        unclaimed.then_some(actual.map(|(revision, _)| *revision))
    }
}

pub(super) async fn confirm_removal(
    transaction: &mut PgTransaction<'_>,
    previous: Option<&ScopeAdmission>,
    next: &ScopeAdmission,
    authority_revision: i64,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let removed = previous
        .into_iter()
        .flat_map(|scope| &scope.schemas)
        .filter(|schema| !next.schemas.contains(schema))
        .cloned()
        .collect::<Vec<_>>();
    if removed.is_empty() {
        return Ok(true);
    }
    // Bootstrap declares an extent. Subsequent revisions must prove that no
    // managed effect or scope transfer has touched the members being released.
    if authority_revision > 4096
        || !super::scope_history::disjoint(transaction, 1, authority_revision, &removed, deadline)
            .await?
    {
        return Ok(false);
    }
    let statement = transaction
        .prepare(EMPTY_SCHEMAS, &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&removed], READ_LIMITS, deadline)
        .await?;
    match reply.rows() {
        [row] if let [QueryValue::Boolean(empty)] = row.as_slice() => Ok(*empty),
        _ => Err(malformed()),
    }
}

pub struct ScopeTransitionObservation {
    pub authority_revision: i64,
    pub previous: Option<ScopeAdmission>,
    pub eligible: bool,
}

impl PgSession {
    pub async fn inspect_scope_transition(
        &mut self,
        target: super::ScopedLedgerTarget<'_>,
        identity: &super::AuthorityIdentity,
        next: &ScopeAdmission,
        deadline: Instant,
    ) -> Result<Option<ScopeTransitionObservation>, DriverFailure> {
        let pid = self.facts().backend_pid;
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let metadata = observe_metadata(&mut transaction, deadline).await?;
        let result = if let AuthorityMetadataObservation::Found(metadata) = metadata
            && metadata.bootstrap.physical_target_id == identity.physical_target_id
            && metadata.bootstrap.target_incarnation == identity.target_incarnation
            && physical_identity(&mut transaction, target.endpoint, pid, deadline).await?
                == identity.physical_target_id
        {
            let bootstrap = target
                .codec
                .restore_bootstrap(&metadata)
                .map_err(|_| malformed())?;
            if bootstrap.binding.context.project_id != target.context.project_id
                || next.project_id.0 != target.context.project_id.as_str()
                || next.scope_id.0 != target.context.scope_id.as_str()
            {
                None
            } else {
                let active = read(&mut transaction, None, deadline).await?;
                let previous = active.current(&bootstrap, target.context)?;
                let eligible = active
                    .transition(&bootstrap, previous.as_ref(), next)
                    .is_some()
                    && target.schemas == next.schemas
                    && scope_matches(&mut transaction, target.schemas, deadline).await?
                    && confirm_removal(
                        &mut transaction,
                        previous.as_ref(),
                        next,
                        metadata.revision,
                        deadline,
                    )
                    .await?;
                Some(ScopeTransitionObservation {
                    authority_revision: metadata.revision,
                    previous,
                    eligible,
                })
            }
        } else {
            None
        };
        transaction
            .rollback(deadline)
            .await
            .map_err(|error| match error {
                TransactionEndFailure::NotSent { failure, .. }
                | TransactionEndFailure::Rejected { failure, .. }
                | TransactionEndFailure::Unknown { failure, .. } => failure,
            })?;
        Ok(result)
    }
}

pub(super) async fn write(
    transaction: &mut PgTransaction<'_>,
    next: &ScopeAdmission,
    expected: Option<i64>,
    deadline: Instant,
) -> Result<(), DriverFailure> {
    let row = key(&next.project_id.0, &next.scope_id.0);
    let bytes = serde_json::to_vec(next).map_err(|_| malformed())?;
    let reply = if let Some(revision) = expected {
        let statement = transaction
            .prepare(
                super::records::UPDATE_RECORD,
                &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA, Type::INT8],
                deadline,
            )
            .await?;
        transaction
            .execute(
                &statement,
                &[&"admission", &row, &"", &bytes, &revision],
                deadline,
            )
            .await?
    } else {
        let statement = transaction
            .prepare(
                super::records::INSERT_RECORD,
                &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA],
                deadline,
            )
            .await?;
        transaction
            .execute(&statement, &[&"admission", &row, &"", &bytes], deadline)
            .await?
    };
    if reply.affected_rows == 1 {
        Ok(())
    } else {
        Err(malformed())
    }
}
