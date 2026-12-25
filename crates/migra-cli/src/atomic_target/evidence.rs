//! What runs leave in SQLite and D1, see [`crate::run_evidence`]. It is there
//! before the run changes anything, and counts only once the run committed.
use super::{adapter::Adapter, *};
use crate::{
    environment_outcome::Progress, local_project_session::ProjectCommand, run_evidence,
    run_import::Pulled,
};
use migra_contracts::{codec::CodecFailure, commands::CodecError};
use migra_host::{authorization::AuthorizationFault, local_authorization::LocalAuthorizationFault};
use migra_sqlite_schema::evidence as sql;
use std::collections::{BTreeMap, HashSet};

/// Runs whose documents are read together.
const PAGE: usize = 32;

/// The statements that add what the run that creates the authority leaves.
pub(super) async fn first<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    run: &x::RetainedRun,
    publications: &Publications,
) -> Result<Vec<Statement>, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
{
    let mut evidence = run_evidence::Evidence::default();
    run_evidence::add(
        project.registry,
        project.stores,
        run,
        &mut evidence,
        &project.context.call,
        publications,
    )
    .await?;
    Ok(sql::add(&evidence.bodies()))
}

/// Adds what `run` leaves to a database that has an authority. Earlier runs
/// without a record there use at most half of the time that is left.
pub(super) async fn keep<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    prepared: &Prepared,
    auth: &AuthHandle,
    target: TargetBinding,
    run: &x::RetainedRun,
    known_authority: Option<i64>,
) -> Result<(), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
{
    let publications = &prepared.publications;
    let context = project.context;
    let subject = CredentialTarget::Resolved { target };
    let mut credential = prepared
        .credentials(context, auth, subject.clone(), Access::Admit)
        .await?;
    let mut connection = prepared.connect(
        call(context, auth, credential.take()),
        subject,
        Access::Admit,
    )?;
    let snapshot = connection.snapshot(None).await?;
    let owner = serde_json::to_string(&prepared.owner).map_err(|_| corrupt(publications))?;
    let known = known_authority.unwrap_or(1);
    let current =
        |head: &&Head| (head.revisions()).is_some_and(|current| current.authority >= known);
    let Some(head) = snapshot.head.as_ref().filter(current) else {
        // The admission that follows says what is wrong.
        return Ok(());
    };
    let created = Adapter {
        prepared,
        fixed: None,
    }
    .bootstrap_record(head)?;
    let kept: HashSet<_> = connection.names(&snapshot).await?.into_iter().collect();
    let earlier: Vec<_> = std::iter::once(created.run_id.as_str().to_owned())
        .chain(connection.pages(sql::committed).await?)
        .filter(|id| !kept.contains(id))
        .collect();
    let mut evidence = run_evidence::Evidence::beside(kept);
    run_evidence::add(
        project.registry,
        project.stores,
        run,
        &mut evidence,
        &context.call,
        publications,
    )
    .await?;
    let now = Instant::now();
    let left = (context.call.deadline).map_or(Duration::from_secs(10), |deadline| {
        deadline.saturating_duration_since(now)
    });
    run_evidence::add_earlier(
        project.registry,
        project.stores,
        earlier,
        &mut evidence,
        // It is there before the run starts, whatever the run then does.
        (usize::MAX, now + left / 2),
        &context.call,
        publications,
    )
    .await?;
    let mut statements = sql::add(&evidence.bodies()).into_iter();
    let mut batch: Vec<_> = statements.next().into_iter().collect();
    for statement in statements {
        batch.push(statement);
        match connection
            .query(journal::keep(&owner, known, batch), true)
            .await
        {
            Ok(_) => batch = vec![],
            Err(Failure::RolledBack) => {
                let head = (connection.snapshot(None).await.ok()).and_then(|now| now.head);
                return if head.as_ref().is_some_and(|head| current(&head)) {
                    // The database refused the record, so the run must not start.
                    Err(publications.error(ErrorCode::Unavailable, "history.not-recorded"))
                } else {
                    // The authority changed. The admission says how.
                    Ok(())
                };
            }
            Err(failure) => return Err(prepared.fault(failure)),
        }
    }
    Ok(())
}

/// Stops for a copy of an SQLite file that this home uses under another
/// target. A copy has the same history, so a change of one of the two files
/// would count for both. A file that only moved is not at the other place.
async fn refuse_copy<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    prepared: &Prepared,
    selected: &RegisteredSelection,
    publications: &Publications,
) -> Result<(), PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let ProjectCommand {
        registry,
        stores,
        context,
        host,
    } = *project;
    let Endpoint::Sqlite { file, .. } = &prepared.policy.endpoint else {
        return Ok(());
    };
    let call = &context.call;
    let key = external_file::history_key(&prepared.owner);
    let last = crate::live_status::last_committed_run(registry, stores, call, &key, publications);
    let Some(last) = last.await? else {
        return Ok(());
    };
    let run = crate::run_store::read(registry, stores, &last, call, publications)
        .await?
        .ok_or_else(|| corrupt(publications))?
        .run;
    let plan =
        crate::plan_command::show(registry, stores, call, &run.plan_id, publications).await?;
    let w::Nullable::Value(summary) = plan.summary else {
        return Err(corrupt(publications));
    };
    let w::cli::BoundSelectionView::Database { selection } = summary.selection else {
        return Err(corrupt(publications));
    };
    if selection.target_ref == selected.selected.target {
        return Ok(());
    }
    let requested = w::cli::SelectionInput {
        target: Some(selection.target_ref),
        scope: Some(selected.selected.scope.clone()),
        graph: Some(selected.selected.graph.clone()),
        ..Default::default()
    };
    // A target that is not registered any more, or that this home may not
    // open, does not use its file.
    let Ok(other) = crate::plan_selection::read(
        registry,
        stores,
        context,
        host.authorization(),
        &requested,
        publications,
    )
    .await
    else {
        return Ok(());
    };
    let policy = policy_key(stores.project_id(), &other)
        .ok()
        .and_then(|key| {
            read_policy_asset(&prepared.state, &key, "atomic-policy.json", call, 65_536).ok()
        })
        .and_then(|bytes| serde_json::from_slice::<Policy>(&bytes).ok());
    if let Some(Endpoint::Sqlite {
        root,
        file: other_file,
    }) = policy.map(|policy| policy.endpoint)
        && let w::documents::ConnectionEndpoint::LocalDatabase { path, .. } =
            &other.connection.endpoint
        && other_file != *file
        && root.join(&path.0).exists()
    {
        return Err(conflict(publications, "history.database-copy"));
    }
    Ok(())
}

/// Imports every run that this home does not know.
pub(crate) async fn pull<E, S, P>(
    project: &ProjectCommand<'_, E, S, P>,
    reader: run_evidence::Reader<'_>,
    publications: &Publications,
    progress: &mut Progress,
) -> Result<Pulled, PortError>
where
    E: Fn(CodecFailure) -> CodecError,
    S: Fn(LocalAuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone + 'static,
    P: Fn(AuthorizationFault, &CallContext) -> PortError + Send + Sync + Clone,
{
    let context = project.context;
    let selected = reader.registration;
    let invalid = || corrupt(publications);
    let prepared = Prepared::load(
        project.host.roots(),
        project.stores.project_id(),
        selected,
        project.host.shared_policy_source(),
        &context.call,
        publications,
    )?;
    let extent = plan::extent(project.registry, selected, publications)?;
    let auth = prepared.issue(context);
    let subject = CredentialTarget::Unresolved {
        target: read::target(&prepared, selected, extent.artifact())?,
    };
    let mut credential = prepared
        .credentials(context, &auth, subject.clone(), Access::Observe)
        .await?;
    let mut connection = prepared.connect(
        call(context, &auth, credential.take()),
        subject,
        Access::Observe,
    )?;
    let snapshot = connection.snapshot(None).await?;
    let Some(head) = &snapshot.head else {
        return Ok(Pulled::default());
    };
    if prepared.relocated {
        refuse_copy(project, &prepared, selected, publications).await?;
    }
    let created = Adapter {
        prepared: &prepared,
        fixed: None,
    }
    .bootstrap_record(head)?;
    let created_run = created.run_id.as_str();
    let recorded = connection.names(&snapshot).await?.into_iter().collect();
    let committed = connection.pages(sql::committed).await?;
    let (wanted, missing) = run_evidence::unknown(
        project.registry,
        project.stores,
        std::iter::once(created_run.to_owned()).chain(committed),
        &recorded,
        &created.binding,
        &context.call,
        publications,
    )
    .await?;
    for page in wanted.chunks(PAGE) {
        let results = connection
            .query(vec![journal::results(page)], false)
            .await
            .map_err(|failure| prepared.fault(failure))?
            .pop()
            .ok_or_else(invalid)?;
        let mut results: BTreeMap<_, _> = journal::decode::<journal::Committed>(results)
            .map_err(|failure| prepared.fault(failure))?
            .into_iter()
            .map(|row| (row.id.clone(), row))
            .collect();
        let mut runs = Vec::with_capacity(page.len());
        for (run, record) in connection.bodies(page.to_vec()).await? {
            let created_here = run == created_run;
            let (revision, receipt) = if created_here {
                let receipt = w::semantic_json::artifact_ref(&created.creation_receipt)
                    .map_err(|_| invalid())?;
                (1, receipt.digest)
            } else {
                let row = results.remove(&run).ok_or_else(invalid)?;
                adapter::committed_receipt(&row).ok_or_else(invalid)?
            };
            runs.push(run_evidence::Committed {
                run,
                record,
                revision,
                created: created_here,
                receipt,
            });
        }
        if runs.len() != page.len() {
            return Err(invalid());
        }
        run_evidence::import(
            project.registry,
            project.stores,
            reader,
            (&created.binding, &runs),
            &mut async |names| connection.bodies(names).await,
            progress.reporting(&context.call, publications),
        )
        .await?;
    }
    Ok(Pulled {
        database: Some(created.binding),
        missing,
    })
}

impl Connection<'_> {
    async fn pages(&mut self, statement: fn(&str) -> Statement) -> Result<Vec<String>, PortError> {
        let prepared = self.prepared;
        let mut names = Vec::new();
        loop {
            let after = names.last().map_or("", String::as_str);
            let rows = self
                .query(vec![statement(after)], false)
                .await
                .map_err(|failure| prepared.fault(failure))?
                .pop()
                .ok_or_else(|| corrupt(&prepared.publications))?;
            let (page, more) = sql::page(rows).map_err(|failure| prepared.fault(failure))?;
            names.extend(page);
            if !more {
                return Ok(names);
            }
        }
    }

    /// The names of the bodies here.
    async fn names(&mut self, snapshot: &Snapshot) -> Result<Vec<String>, PortError> {
        if (snapshot.objects.iter()).any(|object| object.name == sql::TABLE) {
            self.pages(sql::names).await
        } else {
            Ok(vec![])
        }
    }

    /// The bodies of `names`. A name that is not here is left out.
    async fn bodies(&mut self, names: Vec<String>) -> Result<Vec<(String, Vec<u8>)>, PortError> {
        let prepared = self.prepared;
        let invalid = || corrupt(&prepared.publications);
        let mut texts: BTreeMap<String, String> = BTreeMap::new();
        for names in names.chunks(sql::MAX_NAMES) {
            let mut after = (String::new(), "0".to_owned());
            loop {
                let rows = self
                    .query(vec![sql::parts(names, (&after.0, &after.1))], false)
                    .await
                    .map_err(|failure| prepared.fault(failure))?
                    .pop()
                    .ok_or_else(invalid)?;
                let rows = journal::decode::<sql::Part>(rows)
                    .map_err(|failure| prepared.fault(failure))?;
                let more =
                    (rows.first()).is_some_and(|first| first.remaining != rows.len().to_string());
                for row in rows {
                    texts
                        .entry(row.name.clone())
                        .or_default()
                        .push_str(&row.body);
                    after = (row.name, row.part);
                }
                if !more {
                    break;
                }
            }
        }
        (texts.into_iter())
            .map(|(name, text)| Ok((name, sql::body(text).ok_or_else(invalid)?)))
            .collect()
    }
}
