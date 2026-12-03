//! Observe the bounded, content-addressed sequence of original run transitions.
use super::*;
use migra_contracts::{
    UInt64Decimal,
    cli::{RunEvent, RunEventPayload, RunEventsData, RunEventsInput},
};
use std::time::{Duration, Instant};

pub(crate) async fn read_events<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    input: &RunEventsInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<RunEventsData, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "run.event-history");
    let deadline = call.deadline.unwrap_or_else(Instant::now);
    let mut latest = read(registry, stores, &input.run_id, call, publications)
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "run.id"))?;
    while input.follow && !terminal(&latest.run.state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining <= Duration::from_millis(350) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        latest = read(registry, stores, &input.run_id, call, publications)
            .await?
            .ok_or_else(invalid)?;
    }
    let complete_follow = !input.follow || terminal(&latest.run.state);
    let mut records = vec![(latest.row.payload, latest.run)];
    while let Some(prior) = &records.last().expect("original run").1.previous {
        if records.len() == 16 || records.iter().any(|(artifact, _)| artifact == prior) {
            return Err(invalid());
        }
        let ArtifactDocument::RetainedRun(previous) =
            objects::document(stores, registry, prior, call, publications).await?
        else {
            return Err(invalid());
        };
        let current = &records.last().expect("original run").1;
        if !same_attempt(&previous, current) || !transition(&previous.state, &current.state) {
            return Err(invalid());
        }
        records.push((prior.clone(), *previous));
    }
    let complete_history = matches!(
        records.last().expect("original run").1.state,
        RetainedRunState::Reserved {}
    );
    let mut events = records
        .into_iter()
        .rev()
        .enumerate()
        .map(|(index, (reference, record))| {
            let cursor = cursor(&record, &reference, index).map_err(|_| invalid())?;
            Ok(RunEvent {
                id: cursor.clone(),
                run_id: record.run_id,
                sequence: UInt64Decimal((index + 1).to_string()),
                cursor,
                observed_at: record.updated_at,
                payload: RunEventPayload::StateEvent {
                    status: status(&record.state),
                    revision: w::Revision(format!("event:{}", &reference.digest.0[7..])),
                },
            })
        })
        .collect::<Result<Vec<_>, PortError>>()?;
    if let Some(after) = &input.after {
        let index = events
            .iter()
            .position(|event| &event.cursor == after)
            .ok_or_else(|| publications.error(ErrorCode::Conflict, "run.event-cursor"))?;
        events.drain(..=index);
    }
    let observed_at = migra_host::clock::observe()
        .map_err(|_| publications.error(ErrorCode::Unavailable, "run.event-clock"))?
        .utc;
    Ok(RunEventsData {
        last_cursor: events
            .last()
            .map(|event| event.cursor.clone())
            .or_else(|| input.after.clone())
            .map_or(Nullable::Null, Nullable::Value),
        events,
        complete_for_requested_range: complete_follow
            && (complete_history || input.after.is_some()),
        observed_at: d::Timestamp(observed_at.as_str().into()),
    })
}

fn terminal(state: &RetainedRunState) -> bool {
    matches!(
        state,
        RetainedRunState::Committed { .. }
            | RetainedRunState::Cancelled {}
            | RetainedRunState::Rejected { .. }
    )
}

fn status(state: &RetainedRunState) -> RunStatus {
    match state {
        RetainedRunState::Reserved {} => RunStatus::Accepted,
        RetainedRunState::Dispatching {} => RunStatus::Running,
        RetainedRunState::Unknown { .. } => RunStatus::Unknown,
        RetainedRunState::CancelRequested {} => RunStatus::CancelRequested,
        RetainedRunState::Cancelled {} => RunStatus::Cancelled,
        RetainedRunState::Committed { .. } => RunStatus::Succeeded,
        RetainedRunState::Rejected { .. } => RunStatus::Failed,
    }
}

fn cursor(
    run: &RetainedRun,
    reference: &w::ArtifactRef,
    index: usize,
) -> Result<OpaqueId, CodecFailure> {
    let doc = w::codec::canonical_json(
        "migra/run-event-cursor/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "project": run.project_id, "run": run.run_id, "sequence": index + 1, "transition": reference,
        }),
    )?;
    Ok(OpaqueId(format!("event:{}", &doc.digest.0[7..])))
}
