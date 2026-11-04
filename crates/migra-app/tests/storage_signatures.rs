//! Compile-only consumer agreement. These functions never create a fake/native
//! provider and do not claim execution conformance.
use migra_app::foundation::{MutationOutcome, PortError, PortFuture};
use migra_app::storage::*;
use migra_contracts::storage::{
    BlobPublish, CapturedSourceSnapshot, ProjectBatchResult, StagingDisposition,
};

#[allow(dead_code)]
fn reader_can_be_used_then_consumed(mut reader: Box<dyn ArtifactReader>) {
    let future: PortFuture<'_, Result<ReadChunk, PortError>> = reader.read(ReadRange {
        offset: 0,
        max_bytes: 4096,
    });
    drop(future);
    let closed: PortFuture<'static, Result<(), PortError>> = reader.close();
    drop(closed);
}

#[allow(dead_code)]
fn upload_can_be_appended_then_finished(mut upload: Box<dyn BlobUpload>) {
    let progress: UploadProgress = upload.progress();
    let appended: PortFuture<'_, Result<UploadProgress, PortError>> = upload.append(UploadChunk {
        offset: progress.accepted_length,
        bytes: b"abc".to_vec(),
    });
    drop(appended);
    let finished: PortFuture<'static, MutationOutcome<BlobPublish>> = upload.finish();
    drop(finished);
}

#[allow(dead_code)]
fn upload_can_be_explicitly_aborted(upload: Box<dyn BlobUpload>) {
    let aborted: PortFuture<'static, MutationOutcome<StagingDisposition>> = upload.abort();
    drop(aborted);
}

#[allow(dead_code)]
fn capture_returns_a_persisted_snapshot_not_live_source(
    port: &dyn SourceSnapshotPort,
    request: SourceSnapshotRequest,
) {
    let result: PortFuture<'_, MutationOutcome<CapturedSourceSnapshot>> = port.capture(request);
    drop(result);
}

#[allow(dead_code)]
fn project_batch_is_one_port_call(port: &dyn ProjectStorePort, request: ProjectRecordBatch) {
    let result: PortFuture<'_, MutationOutcome<ProjectBatchResult>> = port.compare_batch(request);
    drop(result);
}
