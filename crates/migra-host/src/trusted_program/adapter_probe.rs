//! Probe the declared adapter roles through its authorized, locked native image.
use super::*;
use wire::{
    execution::{
        AdapterDescriptor, InitializeResult, InitializeRpcRequest, Role, STDIO_PROTOCOL_MAJOR,
        stdio::{decode_frame, decode_initialize_response},
    },
    protocol::FrozenProtocolArtifact,
};

pub enum AdapterProbeOutcome {
    Negotiated {
        profile: Box<InitializeResult>,
        process: ProcessObservation,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation: OperationId,
        code: ErrorCode,
    },
}

impl RegisteredProgram {
    pub async fn probe_adapter(
        &self,
        request: ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> AdapterProbeOutcome {
        let (initialize, operations) = match self.probe_parameters(&request, descriptor) {
            Ok(values) => values,
            Err(code) => {
                return AdapterProbeOutcome::Rejected {
                    error: issue(code, request.call),
                };
            }
        };
        let operation = request.operation.clone();
        match self.launch(request, issue).await {
            ProgramOutcome::Exited {
                status: WaitResult::Exited { code: 0 },
                stdout,
                observation,
                ..
            } => match decode_initialize_response(&stdout, &initialize, &operations) {
                Ok(profile) => AdapterProbeOutcome::Negotiated {
                    profile: Box::new(profile),
                    process: observation,
                },
                Err(_) => AdapterProbeOutcome::Unknown {
                    operation,
                    code: ErrorCode::IntegrityFailed,
                },
            },
            ProgramOutcome::Exited { .. } => AdapterProbeOutcome::Unknown {
                operation,
                code: ErrorCode::Unavailable,
            },
            ProgramOutcome::Rejected { error } => AdapterProbeOutcome::Rejected { error },
            ProgramOutcome::Unknown { operation, code } => {
                AdapterProbeOutcome::Unknown { operation, code }
            }
        }
    }

    pub(super) fn probe_parameters(
        &self,
        request: &ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
    ) -> Result<(InitializeRpcRequest, Vec<wire::execution::OperationKey>), ErrorCode> {
        if self.role != ProgramRole::Adapter {
            return Err(ErrorCode::Denied);
        }
        let initialize: InitializeRpcRequest = serde_json::from_value(
            decode_frame(request.message).map_err(|_| ErrorCode::InvalidInput)?,
        )
        .map_err(|_| ErrorCode::InvalidInput)?;
        let params = &initialize.params;
        if params.protocol_major.0 != STDIO_PROTOCOL_MAJOR
            || !matches!(params.role, Role::Inspect | Role::Writer)
        {
            return Err(ErrorCode::Unsupported);
        }
        if initialize.id.0.is_empty()
            || params.request_context.0 != request.call.correlation_id.as_str()
        {
            return Err(ErrorCode::InvalidInput);
        }
        let runtime = wire::semantic_json::artifact_ref(&self.program.runtime)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        if descriptor.artifact().kind != "migra.adapter"
            || &params.descriptor != descriptor.artifact()
            || &params.profile.descriptor != descriptor.artifact()
            || params.profile.runtime_manifest != runtime
        {
            return Err(ErrorCode::Conflict);
        }
        let admitted: AdapterDescriptor =
            serde_json::from_slice(descriptor.bytes()).map_err(|_| ErrorCode::IntegrityFailed)?;
        if !admitted.roles.contains(&params.role)
            || admitted.adapter_id != params.profile.adapter_id
        {
            return Err(ErrorCode::Unsupported);
        }
        let Some(profile) = admitted.profiles.iter().find(|profile| {
            profile.profile_id == params.profile.profile_id && profile.runtime_manifest == runtime
        }) else {
            return Err(ErrorCode::Conflict);
        };
        let operations = admitted
            .operations
            .into_iter()
            .filter(|operation| {
                operation.roles.contains(&params.role)
                    && profile.operations.contains(&operation.key)
            })
            .map(|operation| operation.key)
            .collect();
        Ok((initialize, operations))
    }
}
