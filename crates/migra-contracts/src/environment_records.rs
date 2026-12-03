//! Fixed schema admission and canonical bytes for project environment records.
//! Frozen identity is not publication, retention, authority or transaction proof.
use crate::{
    ArtifactRef, SchemaRef, UInt64Decimal,
    cli::EnvironmentRecord,
    codec::{self, CodecFailure},
    commands::{
        ArtifactDocument, CodecError, CodecErrorCode, CodecLimits, ContractCodec, ContractId,
        DecodeRequest,
    },
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::{EnvironmentNameIndexRecord, ProjectRecordKey},
};
use serde::Serialize;
use std::io::Write;

pub struct FrozenEnvironmentRecord {
    key: ProjectRecordKey,
    schema: SchemaRef,
    artifact: ArtifactRef,
    bytes: Vec<u8>,
}
impl FrozenEnvironmentRecord {
    pub fn key(&self) -> &ProjectRecordKey {
        &self.key
    }
    pub fn schema(&self) -> &SchemaRef {
        &self.schema
    }
    pub fn artifact(&self) -> &ArtifactRef {
        &self.artifact
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub struct EnvironmentRecordCodec<'a, E> {
    registry: &'a BuiltinRegistry<E>,
    codec: ProtocolCodec<'a, E>,
}
impl<'a, E: Fn(CodecFailure) -> CodecError> EnvironmentRecordCodec<'a, E> {
    pub fn new(registry: &'a BuiltinRegistry<E>) -> Self {
        Self {
            registry,
            codec: ProtocolCodec::new(registry),
        }
    }
    /// Restore only exact canonical bytes with their fixed schema, key and
    /// artifact identity. A serialized prepared carrier is unchecked input.
    pub fn restore(
        &self,
        value: &crate::storage::ManagementPreparedDocument,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        let maximum = limits
            .max_bytes
            .0
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=1_048_576).contains(limit))
            .ok_or_else(|| self.invalid(CodecErrorCode::ResourceLimit))?;
        if value.bytes.len() > maximum {
            return Err(self.invalid(CodecErrorCode::ResourceLimit));
        }
        let admitted = self.codec.decode_artifact(DecodeRequest {
            contract: ContractId {
                kind: value.artifact.kind.clone(),
                revision: value.artifact.format_revision,
            },
            bytes: &value.bytes,
            limits: limits.clone(),
        })?;
        let frozen = match admitted.value {
            ArtifactDocument::EnvironmentRecord(record) => self.environment(&record, limits)?,
            ArtifactDocument::DraftRecord(record) => self.draft(&record, limits)?,
            ArtifactDocument::EnvironmentName(record) => self.name(&record, limits)?,
            ArtifactDocument::ContextRecord(record) => self.context(&value.key, &record, limits)?,
            ArtifactDocument::WorktreeContext(record) => self.worktree_context(&record, limits)?,
            ArtifactDocument::TargetRecord(record) => self.target(&record, limits)?,
            ArtifactDocument::TargetName(record) => self.target_name(&record, limits)?,
            ArtifactDocument::BindingRecord(record) => self.binding(&record, limits)?,
            ArtifactDocument::BindingName(record) => self.binding_name(&record, limits)?,
            _ => return Err(self.invalid(CodecErrorCode::InvalidType)),
        };
        if frozen.key != value.key
            || frozen.schema != value.schema
            || frozen.artifact != value.artifact
            || frozen.bytes != value.bytes
        {
            return Err(self.invalid(CodecErrorCode::NoncanonicalValue));
        }
        Ok(frozen)
    }
    fn invalid(&self, code: CodecErrorCode) -> CodecError {
        self.registry.rejection(code)
    }
    fn freeze<T: Serialize>(
        &self,
        kind: &'static str,
        value: &T,
        key: impl FnOnce() -> ProjectRecordKey,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        let maximum = limits
            .max_bytes
            .0
            .parse::<usize>()
            .ok()
            .filter(|maximum| (1..=1_048_576).contains(maximum))
            .ok_or_else(|| self.invalid(CodecErrorCode::ResourceLimit))?;
        limits
            .max_items
            .0
            .parse::<usize>()
            .ok()
            .filter(|items| (1..=65_536).contains(items))
            .ok_or_else(|| self.invalid(CodecErrorCode::ResourceLimit))?;
        if !(1..=64).contains(&limits.max_depth) {
            return Err(self.invalid(CodecErrorCode::ResourceLimit));
        }
        struct Bounded {
            bytes: Vec<u8>,
            maximum: usize,
        }
        impl Write for Bounded {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
                    return Err(std::io::ErrorKind::OutOfMemory.into());
                }
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut output = Bounded {
            bytes: vec![],
            maximum,
        };
        serde_json::to_writer(&mut output, value)
            .map_err(|_| self.invalid(CodecErrorCode::ResourceLimit))?;
        let parsed = codec::parse_json(&output.bytes, &limits).map_err(|cause| {
            self.registry.rejection_detail(CodecFailure {
                code: cause.code,
                field: None,
                schema: None,
                line: cause.line,
                column: cause.column,
            })
        })?;
        let canonical = codec::canonical_json(
            &format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").expect("fixed record kind")
            ),
            &parsed,
        )
        .map_err(|cause| self.invalid(cause.code))?;
        if canonical.bytes.len() > maximum {
            return Err(self.invalid(CodecErrorCode::ResourceLimit));
        }
        let contract = ContractId {
            kind: kind.into(),
            revision: 1,
        };
        let admitted = self.codec.decode_artifact(DecodeRequest {
            contract: contract.clone(),
            bytes: &canonical.bytes,
            limits,
        })?;
        if !matches!(
            (&admitted.value, kind),
            (
                ArtifactDocument::EnvironmentRecord(_),
                "migra.environment_record"
            ) | (
                ArtifactDocument::EnvironmentName(_),
                "migra.environment_name"
            ) | (ArtifactDocument::DraftRecord(_), "migra.draft")
                | (ArtifactDocument::ContextRecord(_), "migra.context_record")
                | (
                    ArtifactDocument::WorktreeContext(_),
                    "migra.worktree_context"
                )
                | (ArtifactDocument::TargetRecord(_), "migra.target_record")
                | (ArtifactDocument::TargetName(_), "migra.target_name")
                | (ArtifactDocument::BindingRecord(_), "migra.binding_record")
                | (ArtifactDocument::BindingName(_), "migra.binding_name")
        ) || admitted.canonical_digest != canonical.digest
            || self
                .registry
                .contract(&contract)
                .map_err(|cause| self.invalid(cause.code))?
                != &admitted.contract
        {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        Ok(FrozenEnvironmentRecord {
            // Clone potentially large names/IDs only after all byte/node/schema
            // limits have admitted the exact original document.
            key: key(),
            schema: admitted.contract,
            artifact: ArtifactRef {
                kind: kind.into(),
                format_revision: 1,
                digest: canonical.digest,
                byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
            },
            bytes: canonical.bytes,
        })
    }
    pub fn environment(
        &self,
        record: &EnvironmentRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.environment_record",
            record,
            || ProjectRecordKey::Environment {
                id: record.id.clone(),
            },
            limits,
        )
    }
    pub fn name(
        &self,
        record: &EnvironmentNameIndexRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.environment_name",
            record,
            || ProjectRecordKey::EnvironmentName {
                name: record.name.clone(),
            },
            limits,
        )
    }
    pub fn context(
        &self,
        key: &ProjectRecordKey,
        record: &crate::cli::ContextRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        if !matches!(key, ProjectRecordKey::Context { .. }) {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        self.freeze("migra.context_record", record, || key.clone(), limits)
    }
    pub fn worktree_context(
        &self,
        record: &crate::storage::ContextForWorktreeIndexRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.worktree_context",
            record,
            || ProjectRecordKey::ContextForWorktree {
                worktree_id: record.worktree_id.clone(),
            },
            limits,
        )
    }
    pub fn draft(
        &self,
        record: &crate::domain::DraftRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.draft",
            record,
            || ProjectRecordKey::Draft {
                id: record.draft_id.clone(),
            },
            limits,
        )
    }
    pub fn target(
        &self,
        record: &crate::cli::TargetRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.target_record",
            record,
            || ProjectRecordKey::Target {
                id: record.id.clone(),
            },
            limits,
        )
    }
    pub fn target_name(
        &self,
        record: &crate::storage::TargetNameIndexRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.target_name",
            record,
            || ProjectRecordKey::TargetName {
                name: record.name.clone(),
            },
            limits,
        )
    }
    pub fn binding(
        &self,
        record: &crate::cli::BindingRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.binding_record",
            record,
            || ProjectRecordKey::Binding {
                id: record.id.clone(),
            },
            limits,
        )
    }
    pub fn binding_name(
        &self,
        record: &crate::storage::BindingNameIndexRecord,
        limits: CodecLimits,
    ) -> Result<FrozenEnvironmentRecord, CodecError> {
        self.freeze(
            "migra.binding_name",
            record,
            || ProjectRecordKey::BindingName {
                environment_id: record.environment_id.clone(),
                resource: record.resource.clone(),
            },
            limits,
        )
    }
}

#[cfg(test)]
mod tests;
