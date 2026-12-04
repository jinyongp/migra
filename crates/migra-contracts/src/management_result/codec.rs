use super::*;
use crate::{
    UInt64Decimal,
    codec::{self, CodecFailure},
    commands::{
        ArtifactDocument, CodecError, CodecErrorCode, CodecLimits, ContractCodec, ContractId,
        DecodeRequest,
    },
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
};
use serde::Serialize;
use std::io::Write;

pub struct FrozenManagementResult {
    pub(super) record: ManagementResultRecord,
    pub(super) reference: ArtifactRef,
    pub(super) schema: SchemaRef,
    pub(super) bytes: Vec<u8>,
    pub(super) limits: CodecLimits,
    pub(super) meaning_domain: migra_core::Name,
}
impl FrozenManagementResult {
    pub fn record(&self) -> &ManagementResultRecord {
        &self.record
    }
    pub fn artifact(&self) -> &ArtifactRef {
        &self.reference
    }
    pub fn schema(&self) -> &SchemaRef {
        &self.schema
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub struct ManagementResultCodec<'a, E> {
    pub(super) registry: &'a BuiltinRegistry<E>,
    pub(super) codec: ProtocolCodec<'a, E>,
    pub(super) meaning_domain: migra_core::Name,
}
impl<'a, E: Fn(CodecFailure) -> CodecError> ManagementResultCodec<'a, E> {
    /// The trusted original request-reader profile selects the meaning domain;
    /// neither a template nor an expected digest may select or retag it.
    pub fn new(
        registry: &'a BuiltinRegistry<E>,
        meaning_domain: migra_core::Name,
    ) -> Result<Self, CodecFailure> {
        if meaning_domain.as_str().len() > 4096 {
            return Err(CodecErrorCode::ResourceLimit.into());
        }
        Ok(Self {
            registry,
            codec: ProtocolCodec::new(registry),
            meaning_domain,
        })
    }
    pub fn registry(&self) -> &'a BuiltinRegistry<E> {
        self.registry
    }
    pub(super) fn document<T: Serialize>(
        &self,
        kind: &str,
        value: &T,
        limits: CodecLimits,
    ) -> Result<(ArtifactRef, SchemaRef, Vec<u8>), CodecError> {
        let invalid = |code| self.registry.rejection(code);
        let maximum = limits
            .max_bytes
            .0
            .parse::<usize>()
            .ok()
            .filter(|value| (1..=1_048_576).contains(value))
            .ok_or_else(|| invalid(CodecErrorCode::ResourceLimit))?;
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
            .map_err(|_| invalid(CodecErrorCode::ResourceLimit))?;
        self.admit_bytes(kind, &output.bytes, limits)
            .map(|(_, reference, schema, bytes)| (reference, schema, bytes))
    }
    fn admit_bytes(
        &self,
        kind: &str,
        bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<(ArtifactDocument, ArtifactRef, SchemaRef, Vec<u8>), CodecError> {
        if !matches!(limits.max_bytes.0.parse::<u64>(), Ok(1..=1_048_576))
            || !matches!(limits.max_items.0.parse::<u64>(), Ok(1..=65_536))
            || !(1..=64).contains(&limits.max_depth)
        {
            return Err(self.registry.rejection(CodecErrorCode::ResourceLimit));
        }
        let parsed = codec::parse_json(bytes, &limits).map_err(|cause| {
            self.registry.rejection_detail(CodecFailure {
                code: cause.code,
                field: None,
                schema: None,
                line: cause.line,
                column: cause.column,
            })
        })?;
        let suffix = kind
            .strip_prefix("migra.")
            .ok_or_else(|| self.registry.rejection(CodecErrorCode::UnsupportedContract))?;
        let canonical = codec::canonical_json(&format!("migra/{suffix}/1/jcs-rfc8785-v1"), &parsed)
            .map_err(|cause| self.registry.rejection(cause.code))?;
        let contract = ContractId {
            kind: kind.into(),
            revision: 1,
        };
        let admitted = self.codec.decode_artifact(DecodeRequest {
            contract: contract.clone(),
            bytes: &canonical.bytes,
            limits,
        })?;
        if admitted.canonical_digest != canonical.digest
            || &admitted.contract
                != self
                    .registry
                    .contract(&contract)
                    .map_err(|cause| self.registry.rejection(cause.code))?
        {
            return Err(self.registry.rejection(CodecErrorCode::InvalidValue));
        }
        let reference = ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        };
        Ok((
            admitted.value,
            reference,
            admitted.contract,
            canonical.bytes,
        ))
    }
    pub fn freeze(
        &self,
        record: &ManagementResultRecord,
        limits: CodecLimits,
    ) -> Result<FrozenManagementResult, CodecError> {
        let (reference, _, bytes) =
            self.document("migra.management_result", record, limits.clone())?;
        self.read(&reference, &bytes, limits)
    }
    pub fn read(
        &self,
        expected: &ArtifactRef,
        bytes: &[u8],
        limits: CodecLimits,
    ) -> Result<FrozenManagementResult, CodecError> {
        if expected.kind != "migra.management_result" || expected.format_revision != 1 {
            return Err(self.registry.rejection(CodecErrorCode::UnsupportedContract));
        }
        let (document, reference, schema, canonical) =
            self.admit_bytes("migra.management_result", bytes, limits.clone())?;
        if &reference != expected || bytes != canonical {
            return Err(self.registry.rejection(CodecErrorCode::NoncanonicalValue));
        }
        let ArtifactDocument::ManagementResult(record) = document else {
            return Err(self.registry.rejection(CodecErrorCode::InvalidType));
        };
        super::binding::validate_structure(&record)
            .map_err(|cause| self.registry.rejection_detail(cause))?;
        for write in &record.writes {
            let kind = match write.key {
                ManagementRecordKey::Environment { .. } => "migra.environment_record",
                ManagementRecordKey::EnvironmentName { .. } => "migra.environment_name",
                ManagementRecordKey::Context { .. } => "migra.context_record",
                ManagementRecordKey::ContextForWorktree { .. } => "migra.worktree_context",
                ManagementRecordKey::Target { .. } => "migra.target_record",
                ManagementRecordKey::TargetName { .. } => "migra.target_name",
                ManagementRecordKey::Draft { .. } => "migra.draft",
                ManagementRecordKey::Binding { .. } => "migra.binding_record",
                ManagementRecordKey::BindingName { .. } => "migra.binding_name",
            };
            let contract = ContractId {
                kind: kind.into(),
                revision: 1,
            };
            if write.payload.kind != kind
                || write.payload.format_revision != 1
                || &write.schema
                    != self
                        .registry
                        .contract(&contract)
                        .map_err(|cause| self.registry.rejection(cause.code))?
            {
                return Err(self.registry.rejection(CodecErrorCode::InvalidValue));
            }
        }
        Ok(FrozenManagementResult {
            record: *record,
            reference,
            schema,
            bytes: canonical,
            limits,
            meaning_domain: self.meaning_domain.clone(),
        })
    }
}
