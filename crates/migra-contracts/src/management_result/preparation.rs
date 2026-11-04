use super::*;
use crate::{
    codec::CodecFailure,
    commands::{CodecError, CodecErrorCode, CodecLimits},
    environment_records::{EnvironmentRecordCodec, FrozenEnvironmentRecord},
    storage::{ManagementPreparation, ManagementPreparedDocument},
};
use migra_core::{ScalarSemantics, StandardScalars};

/// Validated frozen bytes, still requiring current native authority and a
/// confirmed first-selection journal before any publication or business CAS.
pub struct FrozenManagementPreparation {
    value: ManagementPreparation,
    result: FrozenManagementResult,
    documents: Vec<FrozenEnvironmentRecord>,
    completion: FrozenManagementCompletion,
}
impl FrozenManagementPreparation {
    pub fn value(&self) -> &ManagementPreparation {
        &self.value
    }
    pub fn result(&self) -> &FrozenManagementResult {
        &self.result
    }
    pub fn documents(&self) -> &[FrozenEnvironmentRecord] {
        &self.documents
    }
    pub fn completion(&self) -> &FrozenManagementCompletion {
        &self.completion
    }
}
impl<E: Fn(CodecFailure) -> CodecError> ManagementResultCodec<'_, E> {
    pub fn prepare(
        &self,
        result: &FrozenManagementResult,
        documents: &[FrozenEnvironmentRecord],
        expected: &ExpectedManagementResult<'_>,
        observed_at: &migra_core::Timestamp,
        limits: CodecLimits,
    ) -> Result<FrozenManagementPreparation, CodecError> {
        if documents.len() > 3 {
            return Err(self.registry.rejection(CodecErrorCode::ResourceLimit));
        }
        self.validate_original(result, expected)?;
        let value = ManagementPreparation {
            result: result.artifact().clone(),
            result_bytes: result.bytes().to_vec(),
            documents: documents
                .iter()
                .map(|record| ManagementPreparedDocument {
                    key: record.key().clone(),
                    schema: record.schema().clone(),
                    artifact: record.artifact().clone(),
                    bytes: record.bytes().to_vec(),
                })
                .collect(),
            completed_at: crate::foundation::Timestamp(observed_at.as_str().into()),
        };
        self.restore_preparation(&value, expected, limits)
    }
    pub fn restore_preparation(
        &self,
        value: &ManagementPreparation,
        expected: &ExpectedManagementResult<'_>,
        limits: CodecLimits,
    ) -> Result<FrozenManagementPreparation, CodecError> {
        let invalid = || self.registry.rejection(CodecErrorCode::InvalidValue);
        if value.documents.len() > 3 || value.result_bytes.len() > 1_048_576 {
            return Err(self.registry.rejection(CodecErrorCode::ResourceLimit));
        }
        let result = self.read(&value.result, &value.result_bytes, limits.clone())?;
        self.validate_original(&result, expected)?;
        if value.documents.len() != result.record().writes.len() {
            return Err(invalid());
        }
        let records = EnvironmentRecordCodec::new(self.registry);
        let mut documents = Vec::new();
        for (raw, write) in value.documents.iter().zip(&result.record().writes) {
            let document = records.restore(raw, limits.clone())?;
            let references = self.codec.artifact_references(
                document.artifact(),
                document.bytes(),
                limits.clone(),
            )?;
            if document.key() != &write.key.native()
                || document.schema() != &write.schema
                || document.artifact() != &write.payload
                || references != write.references
            {
                return Err(invalid());
            }
            documents.push(document);
        }
        let completed_at = StandardScalars
            .timestamp(value.completed_at.0.clone())
            .map_err(|_| invalid())?;
        let completion = self.completion(&result, expected, &completed_at)?;
        Ok(FrozenManagementPreparation {
            value: value.clone(),
            result,
            documents,
            completion,
        })
    }
}
