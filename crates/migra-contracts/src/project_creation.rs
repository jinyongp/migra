//! Exact schema/canonical bytes for catalog descriptors and creation receipts.
//! Frozen metadata is not native creation, publication, retention or authority.
use crate::{
    ArtifactRef, SchemaRef,
    codec::{self, CodecFailure},
    commands::{ArtifactDocument, CodecError, CodecErrorCode, CodecLimits, ContractId},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    storage::*,
};
use serde::Serialize;
use std::io::Write;

pub struct FrozenProjectCreation(Box<ProjectCreationData>);

struct ProjectCreationData {
    schema: SchemaRef,
    artifact: ArtifactRef,
    bytes: Vec<u8>,
    document: ArtifactDocument,
}
impl FrozenProjectCreation {
    pub fn schema(&self) -> &SchemaRef {
        &self.0.schema
    }
    pub fn artifact(&self) -> &ArtifactRef {
        &self.0.artifact
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0.bytes
    }
    pub fn document(&self) -> &ArtifactDocument {
        &self.0.document
    }
}
pub struct ProjectCreationCodec<'a, E> {
    registry: &'a BuiltinRegistry<E>,
    codec: ProtocolCodec<'a, E>,
}
impl<'a, E: Fn(CodecFailure) -> CodecError> ProjectCreationCodec<'a, E> {
    pub fn new(registry: &'a BuiltinRegistry<E>) -> Self {
        Self {
            registry,
            codec: ProtocolCodec::new(registry),
        }
    }
    fn invalid(&self, code: CodecErrorCode) -> CodecError {
        self.registry.rejection(code)
    }
    fn freeze<T: Serialize>(
        &self,
        kind: &str,
        value: &T,
        limits: CodecLimits,
    ) -> Result<FrozenProjectCreation, CodecError> {
        let max = limits
            .max_bytes
            .0
            .parse::<usize>()
            .ok()
            .filter(|max| (1..=1_048_576).contains(max))
            .ok_or_else(|| self.invalid(CodecErrorCode::ResourceLimit))?;
        let items = limits
            .max_items
            .0
            .parse::<usize>()
            .ok()
            .filter(|value| (1..=65_536).contains(value))
            .ok_or_else(|| self.invalid(CodecErrorCode::ResourceLimit))?;
        if !(1..=64).contains(&limits.max_depth) || items == 0 {
            return Err(self.invalid(CodecErrorCode::ResourceLimit));
        }
        struct Sink {
            bytes: Vec<u8>,
            max: usize,
        }
        impl Write for Sink {
            fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
                if part.len() > self.max.saturating_sub(self.bytes.len()) {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                }
                self.bytes.extend_from_slice(part);
                Ok(part.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Sink { bytes: vec![], max };
        serde_json::to_writer(&mut sink, value)
            .map_err(|_| self.invalid(CodecErrorCode::ResourceLimit))?;
        let value = codec::parse_json(&sink.bytes, &limits).map_err(|cause| {
            self.registry.rejection_detail(CodecFailure {
                code: cause.code,
                line: cause.line,
                column: cause.column,
                field: None,
                schema: None,
            })
        })?;
        let canonical = codec::canonical_json(
            &format!(
                "migra/{}/1/jcs-rfc8785-v1",
                kind.strip_prefix("migra.").expect("fixed kind")
            ),
            &value,
        )
        .map_err(|cause| self.invalid(cause.code))?;
        if canonical.bytes.len() > max {
            return Err(self.invalid(CodecErrorCode::ResourceLimit));
        }
        let artifact = ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: crate::UInt64Decimal(canonical.bytes.len().to_string()),
        };
        let decoded = self
            .codec
            .verify_artifact(&artifact, &canonical.bytes, limits)?;
        if decoded.contract
            != *self
                .registry
                .contract(&ContractId {
                    kind: kind.into(),
                    revision: 1,
                })
                .map_err(|cause| self.invalid(cause.code))?
        {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        Ok(FrozenProjectCreation(Box::new(ProjectCreationData {
            schema: decoded.contract,
            artifact,
            bytes: canonical.bytes,
            document: decoded.value,
        })))
    }
    pub fn catalog(
        &self,
        value: &ProjectCatalogDescriptor,
        limits: CodecLimits,
    ) -> Result<FrozenProjectCreation, CodecError> {
        let frozen = self.freeze("migra.project_catalog", value, limits)?;
        let ArtifactDocument::ProjectCatalog(value) = frozen.document() else {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        };
        for id in [
            &value.project_id,
            &value.host_id,
            &value.creation_operation_id,
        ] {
            if id.0.len() > 4096 {
                return Err(self.invalid(CodecErrorCode::InvalidValue));
            }
        }
        crate::raw_core::identity::<migra_core::identity::Project>(&value.project_id)
            .map_err(|cause| self.invalid(cause.code))?;
        crate::raw_core::identity::<migra_core::identity::Host>(&value.host_id)
            .map_err(|cause| self.invalid(cause.code))?;
        crate::raw_core::identity::<migra_core::identity::Operation>(&value.creation_operation_id)
            .map_err(|cause| self.invalid(cause.code))?;
        if value.creation_revision.0.len() > 4096
            || crate::raw_core::revision(&value.creation_revision).is_err()
        {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        for required in
            std::iter::once(&value.profile.reader_schema).chain(value.profile.writer_schema.iter())
        {
            if !value.schemas.roots.contains(required)
                || !value.schemas.documents.iter().any(|document| {
                    document.artifact.kind == "migra.schema"
                        && document.artifact.format_revision == 1
                        && document.artifact.digest == required.digest
                })
            {
                return Err(self.invalid(CodecErrorCode::InvalidValue));
            }
        }
        Ok(frozen)
    }
    pub fn receipt(
        &self,
        value: &ProjectCreationReceipt,
        limits: CodecLimits,
    ) -> Result<FrozenProjectCreation, CodecError> {
        let frozen = self.freeze("migra.project_creation", value, limits)?;
        let ArtifactDocument::ProjectCreation(value) = frozen.document() else {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        };
        if value.catalog.kind != "migra.project_catalog"
            || value.catalog.format_revision != 1
            || value.lock.kind != "migra.lock"
            || value.lock.format_revision != 1
            || (value.execution_eligible && !value.missing_pins.is_empty())
            || value.files.is_empty()
            || value.files.len() > 32
        {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        let mut files = Vec::new();
        for file in &value.files {
            if file.source_revision.0.len() > 4096
                || crate::raw_core::revision(&file.source_revision).is_err()
            {
                return Err(self.invalid(CodecErrorCode::InvalidValue));
            }
            files.push(SourceFileWrite {
                path: file.path.clone(),
                content: file.blob.clone(),
                expected: ExpectedRevision::Absent {},
            });
        }
        let meaning = crate::initialization_journal::files_meaning(
            &value.reservation,
            &value.reservation_revision,
            &files,
        )
        .map_err(|cause| self.invalid(cause.code))?;
        if meaning.digest != value.bound_meaning_digest {
            return Err(self.invalid(CodecErrorCode::InvalidValue));
        }
        Ok(frozen)
    }
}

#[cfg(test)]
mod tests;
