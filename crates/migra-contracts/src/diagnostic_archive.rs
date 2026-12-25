//! Bounded invocation-owned retention of already admitted diagnostic records.
//! This is an identity-preserving bridge, not a publisher or authority proof.
use crate::{self as w, codec::CodecFailure, commands::CodecErrorCode};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::{collections::BTreeMap, io::Write, sync::Mutex};

const TOKEN: &str = "migra.retained_diagnostic";
type Entry = (c::Diagnostic, w::CommandDiagnostic);
#[derive(Default)]
struct Records {
    entries: BTreeMap<String, Entry>,
    bytes: usize,
}
pub struct DiagnosticArchive {
    records: Mutex<Records>,
    max_records: usize,
    max_bytes: usize,
}
fn invalid() -> CodecFailure {
    CodecErrorCode::InvalidValue.into()
}
fn exhausted() -> CodecFailure {
    CodecErrorCode::ResourceLimit.into()
}
fn location(value: &w::Location) -> Result<c::Location, CodecFailure> {
    Ok(match value {
        w::Location::None => c::Location::None,
        w::Location::JsonPointer { pointer } => c::Location::JsonPointer {
            pointer: StandardScalars
                .pointer(pointer.clone())
                .map_err(|_| invalid())?,
        },
        w::Location::SourceSpan { span } => {
            let start_byte = crate::raw_core::unsigned(&span.start_byte)?;
            let end_byte = crate::raw_core::unsigned(&span.end_byte)?;
            let source = crate::raw_core::blob(&span.source)?;
            if end_byte < start_byte || end_byte > source.byte_length {
                return Err(invalid());
            }
            c::Location::SourceSpan {
                span: c::SourceSpan {
                    source,
                    start_byte,
                    end_byte,
                },
            }
        }
    })
}
fn project(value: &w::CommandDiagnostic, token: &str) -> Result<c::Diagnostic, CodecFailure> {
    let mut details = BTreeMap::new();
    for (key, value) in &value.redacted_details {
        if key == TOKEN {
            return Err(invalid());
        }
        details.insert(
            StandardScalars.name(key.clone()).map_err(|_| invalid())?,
            value.clone(),
        );
    }
    details.insert(
        StandardScalars.name(TOKEN.into()).expect("fixed name"),
        token.into(),
    );
    Ok(c::Diagnostic {
        code: StandardScalars
            .name(value.code.0.clone())
            .map_err(|_| invalid())?,
        severity: match value.severity {
            w::Severity::Error => c::Severity::Error,
            w::Severity::Warning => c::Severity::Warning,
            w::Severity::Info => c::Severity::Info,
        },
        message: value.message.clone(),
        path: location(&value.path)?,
        related: value
            .related
            .iter()
            .map(location)
            .collect::<Result<_, _>>()?,
        redacted_details: details,
    })
}
struct BoundedBytes {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for BoundedBytes {
    fn write(&mut self, value: &[u8]) -> std::io::Result<usize> {
        if value.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(std::io::ErrorKind::OutOfMemory.into());
        }
        self.bytes.extend_from_slice(value);
        Ok(value.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl DiagnosticArchive {
    pub fn new(max_records: usize, max_bytes: usize) -> Self {
        Self {
            records: Mutex::new(Records::default()),
            max_records,
            max_bytes,
        }
    }
    /// The caller supplies already-issued or strict artifact-admitted records.
    /// All provenance is retained unchanged, including its original invocation.
    /// Batch failure retains nothing; capacity never evicts a prior record.
    pub fn import(&self, issued: &[w::CommandDiagnostic]) -> Result<c::Diagnostics, CodecFailure> {
        if issued.len() > self.max_records {
            return Err(exhausted());
        }
        let mut staged = BTreeMap::new();
        let mut result = Vec::new();
        let mut staged_bytes = 0usize;
        for record in issued {
            let mut bounded = BoundedBytes {
                bytes: vec![],
                maximum: self.max_bytes.saturating_sub(staged_bytes),
            };
            serde_json::to_writer(&mut bounded, record).map_err(|_| exhausted())?;
            staged_bytes = staged_bytes
                .checked_add(bounded.bytes.len())
                .ok_or_else(exhausted)?;
            let value = crate::codec::parse_json(
                &bounded.bytes,
                &crate::commands::CodecLimits {
                    max_bytes: w::UInt64Decimal(self.max_bytes.to_string()),
                    max_depth: 64,
                    max_items: w::UInt64Decimal("65536".into()),
                },
            )
            .map_err(CodecFailure::from)?;
            let token =
                crate::codec::canonical_json("migra/retained-diagnostic/1/jcs-rfc8785-v1", &value)
                    .map_err(CodecFailure::from)?
                    .digest
                    .0;
            let core = project(record, &token)?;
            result.push(core.clone());
            staged.insert(token, (core, record.clone(), bounded.bytes.len()));
        }
        let mut records = self.records.lock().map_err(|_| invalid())?;
        let additions = staged
            .iter()
            .filter(|(key, _)| !records.entries.contains_key(*key));
        let mut count = records.entries.len();
        let mut bytes = records.bytes;
        for (_, (_, _, length)) in additions {
            count = count.checked_add(1).ok_or_else(exhausted)?;
            bytes = bytes.checked_add(*length).ok_or_else(exhausted)?;
            if count > self.max_records || bytes > self.max_bytes {
                return Err(exhausted());
            }
        }
        for (key, (core, wire, _)) in staged {
            if let Some((original_core, original_wire)) = records.entries.get(&key)
                && (original_core != &core || original_wire != &wire)
            {
                return Err(invalid());
            }
        }
        // Rebuild entries from the admitted batch only after all checks pass.
        for (core, wire) in result.iter().cloned().zip(issued.iter().cloned()) {
            let token = core
                .redacted_details
                .iter()
                .find(|(k, _)| k.as_str() == TOKEN)
                .expect("projected token")
                .1
                .clone();
            records.entries.entry(token).or_insert((core, wire));
        }
        records.bytes = bytes;
        Ok(result)
    }
    pub fn export(
        &self,
        values: &c::Diagnostics,
    ) -> Result<Vec<w::CommandDiagnostic>, crate::semantic_json::SemanticBridgeError> {
        use crate::semantic_json::SemanticBridgeError::Unrepresentable;
        let records = self.records.lock().map_err(|_| Unrepresentable)?;
        if values.len() > self.max_records {
            return Err(Unrepresentable);
        }
        values
            .iter()
            .map(|value| {
                let token = value
                    .redacted_details
                    .iter()
                    .find(|(k, _)| k.as_str() == TOKEN)
                    .map(|(_, v)| v)
                    .ok_or(Unrepresentable)?;
                let (core, wire) = records.entries.get(token).ok_or(Unrepresentable)?;
                if core != value {
                    return Err(Unrepresentable);
                }
                Ok(wire.clone())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(invocation: &str) -> w::CommandDiagnostic {
        let catalog = crate::diagnostics::DiagnosticCatalog::builtin().unwrap();
        catalog
            .codec_error(
                CodecErrorCode::DuplicateKey.into(),
                crate::diagnostics::CodecDiagnosticSubject::UserRequest,
                w::Phase::BeforeDispatch,
                catalog.input_facts(
                    w::OpaqueId(invocation.into()),
                    w::Program::Migra,
                    vec!["version".into()],
                ),
            )
            .unwrap()
            .diagnostics
            .remove(0)
    }
    #[test]
    fn identical_messages_keep_distinct_original_provenance_and_reject_forgery() {
        let archive = DiagnosticArchive::new(8, 65536);
        let a = record("first");
        let b = record("second");
        assert_eq!(a.message, b.message);
        let values = archive.import(&[a.clone(), b.clone()]).unwrap();
        assert_ne!(values[0], values[1]);
        assert_eq!(archive.export(&values).unwrap(), vec![a.clone(), b.clone()]);
        assert_eq!(
            archive
                .export(&archive.import(&[b.clone(), a.clone(), b.clone()]).unwrap())
                .unwrap(),
            vec![b.clone(), a, b]
        );
        let mut changed = values.clone();
        changed[0].message = "different".into();
        assert!(archive.export(&changed).is_err());
        changed[0] = values[0].clone();
        changed[0].redacted_details.clear();
        assert!(archive.export(&changed).is_err());
        assert!(DiagnosticArchive::new(8, 65536).export(&values).is_err());
    }
    /// Retained runs and requests keep the wording of the release that wrote
    /// them. Before 0.4.0 a conflict had no reason parameter.
    #[test]
    fn a_retained_record_with_the_wording_of_an_older_release_stays_readable() {
        let mut old = record("older-release");
        old.code = w::DiagnosticCode("migra.storage.transition_conflict".into());
        old.message = "The storage transition conflicts with current state.".into();
        old.parameters.clear();
        let archive = DiagnosticArchive::new(8, 65536);
        let values = archive.import(std::slice::from_ref(&old)).unwrap();
        assert_eq!(archive.export(&values).unwrap(), [old]);
    }
    #[test]
    fn exhaustion_invalid_locations_and_reserved_fields_do_not_retain_a_partial_batch() {
        let a = record("first");
        let b = record("second");
        let archive = DiagnosticArchive::new(1, 65536);
        assert_eq!(
            archive.import(&[a.clone(), b.clone()]).unwrap_err().code,
            CodecErrorCode::ResourceLimit
        );
        assert!(archive.import(std::slice::from_ref(&b)).is_ok());
        assert!(archive.import(std::slice::from_ref(&a)).is_err());
        let archive = DiagnosticArchive::new(2, 65536);
        let mut bad = b.clone();
        bad.redacted_details.insert(TOKEN.into(), "forged".into());
        assert!(archive.import(&[a.clone(), bad]).is_err());
        let mut bad = b.clone();
        bad.path = w::Location::JsonPointer {
            pointer: "invalid".into(),
        };
        assert!(archive.import(&[a.clone(), bad]).is_err());
        let projected = archive.import(&[a.clone(), b]).unwrap();
        assert_eq!(archive.export(&projected).unwrap().len(), 2);
        assert!(DiagnosticArchive::new(2, 1).import(&[a]).is_err());
    }
}
