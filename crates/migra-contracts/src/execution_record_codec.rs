//! Fixed private ledger record formats. Strict byte/schema admission restores
//! unchecked DTOs only; it cannot issue target authority or execution evidence.
use crate::{
    codec::{self, CodecFailure},
    commands::{CanonicalDocument, CodecErrorCode, CodecLimits},
    execution as e,
};
use serde::Serialize;
use std::{
    io::{self, Write},
    sync::OnceLock,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionRecordKind {
    Bootstrap,
    Admission,
    EffectTicket,
    DispatchReport,
    EffectObservation,
}
impl ExecutionRecordKind {
    fn index(self) -> usize {
        match self {
            Self::Bootstrap => 0,
            Self::Admission => 1,
            Self::EffectTicket => 2,
            Self::DispatchReport => 3,
            Self::EffectObservation => 4,
        }
    }
    fn root(self) -> &'static str {
        match self {
            Self::Bootstrap => "BootstrapRecord",
            Self::Admission => "AdmissionRecord",
            Self::EffectTicket => "EffectTicket",
            Self::DispatchReport => "DispatchReport",
            Self::EffectObservation => "EffectObservation",
        }
    }
    fn domain(self) -> &'static str {
        match self {
            Self::Bootstrap => "migra/ledger/bootstrap/1/jcs-rfc8785-v1",
            Self::Admission => "migra/ledger/admission/1/jcs-rfc8785-v1",
            Self::EffectTicket => "migra/ledger/effect_ticket/1/jcs-rfc8785-v1",
            Self::DispatchReport => "migra/ledger/dispatch_report/1/jcs-rfc8785-v1",
            Self::EffectObservation => "migra/ledger/effect_observation/1/jcs-rfc8785-v1",
        }
    }
}
pub enum ExecutionRecordDocument {
    Bootstrap(Box<e::BootstrapRecord>),
    Admission(Box<e::AdmissionRecord>),
    EffectTicket(Box<e::EffectTicket>),
    DispatchReport(Box<e::DispatchReport>),
    EffectObservation(Box<e::EffectObservation>),
}
impl ExecutionRecordDocument {
    pub fn kind(&self) -> ExecutionRecordKind {
        match self {
            Self::Bootstrap(_) => ExecutionRecordKind::Bootstrap,
            Self::Admission(_) => ExecutionRecordKind::Admission,
            Self::EffectTicket(_) => ExecutionRecordKind::EffectTicket,
            Self::DispatchReport(_) => ExecutionRecordKind::DispatchReport,
            Self::EffectObservation(_) => ExecutionRecordKind::EffectObservation,
        }
    }
}
static VALIDATORS: OnceLock<Result<[jsonschema::Validator; 5], CodecFailure>> = OnceLock::new();
fn validator(kind: ExecutionRecordKind) -> Result<&'static jsonschema::Validator, CodecFailure> {
    let validators = VALIDATORS
        .get_or_init(|| {
            let source = serde_json::from_str(include_str!("../schemas/execution-v1.schema.json"))
                .map_err(|_| CodecFailure::from(CodecErrorCode::UnresolvedSchema))?;
            let make = |kind: ExecutionRecordKind| -> Result<jsonschema::Validator, CodecFailure> {
                let schema = codec::schema_slice(&source, kind.root())?;
                Ok(codec::offline_validator(&schema)?)
            };
            Ok([
                make(ExecutionRecordKind::Bootstrap)?,
                make(ExecutionRecordKind::Admission)?,
                make(ExecutionRecordKind::EffectTicket)?,
                make(ExecutionRecordKind::DispatchReport)?,
                make(ExecutionRecordKind::EffectObservation)?,
            ])
        })
        .as_ref()
        .map_err(Clone::clone)?;
    Ok(&validators[kind.index()])
}
fn limits(mut limits: CodecLimits) -> Result<(CodecLimits, usize), CodecFailure> {
    let raw = &limits.max_bytes.0;
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || raw.len() > 20
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(CodecErrorCode::InvalidValue.into());
    }
    let bytes = raw
        .parse::<u64>()
        .map_err(|_| CodecFailure::from(CodecErrorCode::InvalidValue))?
        .min(1024 * 1024) as usize;
    limits.max_bytes.0 = bytes.to_string();
    Ok((limits, bytes))
}
fn admitted(
    kind: ExecutionRecordKind,
    bytes: &[u8],
    limits: &CodecLimits,
) -> Result<(serde_json::Value, CanonicalDocument), CodecFailure> {
    let value = codec::parse_json(bytes, limits)?;
    if !validator(kind)?.is_valid(&value) {
        return Err(CodecErrorCode::InvalidValue.into());
    }
    let canonical = codec::canonical_json(kind.domain(), &value)?;
    Ok((value, canonical))
}
pub fn decode(
    kind: ExecutionRecordKind,
    bytes: &[u8],
    constraints: CodecLimits,
) -> Result<ExecutionRecordDocument, CodecFailure> {
    let (limits, _) = limits(constraints)?;
    let (value, canonical) = admitted(kind, bytes, &limits)?;
    if canonical.bytes != bytes {
        return Err(CodecErrorCode::NoncanonicalValue.into());
    }
    let invalid = |_| CodecFailure::from(CodecErrorCode::InvalidType);
    Ok(match kind {
        ExecutionRecordKind::Bootstrap => ExecutionRecordDocument::Bootstrap(Box::new(
            serde_json::from_value(value).map_err(invalid)?,
        )),
        ExecutionRecordKind::Admission => ExecutionRecordDocument::Admission(Box::new(
            serde_json::from_value(value).map_err(invalid)?,
        )),
        ExecutionRecordKind::EffectTicket => ExecutionRecordDocument::EffectTicket(Box::new(
            serde_json::from_value(value).map_err(invalid)?,
        )),
        ExecutionRecordKind::DispatchReport => ExecutionRecordDocument::DispatchReport(Box::new(
            serde_json::from_value(value).map_err(invalid)?,
        )),
        ExecutionRecordKind::EffectObservation => ExecutionRecordDocument::EffectObservation(
            Box::new(serde_json::from_value(value).map_err(invalid)?),
        ),
    })
}
struct BoundedWriter {
    bytes: Vec<u8>,
    max: usize,
    exhausted: bool,
}
impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.max.saturating_sub(self.bytes.len()) {
            self.exhausted = true;
            return Err(io::ErrorKind::Other.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn serialize<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>, CodecFailure> {
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        max,
        exhausted: false,
    };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(if writer.exhausted {
            CodecErrorCode::ResourceLimit
        } else {
            CodecErrorCode::InvalidType
        }
        .into());
    }
    Ok(writer.bytes)
}
pub fn encode(
    document: &ExecutionRecordDocument,
    constraints: CodecLimits,
) -> Result<CanonicalDocument, CodecFailure> {
    let (limits, max) = limits(constraints)?;
    let bytes = match document {
        ExecutionRecordDocument::Bootstrap(value) => serialize(value, max)?,
        ExecutionRecordDocument::Admission(value) => serialize(value, max)?,
        ExecutionRecordDocument::EffectTicket(value) => serialize(value, max)?,
        ExecutionRecordDocument::DispatchReport(value) => serialize(value, max)?,
        ExecutionRecordDocument::EffectObservation(value) => serialize(value, max)?,
    };
    let (_, canonical) = admitted(document.kind(), &bytes, &limits)?;
    if canonical.bytes.len() > max {
        return Err(CodecErrorCode::ResourceLimit.into());
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn limits() -> CodecLimits {
        CodecLimits {
            max_bytes: crate::UInt64Decimal("1048576".into()),
            max_depth: 64,
            max_items: crate::UInt64Decimal("10000".into()),
        }
    }
    fn document() -> ExecutionRecordDocument {
        ExecutionRecordDocument::Admission(Box::new(
            crate::raw_core::execution_records::tests::admission(),
        ))
    }
    #[test]
    fn canonical_fixed_records_admit_only_the_explicit_selected_kind() {
        let document = document();
        let canonical = encode(&document, limits()).unwrap();
        let decoded = decode(ExecutionRecordKind::Admission, &canonical.bytes, limits()).unwrap();
        assert_eq!(encode(&decoded, limits()).unwrap().bytes, canonical.bytes);
        assert!(decode(ExecutionRecordKind::Bootstrap, &canonical.bytes, limits()).is_err());
        let mut spaced = canonical.bytes;
        spaced.push(b' ');
        assert_eq!(
            decode(ExecutionRecordKind::Admission, &spaced, limits())
                .err()
                .unwrap()
                .code,
            CodecErrorCode::NoncanonicalValue
        );
    }
    #[test]
    fn duplicate_keys_unknown_fields_and_missing_schema_fields_are_rejected() {
        assert_eq!(
            decode(
                ExecutionRecordKind::Admission,
                br#"{"run_id":"a","run_id":"b"}"#,
                limits()
            )
            .err()
            .unwrap()
            .code,
            CodecErrorCode::DuplicateKey
        );
        let encoded = encode(&document(), limits()).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&encoded.bytes).unwrap();
        value["unexpected"] = serde_json::json!(true);
        let bytes = codec::canonical_json("fixture", &value).unwrap().bytes;
        assert_eq!(
            decode(ExecutionRecordKind::Admission, &bytes, limits())
                .err()
                .unwrap()
                .code,
            CodecErrorCode::InvalidValue
        );
        value.as_object_mut().unwrap().remove("unexpected");
        value.as_object_mut().unwrap().remove("receipt");
        let bytes = codec::canonical_json("fixture", &value).unwrap().bytes;
        assert_eq!(
            decode(ExecutionRecordKind::Admission, &bytes, limits())
                .err()
                .unwrap()
                .code,
            CodecErrorCode::InvalidValue
        );
    }
    #[test]
    fn encoding_is_bounded_before_json_value_or_canonical_allocation() {
        let mut small = limits();
        small.max_bytes.0 = "8".into();
        assert_eq!(
            encode(&document(), small).err().unwrap().code,
            CodecErrorCode::ResourceLimit
        );
        let mut invalid = limits();
        invalid.max_bytes.0 = "01".into();
        assert_eq!(
            encode(&document(), invalid).err().unwrap().code,
            CodecErrorCode::InvalidValue
        );
        let mut writer = BoundedWriter {
            bytes: vec![],
            max: 3,
            exhausted: false,
        };
        writer.write_all(b"abc").unwrap();
        assert!(writer.write_all(b"d").is_err());
        assert_eq!(writer.bytes, b"abc");
    }
    #[test]
    fn report_schema_rejects_false_stage_or_continuation_claims_before_restoration() {
        let mut report = crate::raw_core::execution_reports::tests::unknown_report();
        let canonical = encode(
            &ExecutionRecordDocument::DispatchReport(Box::new(report.clone())),
            limits(),
        )
        .unwrap();
        assert!(
            decode(
                ExecutionRecordKind::DispatchReport,
                &canonical.bytes,
                limits()
            )
            .is_ok()
        );
        report.effect = e::EffectOutcome::Committed {
            receipt: crate::raw_core::execution_records::tests::admission().receipt,
        };
        assert_eq!(
            encode(
                &ExecutionRecordDocument::DispatchReport(Box::new(report.clone())),
                limits()
            )
            .err()
            .unwrap()
            .code,
            CodecErrorCode::InvalidValue
        );
        report.stage = e::DispatchStage::Dispatched;
        report.output = e::OutputState::Unavailable {
            diagnostics: report.diagnostics.clone(),
        };
        report.continuation = e::Continuation::ExplicitResume;
        assert_eq!(
            encode(
                &ExecutionRecordDocument::DispatchReport(Box::new(report.clone())),
                limits()
            )
            .err()
            .unwrap()
            .code,
            CodecErrorCode::InvalidValue
        );
        report.continuation = e::Continuation::RecoverOutput;
        assert!(
            encode(
                &ExecutionRecordDocument::DispatchReport(Box::new(report)),
                limits()
            )
            .is_ok()
        );
    }
}
