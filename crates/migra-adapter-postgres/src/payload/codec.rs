use super::*;
use migra_app::execution::{
    CompletionRequirement, OperationKey, RuntimeProfileRef, ScalarSemantics, SchemaRef,
    StandardScalars, TransactionRequirement, ValidatedOperation,
};
use migra_contracts::{
    codec::{self, CodecFailure},
    commands::{CodecErrorCode, CodecLimits},
    raw_core,
};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadClass {
    Transactional,
    Concurrent,
}
impl PayloadClass {
    fn index(self) -> usize {
        match self {
            Self::Transactional => 0,
            Self::Concurrent => 1,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::Concurrent => "concurrent",
        }
    }
    fn root(self) -> &'static str {
        match self {
            Self::Transactional => "TransactionalPayload",
            Self::Concurrent => "ConcurrentPayload",
        }
    }
    pub fn key(self) -> OperationKey {
        OperationKey {
            namespace: StandardScalars
                .name("postgresql.schema".into())
                .expect("fixed name"),
            name: StandardScalars
                .name(self.name().into())
                .expect("fixed name"),
            semantic_revision: StandardScalars.positive_int(1).expect("positive"),
        }
    }
    pub fn schema(self) -> Result<SchemaRef, CodecFailure> {
        Ok(metadata(self)?.schema.clone())
    }
    /// The schema document that `schema` names, for a lock that pins it.
    pub fn document(self) -> Result<&'static serde_json::Value, CodecFailure> {
        Ok(&metadata(self)?.document)
    }
}
#[derive(Debug)]
pub enum PayloadCause {
    Codec(CodecFailure),
    Sql(sql::SqlBuildFailure),
}
impl From<CodecFailure> for PayloadCause {
    fn from(value: CodecFailure) -> Self {
        Self::Codec(value)
    }
}
impl From<sql::SqlBuildFailure> for PayloadCause {
    fn from(value: sql::SqlBuildFailure) -> Self {
        Self::Sql(value)
    }
}
struct Metadata {
    schema: SchemaRef,
    document: serde_json::Value,
    validator: jsonschema::Validator,
}
static METADATA: OnceLock<Result<[Metadata; 2], CodecFailure>> = OnceLock::new();
fn metadata(class: PayloadClass) -> Result<&'static Metadata, CodecFailure> {
    let metadata = METADATA
        .get_or_init(|| {
            let source =
                serde_json::from_str(include_str!("../../schemas/payloads-v1.schema.json"))
                    .map_err(|_| CodecFailure::from(CodecErrorCode::UnresolvedSchema))?;
            let make = |class: PayloadClass| -> Result<Metadata, CodecFailure> {
                let value = codec::schema_slice(&source, class.root())?;
                let canonical = codec::canonical_json("migra/schema/1/jcs-rfc8785-v1", &value)?;
                let schema = SchemaRef {
                    id: StandardScalars
                        .name(format!("postgresql.schema.{}.payload", class.name()))
                        .expect("fixed name"),
                    revision: StandardScalars.positive_int(1).expect("positive"),
                    digest: raw_core::digest(&canonical.digest, "migra/schema/1/jcs-rfc8785-v1")?,
                };
                Ok(Metadata {
                    schema,
                    validator: codec::offline_validator(&value)?,
                    document: value,
                })
            };
            Ok([
                make(PayloadClass::Transactional)?,
                make(PayloadClass::Concurrent)?,
            ])
        })
        .as_ref()
        .map_err(Clone::clone)?;
    Ok(&metadata[class.index()])
}
/// Fixed-byte decoding/lowering only. Authentic template/input binding resolution,
/// target permission, live eligibility and receipt ownership are separate gates.
pub struct PayloadCodec;
impl PayloadCodec {
    pub fn decode(
        &self,
        class: PayloadClass,
        bytes: &[u8],
        mut limits: CodecLimits,
        sql_limits: sql::SqlBuildLimits,
    ) -> Result<sql::GeneratedStatement, PayloadCause> {
        // Validate caller limit syntax before applying this profile's hard caps.
        codec::parse_json(b"null", &limits).map_err(CodecFailure::from)?;
        limits.max_bytes.0 = limits
            .max_bytes
            .0
            .parse::<u64>()
            .expect("checked decimal")
            .min(1024 * 1024)
            .to_string();
        limits.max_items.0 = limits
            .max_items
            .0
            .parse::<u64>()
            .expect("checked decimal")
            .min(65536)
            .to_string();
        limits.max_depth = limits.max_depth.min(64);
        let value = codec::parse_json(bytes, &limits).map_err(CodecFailure::from)?;
        if !metadata(class)?.validator.is_valid(&value) {
            return Err(CodecFailure::from(CodecErrorCode::InvalidValue).into());
        }
        let malformed = |_| CodecFailure::from(CodecErrorCode::InvalidType);
        let command = match class {
            PayloadClass::Transactional => {
                lower::transactional(serde_json::from_value(value).map_err(malformed)?)?
            }
            PayloadClass::Concurrent => {
                lower::concurrent(serde_json::from_value(value).map_err(malformed)?)?
            }
        };
        let statement = sql::generate(command, sql_limits)?;
        if statement.requires_autocommit() != (class == PayloadClass::Concurrent) {
            return Err(CodecFailure::from(CodecErrorCode::InvalidValue).into());
        }
        Ok(statement)
    }
    /// A public view cannot substitute for the sealed validated operation.
    /// ```compile_fail
    /// fn forged(codec: &migra_adapter_postgres::payload::PayloadCodec,
    ///     view: &migra_app::execution::ValidatedOperationView<'_>,
    ///     profile: &migra_app::execution::RuntimeProfileRef,
    ///     limits: migra_contracts::commands::CodecLimits,
    ///     sql_limits: migra_adapter_postgres::sql::SqlBuildLimits) {
    ///     let _ = codec.decode_operation(view, profile, b"{}", limits, sql_limits);
    /// }
    /// ```
    pub fn decode_operation(
        &self,
        operation: &ValidatedOperation,
        expected_profile: &RuntimeProfileRef,
        bytes: &[u8],
        limits: CodecLimits,
        sql_limits: sql::SqlBuildLimits,
    ) -> Result<sql::GeneratedStatement, PayloadCause> {
        let operation = operation.view();
        let raw = operation.operation;
        let class = match raw.r#type.as_str() {
            "postgresql.schema.transactional" => PayloadClass::Transactional,
            "postgresql.schema.concurrent" => PayloadClass::Concurrent,
            _ => return Err(CodecFailure::from(CodecErrorCode::UnsupportedContract).into()),
        };
        if operation.profile != expected_profile
            || operation.descriptor != &expected_profile.descriptor
            || raw.version.get() != 1
            || raw.payload.schema != class.schema()?
            || raw.output.is_some()
            || raw.completion != CompletionRequirement::EffectReceipt
            || raw.transaction
                != match class {
                    PayloadClass::Transactional => TransactionRequirement::Required,
                    PayloadClass::Concurrent => TransactionRequirement::Forbidden,
                }
        {
            return Err(CodecFailure::from(CodecErrorCode::InvalidValue).into());
        }
        self.decode(class, bytes, limits, sql_limits)
    }
}
