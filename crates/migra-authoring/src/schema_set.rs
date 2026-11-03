//! Verified, closed schema resources shared by full-document attestations and
//! value checks. Fragment checks return no full-document attestation.
use crate::{
    AuthoringBoundaryFailure as Failure, SchemaValidationBytes,
    schema::{self, SchemaFailure},
};
use migra_contracts::{self as w, commands::CodecLimits};
use migra_core as c;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

pub(crate) struct PreparedSchemas {
    closure: c::SchemaClosure,
    documents: Vec<(c::ArtifactRef, Value)>,
    bases: Vec<String>,
    registry: jsonschema::Registry<'static>,
    resource_ids: BTreeSet<String>,
    validators: Mutex<BTreeMap<(c::Digest, String, u64), Arc<jsonschema::Validator>>>,
}
impl PreparedSchemas {
    pub(crate) fn new(
        closure: &c::SchemaClosure,
        supplied: &[SchemaValidationBytes],
        budget: &c::ResourceBudget,
        remaining_nodes: &mut u64,
    ) -> Result<Self, SchemaFailure> {
        let max_bytes = schema::limit(budget, "schema.bytes").min(16 * 1024 * 1024);
        let max_docs = schema::limit(budget, "schema.documents").min(256);
        let max_depth = schema::limit(budget, "schema.depth").min(64) as u32;
        *remaining_nodes =
            (*remaining_nodes).min(schema::limit(budget, "schema.nodes").min(65_536));
        if supplied.len() as u64 > max_docs
            || closure.roots.len() > 256
            || closure.documents.len() > 256
            || max_depth == 0
        {
            return Err(schema::fail(Failure::BudgetExceeded));
        }
        if closure
            .supported_vocabularies
            .iter()
            .any(|uri| !schema::VOCABULARIES.contains(&uri.as_str()))
        {
            return Err(schema::fail(Failure::UnsupportedVocabulary));
        }
        let expected = closure
            .documents
            .iter()
            .map(|entry| entry.artifact.clone())
            .collect::<BTreeSet<_>>();
        let given = supplied
            .iter()
            .map(|entry| entry.reference.clone())
            .collect::<BTreeSet<_>>();
        if expected != given || given.len() != supplied.len() {
            return Err(schema::fail(Failure::SchemaClosureEscape));
        }
        let total = supplied
            .iter()
            .try_fold(0u64, |sum, doc| sum.checked_add(doc.bytes.len() as u64))
            .ok_or_else(|| schema::fail(Failure::BudgetExceeded))?;
        if total > max_bytes {
            return Err(schema::fail(Failure::BudgetExceeded));
        }
        let mut documents = vec![];
        for document in supplied {
            if document.reference.kind.as_str() != "migra.schema"
                || document.reference.format_revision.get() != 1
                || document.reference.digest.domain().as_str() != schema::SCHEMA_DOMAIN
            {
                return Err(schema::fail(Failure::UnsupportedReader));
            }
            let value = schema::exact(
                &document.reference,
                &document.bytes,
                CodecLimits {
                    max_bytes: w::UInt64Decimal(max_bytes.to_string()),
                    max_depth,
                    max_items: w::UInt64Decimal(remaining_nodes.to_string()),
                },
            )?;
            *remaining_nodes = remaining_nodes
                .checked_sub(schema::count(&value))
                .ok_or_else(|| schema::fail(Failure::BudgetExceeded))?;
            if !jsonschema::draft202012::meta::is_valid(&value) {
                return Err(schema::fail(Failure::TypeMismatch));
            }
            documents.push((document.reference.clone(), value));
        }
        for root in &closure.roots {
            if root.digest.domain().as_str() != schema::SCHEMA_DOMAIN
                || !documents
                    .iter()
                    .any(|(reference, _)| reference.digest == root.digest)
            {
                return Err(schema::fail(Failure::MissingPinnedBytes));
            }
        }
        let bases = documents
            .iter()
            .map(|(reference, _)| {
                format!(
                    "https://migra.invalid/fixed-schema/{}",
                    reference
                        .digest
                        .bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                )
            })
            .collect::<Vec<_>>();
        let mut ids = bases
            .iter()
            .enumerate()
            .map(|(index, base)| (base.clone(), (index, String::new())))
            .collect::<BTreeMap<_, _>>();
        let mut registry: jsonschema::RegistryBuilder<'static> =
            jsonschema::Registry::new().draft(jsonschema::Draft::Draft202012);
        for (index, (_, value)) in documents.iter().enumerate() {
            schema::schema_nodes(
                value,
                &bases[index],
                index,
                "",
                &mut ids,
                &closure.supported_vocabularies,
            )?;
            registry = registry
                .add(&bases[index], value.clone())
                .map_err(|_| schema::fail(Failure::SchemaClosureEscape))?;
        }
        let registry = registry
            .prepare()
            .map_err(|_| schema::fail(Failure::SchemaClosureEscape))?;
        let resource_ids = ids.into_keys().collect();
        Ok(Self {
            closure: closure.clone(),
            documents,
            bases,
            registry,
            resource_ids,
            validators: Mutex::new(BTreeMap::new()),
        })
    }
    pub(crate) fn references(&self) -> Vec<c::ArtifactRef> {
        self.documents
            .iter()
            .map(|(reference, _)| reference.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    pub(crate) fn closure(&self) -> &c::SchemaClosure {
        &self.closure
    }
    pub(crate) fn check_type(&self, expected: &c::TypeRef) -> Result<(), SchemaFailure> {
        if !self.closure.roots.contains(&expected.schema) {
            return Err(schema::fail(Failure::SchemaClosureEscape));
        }
        let value = self
            .documents
            .iter()
            .find(|(reference, _)| reference.digest == expected.schema.digest)
            .and_then(|(_, value)| value.pointer(expected.pointer.as_str()))
            .ok_or_else(|| schema::fail(Failure::SchemaClosureEscape))?;
        if !jsonschema::draft202012::meta::is_valid(value) {
            return Err(schema::fail(Failure::TypeMismatch));
        }
        Ok(())
    }
    pub(crate) fn validate_value(
        &self,
        expected: &c::TypeRef,
        instance: &Value,
        regex_limit: u64,
    ) -> Result<(), SchemaFailure> {
        self.validate_selected(expected, instance, regex_limit)
            .map_err(|mut failure| {
                failure.expected_type = Some(expected.clone());
                failure
            })
    }
    fn validate_selected(
        &self,
        expected: &c::TypeRef,
        instance: &Value,
        regex_limit: u64,
    ) -> Result<(), SchemaFailure> {
        if !self.closure.roots.contains(&expected.schema) {
            return Err(schema::fail(Failure::SchemaClosureEscape));
        }
        if regex_limit == 0 {
            return Err(schema::fail(Failure::BudgetExceeded));
        }
        let regex_limit = regex_limit.min(100_000);
        let index = self
            .documents
            .iter()
            .position(|(reference, _)| reference.digest == expected.schema.digest)
            .ok_or_else(|| schema::fail(Failure::MissingPinnedBytes))?;
        let pointer = expected.pointer.as_str();
        if self.documents[index].1.pointer(pointer).is_none() {
            return Err(schema::fail(Failure::SchemaClosureEscape));
        }
        let key = (
            expected.schema.digest.clone(),
            pointer.to_string(),
            regex_limit,
        );
        let cached = self
            .validators
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .cloned();
        let validator = if let Some(validator) = cached {
            validator
        } else {
            // JSON Pointer bytes are percent-encoded as URI-fragment data. They
            // never become an alternate resource name or retrieval instruction.
            let encoded = pointer
                .as_bytes()
                .iter()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-._~/".contains(b) {
                        (*b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>();
            let selected = serde_json::json!({"$ref":format!("{}#{encoded}", self.bases[index])});
            // A fragment wrapper needs an unused base, so compilation cannot
            // replace the original resource and resolve against itself.
            let selection_base = (0..=self.resource_ids.len())
                .map(|suffix| format!("{}/__migra_selection_{suffix}", self.bases[index]))
                .find(|candidate| !self.resource_ids.contains(candidate))
                .expect("one more candidate than occupied resource names");
            let root = if pointer.is_empty() {
                &self.documents[index].1
            } else {
                &selected
            };
            let validator = jsonschema::draft202012::options()
                .offline()
                .with_registry(&self.registry)
                .with_base_uri(if pointer.is_empty() {
                    &self.bases[index]
                } else {
                    &selection_base
                })
                .should_validate_formats(true)
                .should_ignore_unknown_formats(false)
                // Schemars emits these known Rust width annotations. JSON
                // Schema formats apply to strings; numeric ranges remain the
                // explicit schema bounds and typed DTO decoding constraints.
                .with_format("uint8", |value: &str| value.parse::<u8>().is_ok())
                .with_format("uint16", |value: &str| value.parse::<u16>().is_ok())
                .with_format("uint32", |value: &str| value.parse::<u32>().is_ok())
                .with_format("uint64", |value: &str| value.parse::<u64>().is_ok())
                .with_format("int64", |value: &str| value.parse::<i64>().is_ok())
                .with_pattern_options(
                    jsonschema::PatternOptions::fancy_regex()
                        .backtrack_limit(regex_limit as usize)
                        .size_limit(1024 * 1024)
                        .dfa_size_limit(1024 * 1024),
                )
                .build(root)
                .map_err(|_| schema::fail(Failure::UnsupportedVocabulary))?;
            let validator = Arc::new(validator);
            // Derived cache only: no publication, transaction or proof issuance
            // occurs while held. A lost entry can always be recomputed.
            let mut cache = self
                .validators
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= 128 {
                cache.pop_first();
            }
            cache.insert(key, validator.clone());
            validator
        };
        validator.validate(instance).map_err(|error| {
            use jsonschema::error::ValidationErrorKind;
            schema::fail(match error.kind() {
                ValidationErrorKind::BacktrackLimitExceeded { .. } => Failure::BudgetExceeded,
                ValidationErrorKind::RegexEngineFailure { .. } => Failure::UnsupportedVocabulary,
                _ => Failure::TypeMismatch,
            })
        })
    }
}
