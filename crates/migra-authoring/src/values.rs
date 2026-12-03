//! Schema decisions for fixed typed values. Protected/resource carriers are
//! checked as explicit tagged references; this grants no resolution authority.
use crate::{
    AuthoringBoundaryFailure as Failure, SchemaValidationBytes,
    schema::{self, SchemaFailure},
    schema_set::PreparedSchemas,
};
use migra_contracts::semantic_json;
use migra_core as c;

pub struct TypedValues<D> {
    schemas: PreparedSchemas,
    budget: c::ResourceBudget,
    errors: D,
}
fn bound(value: &c::PublicValue, budget: &c::ResourceBudget) -> Result<(), SchemaFailure> {
    let max_nodes = schema::limit(budget, "schema.nodes").min(65_536);
    let max_depth = schema::limit(budget, "schema.depth").min(64) as usize;
    let max_bytes = schema::limit(budget, "schema.bytes").min(16 * 1024 * 1024);
    let mut pending = vec![(value, 0usize)];
    let mut nodes = 0u64;
    let mut bytes = 0u64;
    while let Some((value, depth)) = pending.pop() {
        nodes = nodes.saturating_add(1);
        match value {
            c::PublicValue::Boolean(_) => bytes = bytes.saturating_add(1),
            c::PublicValue::Integer(_) => bytes = bytes.saturating_add(8),
            c::PublicValue::String(value) => bytes = bytes.saturating_add(value.len() as u64),
            c::PublicValue::List(values) => {
                if pending.len().saturating_add(values.len()) as u64 > max_nodes {
                    return Err(schema::fail(Failure::BudgetExceeded));
                }
                pending.extend(values.iter().map(|value| (value, depth + 1)));
            }
            c::PublicValue::Object(values) => {
                if pending.len().saturating_add(values.len()) as u64 > max_nodes {
                    return Err(schema::fail(Failure::BudgetExceeded));
                }
                for (key, value) in values {
                    bytes = bytes.saturating_add(key.len() as u64);
                    pending.push((value, depth + 1));
                }
            }
        }
        if nodes > max_nodes || depth > max_depth || bytes > max_bytes {
            return Err(schema::fail(Failure::BudgetExceeded));
        }
    }
    Ok(())
}
impl<D: Fn(SchemaFailure) -> c::DomainViolation> TypedValues<D> {
    fn error_for(&self, expected: &c::TypeRef, mut failure: SchemaFailure) -> c::DomainViolation {
        failure.expected_type = Some(Box::new(expected.clone()));
        (self.errors)(failure)
    }
    pub fn new(
        closure: &c::SchemaClosure,
        documents: &[SchemaValidationBytes],
        budget: c::ResourceBudget,
        errors: D,
    ) -> Result<Self, c::DomainViolation> {
        let mut nodes = schema::limit(&budget, "schema.nodes").min(65_536);
        let schemas =
            PreparedSchemas::new(closure, documents, &budget, &mut nodes).map_err(&errors)?;
        Ok(Self {
            schemas,
            budget,
            errors,
        })
    }
    pub fn closure(&self) -> &c::SchemaClosure {
        self.schemas.closure()
    }
    pub fn validate_type(&self, expected: &c::TypeRef) -> Result<(), c::DomainViolation> {
        self.schemas
            .check_type(expected)
            .map_err(|failure| self.error_for(expected, failure))
    }
    pub(crate) fn validate_json(
        &self,
        expected: &c::TypeRef,
        value: &serde_json::Value,
    ) -> Result<(), c::DomainViolation> {
        self.schemas
            .validate_value(
                expected,
                value,
                schema::limit(&self.budget, "schema.regex_backtracks"),
            )
            .map_err(|failure| self.error_for(expected, failure))
    }
}
impl<D: Fn(SchemaFailure) -> c::DomainViolation> c::ValueSchemaValidator for TypedValues<D> {
    fn validate_value(
        &self,
        expected: &c::TypeRef,
        value: &c::ResolvedValue,
    ) -> Result<(), c::DomainViolation> {
        let fail = |kind| self.error_for(expected, schema::fail(kind));
        if matches!(value, c::ResolvedValue::Public { r#type, .. } | c::ResolvedValue::Null { r#type } | c::ResolvedValue::Protected { r#type, .. } if r#type != expected)
        {
            return Err(fail(Failure::TypeMismatch));
        }
        let value = match value {
            c::ResolvedValue::Public { value, .. } => {
                bound(value, &self.budget).map_err(|failure| self.error_for(expected, failure))?;
                semantic_json::public_value(value)
            }
            c::ResolvedValue::Null { .. } => serde_json::Value::Null,
            c::ResolvedValue::Protected { .. } | c::ResolvedValue::Resource { .. } => {
                serde_json::to_value(
                    semantic_json::resolved_value(value)
                        .map_err(|_| fail(Failure::TypeMismatch))?,
                )
                .map_err(|_| fail(Failure::TypeMismatch))?
            }
        };
        self.schemas
            .validate_value(
                expected,
                &value,
                schema::limit(&self.budget, "schema.regex_backtracks"),
            )
            .map_err(|failure| self.error_for(expected, failure))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use c::{ScalarSemantics, StandardScalars, ValueSchemaValidator};
    fn error(failure: SchemaFailure) -> c::DomainViolation {
        c::DomainViolation {
            code: if failure.kind == Failure::BudgetExceeded {
                c::DomainViolationCode::BudgetExceeded
            } else {
                c::DomainViolationCode::TypeMismatch
            },
            diagnostics: vec![],
        }
    }
    fn budget(nodes: u64) -> c::ResourceBudget {
        c::ResourceBudget {
            limits: [
                ("schema.bytes", 1_048_576),
                ("schema.documents", 16),
                ("schema.nodes", nodes),
                ("schema.depth", 64),
                ("schema.regex_backtracks", 1000),
            ]
            .into_iter()
            .map(|(key, value)| (schema::name(key), value))
            .collect(),
        }
    }
    fn fixture(
        value: serde_json::Value,
        nodes: u64,
    ) -> (
        TypedValues<fn(SchemaFailure) -> c::DomainViolation>,
        c::TypeRef,
    ) {
        let canonical =
            migra_contracts::codec::canonical_json(schema::SCHEMA_DOMAIN, &value).unwrap();
        let reference = schema::artifact("migra.schema", &canonical);
        let expected = c::TypeRef {
            schema: c::SchemaRef {
                id: schema::name("fixture.type"),
                revision: StandardScalars.positive_int(1).unwrap(),
                digest: reference.digest.clone(),
            },
            pointer: StandardScalars.pointer(String::new()).unwrap(),
        };
        let closure = c::SchemaClosure {
            roots: vec![expected.schema.clone()],
            documents: vec![c::ArtifactEntry {
                name: schema::name("fixture.type"),
                artifact: reference.clone(),
            }],
            supported_vocabularies: schema::VOCABULARIES.into_iter().map(String::from).collect(),
        };
        let values = TypedValues::new(
            &closure,
            &[SchemaValidationBytes {
                reference,
                bytes: canonical.bytes,
            }],
            budget(nodes),
            error as fn(SchemaFailure) -> c::DomainViolation,
        )
        .unwrap();
        (values, expected)
    }
    #[test]
    fn nullability_and_literal_objects_are_actual_schema_decisions() {
        let (validator, expected) = fixture(serde_json::json!({"type":["integer","null"]}), 4096);
        assert!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Null {
                        r#type: expected.clone()
                    }
                )
                .is_ok()
        );
        assert!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Public {
                        r#type: expected.clone(),
                        value: c::PublicValue::Integer(StandardScalars.safe_int(42).unwrap())
                    }
                )
                .is_ok()
        );
        let ordinary_object = c::PublicValue::Object(std::collections::BTreeMap::from([(
            "kind".into(),
            c::PublicValue::String("null".into()),
        )]));
        assert!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Public {
                        r#type: expected.clone(),
                        value: ordinary_object
                    }
                )
                .is_err()
        );
        let (validator, expected) = fixture(serde_json::json!({"type":"integer"}), 4096);
        assert!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Null {
                        r#type: expected.clone()
                    }
                )
                .is_err()
        );
    }
    #[test]
    fn protected_references_are_not_implicitly_plain_values() {
        let (validator, expected) = fixture(serde_json::json!({"type":"integer"}), 4096);
        let reference = validator.closure().documents[0].artifact.clone();
        let protected = c::ResolvedValue::Protected {
            r#type: expected.clone(),
            reference: reference.clone(),
        };
        assert!(validator.validate_value(&expected, &protected).is_err());
        let (validator, expected) = fixture(
            serde_json::json!({"type":"object","required":["kind","reference"],"properties":{"kind":{"const":"protected"},"reference":{"type":"object"}}}),
            4096,
        );
        assert!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Protected {
                        r#type: expected.clone(),
                        reference
                    }
                )
                .is_ok()
        );
        // This checks a typed reference carrier only; it does not resolve a
        // secret, authorize a resource or assert that its bytes are available.
    }
    #[test]
    fn public_value_budgets_apply_before_recursive_json_projection() {
        let (validator, expected) = fixture(serde_json::json!(true), 2);
        let value = c::PublicValue::List(vec![c::PublicValue::Boolean(true); 3]);
        assert_eq!(
            validator
                .validate_value(
                    &expected,
                    &c::ResolvedValue::Public {
                        r#type: expected.clone(),
                        value
                    }
                )
                .unwrap_err()
                .code,
            c::DomainViolationCode::BudgetExceeded
        );
    }
}
