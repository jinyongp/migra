//! Schema-guided references. Opaque JSON is data; resembling an ArtifactRef
//! never makes a literal a dependency. Inputs are already schema-validated.
use crate::{codec::*, commands::CodecErrorCode, storage::*};
use serde_json::Value;

impl ResourceSubject {
    /// Whether an installation provides this: an executable, its release, or
    /// that release's schemas. A host can keep a record that names one it does
    /// not have, such as a run of another CLI version. Whoever runs the
    /// executable checks that it is there.
    pub fn installed(&self) -> bool {
        match self {
            Self::RuntimeBytes { .. } => true,
            Self::Artifact { artifact } => {
                matches!(artifact.kind.as_str(), "migra.release" | "migra.schemas")
            }
            _ => false,
        }
    }
}

impl CatalogRecord {
    /// Whether this records a resource that this host has.
    pub fn available(&self) -> bool {
        matches!(&self.body, CatalogBody::Resource { value }
            if matches!(value.state, ResourceState::Available {}))
    }
}

fn invalid(code: CodecErrorCode) -> JsonBoundaryError {
    JsonBoundaryError {
        code,
        line: 0,
        column: 0,
    }
}
struct Walk<'a> {
    root: &'a Value,
    remaining: u64,
    max_depth: u32,
    references: Vec<ResourceSubject>,
    seen: std::collections::HashSet<Vec<u8>>,
    branches: std::collections::HashMap<usize, jsonschema::Validator>,
}
impl Walk<'_> {
    fn add(&mut self, reference: ResourceSubject) -> Result<(), JsonBoundaryError> {
        if self
            .seen
            .insert(crate::storage_codec::resource_identity(&reference)?.bytes)
        {
            self.references.push(reference);
        }
        Ok(())
    }
    fn visit(
        &mut self,
        schema: &Value,
        value: &Value,
        depth: u32,
    ) -> Result<(), JsonBoundaryError> {
        if depth > self.max_depth || self.remaining == 0 {
            return Err(invalid(CodecErrorCode::ResourceLimit));
        }
        self.remaining -= 1;
        // The fixed prune schema validates identity values. Retaining those
        // values as dependencies would prevent the plan from deleting them.
        if schema["x-migra-deletion-targets"] == true {
            return Ok(());
        }
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let pointer = reference
                .strip_prefix('#')
                .ok_or_else(|| invalid(CodecErrorCode::UnresolvedSchema))?;
            match pointer.rsplit('/').next().unwrap_or("") {
                "ArtifactRef" => {
                    self.add(ResourceSubject::Artifact {
                        artifact: serde_json::from_value(value.clone())
                            .map_err(|_| invalid(CodecErrorCode::InvalidType))?,
                    })?;
                    return Ok(());
                }
                "BlobRef" => {
                    self.add(ResourceSubject::Blob {
                        blob: serde_json::from_value(value.clone())
                            .map_err(|_| invalid(CodecErrorCode::InvalidType))?,
                    })?;
                    return Ok(());
                }
                "RuntimeRequirement" => self.add(ResourceSubject::RuntimeBytes {
                    requirement: serde_json::from_value(value.clone())
                        .map_err(|_| invalid(CodecErrorCode::InvalidType))?,
                })?,
                _ => {}
            }
            let target = self
                .root
                .pointer(pointer)
                .ok_or_else(|| invalid(CodecErrorCode::UnresolvedSchema))?;
            self.visit(target, value, depth)?;
        }
        for keyword in ["allOf", "anyOf", "oneOf"] {
            if let Some(branches) = schema.get(keyword).and_then(Value::as_array) {
                for branch in branches {
                    if keyword != "allOf" {
                        // All retrieval is offline. Branch selection uses the
                        // same fixed definitions as the admitted artifact.
                        let address = std::ptr::from_ref(branch) as usize;
                        if let std::collections::hash_map::Entry::Vacant(entry) =
                            self.branches.entry(address)
                        {
                            let mut selected = branch.clone();
                            if let Some(object) = selected.as_object_mut() {
                                object.insert(
                                    "$defs".into(),
                                    self.root
                                        .get("$defs")
                                        .cloned()
                                        .unwrap_or_else(|| Value::Object(Default::default())),
                                );
                            }
                            entry.insert(offline_validator(&selected)?);
                        }
                        if !self.branches[&address].is_valid(value) {
                            continue;
                        }
                    }
                    self.visit(branch, value, depth)?;
                }
            }
        }
        if let Some(object) = value.as_object() {
            let properties = schema.get("properties").and_then(Value::as_object);
            for (key, child) in object {
                if let Some(child_schema) = properties.and_then(|properties| properties.get(key)) {
                    self.visit(child_schema, child, depth + 1)?;
                } else if let Some(child_schema) = schema
                    .get("additionalProperties")
                    .filter(|schema| schema.is_object())
                {
                    self.visit(child_schema, child, depth + 1)?;
                }
            }
        }
        if let Some(array) = value.as_array() {
            if let Some(items) = schema.get("items").filter(|items| items.is_object()) {
                for child in array {
                    self.visit(items, child, depth + 1)?;
                }
            }
            if let Some(prefix) = schema.get("prefixItems").and_then(Value::as_array) {
                for (child_schema, child) in prefix.iter().zip(array) {
                    self.visit(child_schema, child, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}
pub(crate) fn collect(
    schema: &Value,
    value: &Value,
    max_items: u64,
    max_depth: u32,
) -> Result<Vec<ResourceSubject>, JsonBoundaryError> {
    let mut walk = Walk {
        root: schema,
        remaining: max_items,
        max_depth,
        references: vec![],
        seen: Default::default(),
        branches: Default::default(),
    };
    walk.visit(schema, value, 1)?;
    Ok(walk.references)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn prune_intent_keeps_the_policy_and_does_not_retain_deletion_targets() {
        let registry =
            crate::registry::BuiltinRegistry::load(|failure| crate::commands::CodecError {
                code: failure.code,
                diagnostics: vec![],
            })
            .unwrap();
        let contract = registry
            .contract(&crate::commands::ContractId {
                kind: "migra.plan".into(),
                revision: 1,
            })
            .unwrap();
        let plan = registry.schema_value(contract).unwrap();
        let schema = json!({"$defs": plan["$defs"], "$ref":"#/$defs/PlanIntent"});
        let artifact = |key: &str| crate::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: sha256(key.as_bytes()),
            byte_length: crate::UInt64Decimal("1".into()),
        };
        let target = artifact("delete");
        let policy = artifact("retain");
        let value = json!({"kind":"prune", "objects":[target], "retention_scope":policy});
        assert_eq!(
            collect(&schema, &value, 2000, 32).unwrap(),
            vec![ResourceSubject::Artifact { artifact: policy }]
        );
    }
    #[test]
    fn opaque_literals_are_not_inferred_as_artifact_dependencies() {
        let reference = json!({"kind":"migra.example","format_revision":1,"digest":format!("sha256:{}", "a".repeat(64)),"byte_length":"1"});
        let schema = json!({"$defs":{"ArtifactRef":{"type":"object"}}, "oneOf":[
            {"type":"object","required":["kind","value"],"properties":{"kind":{"const":"literal"},"value":{}}},
            {"type":"object","required":["kind","value"],"properties":{"kind":{"const":"artifact"},"value":{"$ref":"#/$defs/ArtifactRef"}}}
        ]});
        assert!(
            collect(
                &schema,
                &json!({"kind":"literal","value":reference}),
                100,
                16
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            collect(
                &schema,
                &json!({"kind":"artifact","value":reference}),
                100,
                16
            )
            .unwrap()
            .len(),
            1
        );
    }
}
