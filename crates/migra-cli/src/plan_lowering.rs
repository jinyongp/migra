//! Lower a typed PostgreSQL transaction from exact payload bytes.
use crate::{build_artifacts as objects, initialization_command::Publications};
use migra_adapter_postgres::{
    payload::{PayloadClass, PayloadCodec},
    sql::{GeneratedStatement, SchemaCommand, SqlBuildLimits, atomic_table_creation},
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, Digest, OpaqueId,
    codec::CodecFailure,
    commands::{CodecError, LockDocument},
    documents::SourceSelector,
    domain as d, execution as x,
    registry::BuiltinRegistry,
};
use migra_core::ErrorCode;
use migra_store::management::LocalManagementStore;

pub(crate) struct TableOperation {
    pub schema: String,
    pub name: String,
    pub column: Option<String>,
    step: d::StepPath,
    first: Member,
    second: Option<Box<Member>>,
}

struct Member {
    operation: d::Operation,
    digest: Digest,
}

pub(crate) struct LoweringTarget<'a> {
    pub lock: &'a LockDocument,
    pub adapter: &'a x::AdapterDescriptor,
    pub profile: &'a d::FixedRuntimeProfileRef,
    pub scope: &'a SourceSelector,
}

pub(crate) async fn lower<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    recipe: &d::RecipeIr,
    target: LoweringTarget<'_>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<TableOperation>, PortError> {
    let unsupported = || publications.error(ErrorCode::Unsupported, "plan.execution-lowering");
    if !recipe.inputs.is_empty() || !recipe.secrets.is_empty() || !recipe.obligations.is_empty() {
        return Err(unsupported());
    }
    if recipe.steps.is_empty() && recipe.resources.is_empty() {
        return Ok(None);
    }
    let [resource] = recipe.resources.as_slice() else {
        return Err(unsupported());
    };
    if resource
        .adapter
        .as_ref()
        .is_some_and(|id| id != &target.profile.adapter_id)
    {
        return Err(unsupported());
    }
    let (root, first, second) = match recipe.steps.as_slice() {
        [d::Step::Invoke(step)] if step.header.needs.is_empty() => {
            (&step.header.id, step.as_ref(), None)
        }
        [d::Step::Atomic(group)]
            if group.header.needs.is_empty()
                && group.bindings.is_empty()
                && group.outputs.is_empty()
                && group.resource == resource.name =>
        {
            let [
                d::AtomicMemberStep::Invoke(first),
                d::AtomicMemberStep::Invoke(second),
            ] = group.steps.as_slice()
            else {
                return Err(unsupported());
            };
            if !first.header.needs.is_empty()
                || second.header.needs.as_slice() != std::slice::from_ref(&first.header.id)
            {
                return Err(unsupported());
            }
            (&group.header.id, first.as_ref(), Some(second.as_ref()))
        }
        _ => return Err(unsupported()),
    };
    if first.operation.resource != resource.name
        || second.is_some_and(|step| step.operation.resource != resource.name)
    {
        return Err(unsupported());
    }
    let (first, first_sql) = lower_member(
        registry,
        stores,
        &first.operation,
        &target,
        second.is_some(),
        call,
        publications,
    )
    .await?;
    let (table, column, second) = if let Some(next) = second {
        let (next, next_sql) = lower_member(
            registry,
            stores,
            &next.operation,
            &target,
            true,
            call,
            publications,
        )
        .await?;
        let table = atomic_table_creation(&first_sql, &next_sql).ok_or_else(unsupported)?;
        (table, None, Some(Box::new(next)))
    } else {
        match first_sql.command() {
            SchemaCommand::CreateTable(create) => (&create.table, None, None),
            SchemaCommand::AddNullableColumn(add) => {
                (&add.table, Some(add.column.name.as_str().to_owned()), None)
            }
            _ => return Err(unsupported()),
        }
    };
    let SourceSelector::PostgresqlSchemas(selector) = target.scope else {
        return Err(unsupported());
    };
    if !selector
        .names
        .iter()
        .any(|name| name.0 == table.schema.as_str())
    {
        return Err(publications.error(ErrorCode::Conflict, "plan.operation-outside-scope"));
    }
    Ok(Some(TableOperation {
        schema: table.schema.as_str().into(),
        name: table.name.as_str().into(),
        column,
        step: d::StepPath(vec![root.clone()]),
        first,
        second,
    }))
}

async fn lower_member<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &d::Operation,
    target: &LoweringTarget<'_>,
    atomic: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Member, GeneratedStatement), PortError> {
    let LoweringTarget {
        lock,
        adapter,
        profile,
        ..
    } = target;
    let unsupported = || publications.error(ErrorCode::Unsupported, "plan.execution-lowering");
    if operation.r#type.0 != "postgresql.schema.transactional"
        || operation.version.0 != 1
        || operation.transaction != d::TransactionRequirement::Required
        || operation.completion != d::CompletionRequirement::EffectReceipt
        || operation.output.is_some()
        || !matches!(
            operation.recovery,
            d::RecoveryContract::TransactionReceipt { .. }
        )
        || !operation.payload.bindings.is_empty()
    {
        return Err(unsupported());
    }
    let malformed = || publications.error(ErrorCode::IntegrityFailed, "plan.postgresql-payload");
    let schema = PayloadClass::Transactional
        .schema()
        .map_err(|_| malformed())?;
    if w::raw_core::schema(&operation.payload.schema).map_err(|_| malformed())? != schema
        || !lock.operations.iter().any(|registered| {
            registered.r#type == operation.r#type
                && registered.version == operation.version
                && registered.schema == operation.schema
                && registered.payload_schema == operation.payload.schema
                && registered.profiles.contains(&profile.profile_id)
        })
    {
        return Err(unsupported());
    }
    let allowed = adapter
        .profiles
        .iter()
        .find(|item| {
            item.profile_id == profile.profile_id
                && item.runtime_manifest == profile.runtime_manifest
        })
        .ok_or_else(unsupported)?;
    let operation_key = x::OperationKey {
        namespace: x::RegistryKey("postgresql.schema".into()),
        name: x::RegistryKey("transactional".into()),
        semantic_revision: d::PositiveInt(1),
    };
    if !adapter.roles.contains(&x::Role::Execute)
        || !allowed.operations.contains(&operation_key)
        || !adapter.operations.iter().any(|entry| {
            entry.key == operation_key
                && entry.roles.contains(&x::Role::Execute)
                && entry.payload_schema == operation.payload.schema
                && (!atomic || entry.supports_atomic_group)
        })
        || !operation.required_capabilities.iter().all(|name| {
            allowed.capabilities.iter().any(|capability| {
                capability.name.0 == name.0
                    && capability.declared
                    && matches!(
                        capability.conformance,
                        x::ConformanceDeclaration::Recorded { .. }
                    )
            })
        })
    {
        return Err(unsupported());
    }
    let template = &operation.payload.template;
    let bytes = objects::read(stores, template, call, publications).await?;
    w::protocol::ProtocolCodec::new(registry)
        .verify_artifact(template, &bytes, objects::limits())
        .map_err(|_| malformed())?;
    let statement = PayloadCodec
        .decode(
            PayloadClass::Transactional,
            &bytes,
            objects::limits(),
            SqlBuildLimits {
                statement_bytes: 65_536,
                columns: 1600,
            },
        )
        .map_err(|_| malformed())?;
    let value = serde_json::to_value(operation).map_err(|_| malformed())?;
    let digest = w::codec::canonical_json(migra_core::OPERATION_DIGEST_DOMAIN, &value)
        .map_err(|_| malformed())?
        .digest;
    Ok((
        Member {
            operation: operation.clone(),
            digest,
        },
        statement,
    ))
}

impl TableOperation {
    pub fn resource(&self) -> &d::Name {
        &self.first.operation.resource
    }

    pub fn bind(
        self,
        target: x::TargetBinding,
        exact_validation: ArtifactRef,
        plan_id: &OpaqueId,
        publications: &Publications,
    ) -> Result<x::PlannedUnit, PortError> {
        let resource_name = self.resource().clone();
        let validated = |member: Member| {
            Box::new(x::ValidatedOperation {
                operation: member.operation,
                operation_digest: member.digest,
                descriptor: target.profile.descriptor.clone(),
                profile: target.profile.clone(),
                validation_evidence: exact_validation.clone(),
            })
        };
        let first = validated(self.first);
        let unit = match self.second {
            Some(second) => x::ExecutionUnit::AtomicGroup {
                members: vec![
                    x::AtomicMember::Invoke { operation: first },
                    x::AtomicMember::Invoke {
                        operation: validated(*second),
                    },
                ],
                resource_name,
            },
            None => x::ExecutionUnit::Single { operation: first },
        };
        bind_fixed(target, self.step, unit, plan_id, publications)
    }
}

pub(crate) fn bind_fixed(
    target: x::TargetBinding,
    step: d::StepPath,
    unit: x::ExecutionUnit,
    plan_id: &OpaqueId,
    publications: &Publications,
) -> Result<x::PlannedUnit, PortError> {
    let invalid = || publications.error(ErrorCode::IntegrityFailed, "plan.effect-template");
    let effect = w::codec::canonical_json(
        "migra/effect-identity/1/jcs-rfc8785-v1",
        &serde_json::json!({"plan_id":plan_id, "step": step}),
    )
    .map_err(|_| invalid())?;
    let template = x::UnitTemplate::Fixed {
        unit,
        effect_id: OpaqueId(format!("effect:{}", &effect.digest.0[7..])),
    };
    let value = serde_json::to_value(&template).map_err(|_| invalid())?;
    let digest = w::codec::canonical_json("migra/unit_template/1/jcs-rfc8785-v1", &value)
        .map_err(|_| invalid())?
        .digest;
    Ok(x::PlannedUnit {
        step,
        needs: vec![],
        target,
        template,
        template_digest: digest,
    })
}
