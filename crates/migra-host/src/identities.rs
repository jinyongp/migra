//! Opaque identity allocation only. The app durably reserves original mappings
//! before effects; an OS-random identity is not authorization or idempotence.
use migra_app::{
    foundation::{CallContext, PortError},
    management::{AllocatedIdentity as A, IdentityPurpose as P, IdentitySourcePort},
};
use migra_core::{ScalarSemantics, StandardScalars};
use migra_platform::{NativeOperationId, PlatformContext, PlatformError};
pub struct RandomIdentities<E> {
    pub diagnostics: E,
}

/// Bootstrap correlation before a CallContext exists. The native operation
/// label identifies this actual host action; no migration request/operation is
/// fabricated to seed allocation. Failure returns no substitute identity.
pub fn allocate_invocation(
    ctx: &PlatformContext,
) -> Result<migra_core::InvocationId, PlatformError> {
    let mut entropy = [0; 32];
    migra_platform::startup::random_bytes(&mut entropy, ctx)?;
    Ok(StandardScalars
        .identity(encode("inv", &entropy))
        .expect("opaque encoded invocation identity"))
}
fn prefix(purpose: &P) -> &'static str {
    match purpose {
        P::Project => "prj",
        P::Draft => "drf",
        P::Change => "chg",
        P::CompileAttempt => "cmp",
        P::Operation => "op",
        P::Request => "req",
        P::Run => "run",
        P::Activation => "act",
        P::Effect => "eff",
        P::Attempt => "att",
        P::Session => "ses",
        P::Environment => "env",
        P::Binding => "bnd",
        P::Waiver => "wvr",
    }
}
fn encode(prefix: &str, entropy: &[u8; 32]) -> String {
    let mut value = String::with_capacity(prefix.len() + 65);
    value.push_str(prefix);
    value.push('_');
    use std::fmt::Write;
    for byte in entropy {
        write!(&mut value, "{byte:02x}").expect("write into String");
    }
    value
}
impl<E: Fn(PlatformError, &CallContext) -> PortError + Send + Sync> IdentitySourcePort
    for RandomIdentities<E>
{
    fn allocate(&self, call: &CallContext, purpose: P) -> Result<A, PortError> {
        let limit = call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "host.identity_bytes")
            .map_or(0, |(_, limit)| *limit);
        let ctx = PlatformContext {
            // This is the actual invocation-scoped native operation label,
            // never a newly invented durable migration operation identity.
            operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
            deadline_monotonic_ns: call.deadline.map(|deadline| {
                migra_platform::startup::monotonic_ns().saturating_add(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_nanos()
                        .try_into()
                        .unwrap_or(u64::MAX),
                )
            }),
            max_read_bytes: limit,
            max_write_bytes: 0,
            max_entries: 0,
            max_processes: 0,
        };
        let mut entropy = [0; 32];
        migra_platform::startup::random_bytes(&mut entropy, &ctx)
            .map_err(|error| (self.diagnostics)(error, call))?;
        let value = encode(prefix(&purpose), &entropy);
        Ok(match purpose {
            P::Project => A::Project(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Draft => A::Draft(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Change => A::Change(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::CompileAttempt => A::CompileAttempt(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Operation => A::Operation(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Request => A::Request(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Run => A::Run(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Activation => A::Activation(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Effect => A::Effect(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Attempt => A::Attempt(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Session => A::Session(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Environment => A::Environment(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Binding => A::Binding(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
            P::Waiver => A::Waiver(
                StandardScalars
                    .identity(value)
                    .expect("opaque encoded identity"),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_core::{Budget, ErrorCode, Phase, Retry};
    #[test]
    fn invocation_bootstrap_has_no_fallback_when_entropy_is_not_admitted() {
        let ctx = PlatformContext {
            operation_id: NativeOperationId(b"initialize-invocation".to_vec()),
            deadline_monotonic_ns: None,
            max_read_bytes: 0,
            max_write_bytes: 0,
            max_entries: 0,
            max_processes: 0,
        };
        let failure = allocate_invocation(&ctx).unwrap_err();
        assert_eq!(
            failure.code,
            migra_platform::PlatformErrorCode::BudgetExceeded
        );
        assert_eq!(failure.operation_id.0, b"initialize-invocation");
        assert!(!failure.may_have_mutated);
    }
    #[test]
    fn invocation_encoding_preserves_all_entropy_without_request_namespace_aliasing() {
        let mut entropy = [0; 32];
        entropy[0] = 1;
        entropy[31] = 255;
        let encoded = encode("inv", &entropy);
        assert_eq!(encoded.len(), 68);
        assert!(encoded.starts_with("inv_01"));
        assert!(encoded.ends_with("ff"));
        let actual: migra_core::InvocationId = StandardScalars.identity(encoded).unwrap();
        assert_ne!(actual.as_str(), encode("req", &entropy));
    }
    #[test]
    fn missing_entropy_budget_rejects_before_os_read_and_never_falls_back_to_an_id() {
        let provider = RandomIdentities {
            diagnostics: |error: PlatformError, call: &CallContext| {
                assert_eq!(
                    error.code,
                    migra_platform::PlatformErrorCode::BudgetExceeded
                );
                assert!(!error.may_have_mutated);
                assert_eq!(
                    error.operation_id.0,
                    call.correlation_id.as_str().as_bytes()
                );
                PortError {
                    code: ErrorCode::BudgetExceeded,
                    diagnostics: vec![],
                    retry: Retry::AfterInput,
                    phase: Phase::BeforeDispatch,
                }
            },
        };
        let call = CallContext {
            correlation_id: StandardScalars.identity("invocation-1".into()).unwrap(),
            deadline: None,
            budget: Budget {
                limits: Default::default(),
            },
        };
        assert!(matches!(
            provider.allocate(&call, P::Run),
            Err(PortError {
                code: ErrorCode::BudgetExceeded,
                ..
            })
        ));
    }
    #[test]
    fn purpose_namespaces_are_distinct_even_for_identical_entropy() {
        let purposes = [
            P::Project,
            P::Draft,
            P::Change,
            P::CompileAttempt,
            P::Operation,
            P::Request,
            P::Run,
            P::Activation,
            P::Effect,
            P::Attempt,
            P::Session,
            P::Environment,
            P::Binding,
            P::Waiver,
        ];
        let values: std::collections::BTreeSet<_> = purposes
            .iter()
            .map(|purpose| encode(prefix(purpose), &[0; 32]))
            .collect();
        assert_eq!(values.len(), purposes.len());
        for value in values {
            assert!(value.is_ascii());
            assert!(
                StandardScalars
                    .identity::<migra_core::identity::Run>(value)
                    .is_ok()
            );
        }
    }
}
