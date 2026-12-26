//! Foreground credential-lease bridge. Only explicit authentication recipients
//! can copy bounded bytes into the zeroizing driver password. No raw accessor,
//! URI/environment fallback, retry or secret delivery to another role exists.
use crate::driver::*;
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError},
};
use std::time::Instant;
use tokio::time::timeout_at;

pub struct CredentialConnect {
    pub endpoint: Endpoint,
    pub protection: Protection,
    pub provider: ArtifactRef,
    pub requirement: ServerRequirement,
    pub limits: DriverLimits,
    pub deadline: Instant,
}
pub struct CredentialConnection {
    pub session: PgSession,
    /// Receipt for the material actually passed to driver authentication.
    pub authentication: SecretUseReceipt,
    /// Later current lease/policy check, never substituted for the first receipt.
    pub revalidation: SecretUseReceipt,
}
fn failure(code: DriverFailureCode, stage: DriverStage) -> DriverFailure {
    DriverFailure {
        code,
        stage,
        sqlstate: None,
    }
}
struct PasswordConsumer<'a, F> {
    errors: &'a F,
    call: &'a CallContext,
    password: Option<Password>,
    accepted: bool,
    rejected: Option<PortError>,
}
impl<F: Fn(DriverFailure, &CallContext) -> PortError> PasswordConsumer<'_, F> {
    fn reject(&mut self, code: DriverFailureCode) -> PortError {
        self.password.take();
        self.rejected
            .get_or_insert_with(|| {
                (self.errors)(failure(code, DriverStage::BeforeRequest), self.call)
            })
            .clone()
    }
    fn finish(mut self) -> Result<Password, PortError> {
        if let Some(error) = self.rejected.take() {
            return Err(error);
        }
        self.password.take().ok_or_else(|| {
            (self.errors)(
                failure(DriverFailureCode::InvalidReply, DriverStage::BeforeRequest),
                self.call,
            )
        })
    }
}
impl<F: Fn(DriverFailure, &CallContext) -> PortError + Sync> BuiltinSecretConsumer
    for PasswordConsumer<'_, F>
{
    fn accept(&mut self, secret: SecretBytesView<'_>) -> Result<(), PortError> {
        if let Some(error) = &self.rejected {
            return Err(error.clone());
        }
        if self.accepted {
            return Err(self.reject(DriverFailureCode::InvalidReply));
        }
        self.accepted = true;
        if secret.bytes.len() > 32768 {
            return Err(self.reject(DriverFailureCode::BudgetExceeded));
        }
        match Password::new(secret.bytes.to_vec()) {
            Ok(password) => {
                self.password = Some(password);
                Ok(())
            }
            Err(error) => {
                let issued = (self.errors)(error, self.call);
                self.rejected = Some(issued.clone());
                Err(issued)
            }
        }
    }
}
struct CheckConsumer<'a, F> {
    errors: &'a F,
    call: &'a CallContext,
    calls: u8,
}
impl<F: Fn(DriverFailure, &CallContext) -> PortError + Sync> BuiltinSecretConsumer
    for CheckConsumer<'_, F>
{
    fn accept(&mut self, _: SecretBytesView<'_>) -> Result<(), PortError> {
        self.calls = self.calls.saturating_add(1);
        if self.calls != 1 {
            return Err((self.errors)(
                failure(DriverFailureCode::InvalidReply, DriverStage::Connecting),
                self.call,
            ));
        }
        Ok(())
    }
}
fn recipient(value: &BuiltinSecretRecipient) -> BuiltinSecretRecipient {
    BuiltinSecretRecipient {
        component: value.component.clone(),
        profile: value.profile.clone(),
        role: BuiltinSecretRole::Authentication,
    }
}
fn receipt_matches(
    receipt: &SecretUseReceipt,
    expected: &BuiltinSecretRecipient,
    purpose: &SecretPurpose,
) -> bool {
    matches!(&receipt.recipient.role, BuiltinSecretRole::Authentication)
        && receipt.recipient.component == expected.component
        && receipt.recipient.profile == expected.profile
        && receipt.metadata.purpose == *purpose
}
/// Current lease resolution/delivery authorization is performed by the actual
/// SecretLease, under a narrowed original call deadline. Target authority and
/// per-effect authorization remain the owning adapter's separate responsibilities.
/// The caller must select endpoint/trust from the authenticated original binding
/// before supplying credentials; this function does not resolve binding artifacts.
pub async fn connect_with_credential<F>(
    lease: &mut dyn SecretLease,
    use_request: BuiltinSecretUse<'_>,
    request: CredentialConnect,
    errors: &F,
) -> Result<CredentialConnection, PortError>
where
    F: Fn(DriverFailure, &CallContext) -> PortError + Sync,
{
    let original = use_request.ctx;
    if !matches!(
        &use_request.recipient.role,
        BuiltinSecretRole::Authentication
    ) || !matches!(&use_request.purpose, SecretPurpose::Authentication { .. })
    {
        return Err(errors(
            failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ),
            original,
        ));
    }
    request
        .endpoint
        .validate()
        .map_err(|error| errors(error, original))?;
    if !request.requirement.valid() || !request.limits.valid() {
        return Err(errors(
            failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ),
            original,
        ));
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(errors(
            failure(DriverFailureCode::NoRuntime, DriverStage::BeforeRequest),
            original,
        ));
    }
    let now = Instant::now();
    let deadline = request
        .deadline
        .min(original.deadline.unwrap_or(request.deadline))
        .min(
            now.checked_add(request.endpoint.connect_timeout)
                .ok_or_else(|| {
                    errors(
                        failure(
                            DriverFailureCode::BudgetExceeded,
                            DriverStage::BeforeRequest,
                        ),
                        original,
                    )
                })?,
        );
    let remaining = deadline
        .checked_duration_since(now)
        .filter(|span| !span.is_zero())
        .ok_or_else(|| {
            errors(
                failure(DriverFailureCode::Deadline, DriverStage::BeforeRequest),
                original,
            )
        })?;
    let millis = remaining.as_millis() + u128::from(remaining.subsec_nanos() % 1_000_000 != 0);
    let millis = u64::try_from(millis).map_err(|_| {
        errors(
            failure(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ),
            original,
        )
    })?;
    let mut call = original.clone();
    call.deadline = Some(deadline);
    let expected = recipient(&use_request.recipient);
    let purpose = use_request.purpose;
    let auth = use_request.auth;
    let metadata = timeout_at(
        deadline.into(),
        lease.refresh(SecretRefreshRequest {
            ctx: &call,
            auth,
            required_lifetime: DurationMs(millis),
        }),
    )
    .await
    .map_err(|_| {
        errors(
            failure(DriverFailureCode::Deadline, DriverStage::BeforeRequest),
            &call,
        )
    })??;
    if metadata.purpose != purpose || metadata.provider != request.provider {
        return Err(errors(
            failure(DriverFailureCode::InvalidReply, DriverStage::BeforeRequest),
            &call,
        ));
    }
    let mut consumer = PasswordConsumer {
        errors,
        call: &call,
        password: None,
        accepted: false,
        rejected: None,
    };
    let authentication = timeout_at(
        deadline.into(),
        lease.with_builtin_consumer(
            BuiltinSecretUse {
                ctx: &call,
                auth,
                recipient: recipient(&expected),
                purpose: purpose.clone(),
            },
            &mut consumer,
        ),
    )
    .await
    .map_err(|_| {
        errors(
            failure(DriverFailureCode::Deadline, DriverStage::BeforeRequest),
            &call,
        )
    })??;
    if !receipt_matches(&authentication, &expected, &purpose)
        || authentication.metadata.provider != metadata.provider
    {
        return Err(errors(
            failure(DriverFailureCode::InvalidReply, DriverStage::BeforeRequest),
            &call,
        ));
    }
    let password = consumer.finish()?;
    let session = PgSession::connect(
        request.endpoint,
        password,
        request.protection,
        request.requirement,
        request.limits,
        deadline,
    )
    .await
    .map_err(|error| errors(error, &call))?;
    // A successful handshake cannot extend a revoked/expired credential lease.
    // Keep the original session local until the actual lease authorizes again.
    let mut check = CheckConsumer {
        errors,
        call: &call,
        calls: 0,
    };
    let revalidation = timeout_at(
        deadline.into(),
        lease.with_builtin_consumer(
            BuiltinSecretUse {
                ctx: &call,
                auth,
                recipient: expected,
                purpose: purpose.clone(),
            },
            &mut check,
        ),
    )
    .await
    .map_err(|_| {
        errors(
            failure(DriverFailureCode::Deadline, DriverStage::Connecting),
            &call,
        )
    })??;
    if check.calls != 1
        || !receipt_matches(&revalidation, &authentication.recipient, &purpose)
        || revalidation.metadata.provider != authentication.metadata.provider
    {
        return Err(errors(
            failure(DriverFailureCode::InvalidReply, DriverStage::Connecting),
            &call,
        ));
    }
    Ok(CredentialConnection {
        session,
        authentication,
        revalidation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    fn call() -> CallContext {
        CallContext {
            correlation_id: StandardScalars.identity("original".into()).unwrap(),
            deadline: None,
            budget: ResourceBudget {
                limits: BTreeMap::new(),
            },
        }
    }
    // Publisher fixture only; production supplies the actual original-context
    // diagnostic mapping rather than this deliberately small assertion carrier.
    fn errors(failure: DriverFailure, _: &CallContext) -> PortError {
        PortError {
            code: match failure.code {
                DriverFailureCode::BudgetExceeded => ErrorCode::BudgetExceeded,
                DriverFailureCode::InvalidConfiguration => ErrorCode::InvalidInput,
                _ => ErrorCode::Internal,
            },
            diagnostics: vec![],
            retry: Retry::Never,
            phase: Phase::BeforeDispatch,
        }
    }
    #[test]
    fn bounded_password_copy_is_single_use_and_a_second_delivery_erases_the_first() {
        let call = call();
        let mut consumer = PasswordConsumer {
            errors: &errors,
            call: &call,
            password: None,
            accepted: false,
            rejected: None,
        };
        consumer
            .accept(SecretBytesView {
                bytes: b"private-password",
            })
            .unwrap();
        assert!(consumer.password.is_some());
        assert!(
            consumer
                .accept(SecretBytesView {
                    bytes: b"replacement"
                })
                .is_err()
        );
        assert!(consumer.password.is_none());
        assert!(consumer.finish().is_err());
    }
    #[test]
    fn invalid_oversized_and_missing_deliveries_never_return_a_password() {
        let call = call();
        for (bytes, expected) in [
            (vec![], ErrorCode::InvalidInput),
            (vec![b'a', 0, b'b'], ErrorCode::InvalidInput),
            (vec![b'x'; 32769], ErrorCode::BudgetExceeded),
        ] {
            let mut consumer = PasswordConsumer {
                errors: &errors,
                call: &call,
                password: None,
                accepted: false,
                rejected: None,
            };
            assert_eq!(
                consumer
                    .accept(SecretBytesView { bytes: &bytes })
                    .unwrap_err()
                    .code,
                expected
            );
            assert!(consumer.finish().is_err());
        }
        let consumer = PasswordConsumer {
            errors: &errors,
            call: &call,
            password: None,
            accepted: false,
            rejected: None,
        };
        assert!(consumer.finish().is_err());
    }
    #[test]
    fn revalidation_checks_delivery_once_without_copying_or_returning_material() {
        let call = call();
        let mut consumer = CheckConsumer {
            errors: &errors,
            call: &call,
            calls: 0,
        };
        consumer
            .accept(SecretBytesView {
                bytes: b"private-password",
            })
            .unwrap();
        assert!(
            consumer
                .accept(SecretBytesView {
                    bytes: b"private-password"
                })
                .is_err()
        );
        assert_eq!(consumer.calls, 2);
    }
}
