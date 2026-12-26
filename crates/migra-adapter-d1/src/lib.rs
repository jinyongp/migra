#![forbid(unsafe_code)]
//! An exact account/database endpoint. Every write is a single REST batch.
use migra_app::{
    execution::{
        BuiltinSecretConsumer, BuiltinSecretRecipient, BuiltinSecretUse, CredentialLease,
        SecretBytesView, SecretPurpose,
    },
    foundation::{CallContext, PortError},
};
use migra_sqlite_schema::{BatchResult, Failure, Row, Statement, Transport};
use serde::{Deserialize, Serialize};
use std::{io::Read, time::Duration};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub account_id: String,
    pub database_id: String,
}

impl Database {
    pub fn valid(&self) -> bool {
        hex(&self.account_id, 32)
            && self.database_id.len() == 36
            && self
                .database_id
                .split('-')
                .map(str::len)
                .eq([8, 4, 4, 4, 12])
            && self
                .database_id
                .split('-')
                .all(|part| hex(part, part.len()))
    }
}

fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub struct D1 {
    url: String,
    bearer: Zeroizing<String>,
}

impl D1 {
    pub async fn from_lease(
        database: &Database,
        credential: &mut CredentialLease<'_>,
        ctx: &CallContext,
        recipient: BuiltinSecretRecipient,
        purpose: SecretPurpose,
        invalid: impl Fn() -> PortError + Send,
    ) -> Result<Self, PortError> {
        let mut consumer = BearerConsumer {
            database,
            transport: None,
            invalid,
        };
        credential
            .lease
            .with_builtin_consumer(
                BuiltinSecretUse {
                    ctx,
                    auth: credential.auth,
                    recipient,
                    purpose,
                },
                &mut consumer,
            )
            .await?;
        consumer.transport.ok_or_else(consumer.invalid)
    }

    pub fn new(database: &Database, token: &str) -> Option<Self> {
        let token = token.trim();
        if !database.valid()
            || token.is_empty()
            || token.len() > 4096
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        Some(Self {
            url: format!(
                "{}/client/v4/accounts/{}/d1/database/{}/query",
                origin(),
                database.account_id,
                database.database_id
            ),
            bearer: Zeroizing::new(format!("Bearer {token}")),
        })
    }
}

/// The service address. Only `test-origin` builds can point a journey at a
/// local stand-in; released builds have no such setting.
fn origin() -> String {
    #[cfg(feature = "test-origin")]
    if let Ok(origin) = std::env::var("MIGRA_ATOMIC_D1_ORIGIN") {
        return origin;
    }
    "https://api.cloudflare.com".into()
}

struct BearerConsumer<'a, E> {
    database: &'a Database,
    transport: Option<D1>,
    invalid: E,
}

impl<E: Fn() -> PortError + Send> BuiltinSecretConsumer for BearerConsumer<'_, E> {
    fn accept(&mut self, secret: SecretBytesView<'_>) -> Result<(), PortError> {
        let token = std::str::from_utf8(secret.bytes).map_err(|_| (self.invalid)())?;
        self.transport = Some(D1::new(self.database, token).ok_or_else(&self.invalid)?);
        Ok(())
    }
}

#[derive(Deserialize)]
struct Response {
    success: bool,
    #[serde(default)]
    result: Option<Vec<Query>>,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Deserialize)]
struct Query {
    success: bool,
    #[serde(default)]
    results: Vec<Row>,
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct Meta {
    served_by_primary: Option<bool>,
}

#[derive(Deserialize)]
struct ApiError {
    code: Option<u64>,
    message: String,
}

impl Transport for D1 {
    fn query(
        &self,
        batch: &[Statement],
        _: bool,
        timeout: Duration,
    ) -> Result<BatchResult, Failure> {
        if timeout.is_zero() || batch.is_empty() || !batch.iter().all(Statement::within_limits) {
            return Err(Failure::Limit);
        }
        let data = serde_json::to_vec(&serde_json::json!({"batch": batch}))
            .map_err(|_| Failure::BeforeDispatch)?;
        if data.len() > migra_sqlite_schema::MAX_REQUEST_BYTES {
            return Err(Failure::Limit);
        }
        // A fresh agent prevents reuse/retry of a stale pooled connection.
        // Redirects and ambient proxies cannot redirect the bearer or effect.
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(!cfg!(feature = "test-origin"))
            .proxy(None)
            .tls_config(tls)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .build()
            .into();
        let response = agent
            .post(&self.url)
            .header("authorization", self.bearer.as_str())
            .header("content-type", "application/json")
            .send(data.as_slice())
            .map_err(|_| Failure::Indeterminate)?;
        let status = response.status().as_u16();
        if matches!(status, 401 | 403) {
            return Err(Failure::SignIn);
        }
        if !(200..300).contains(&status) && status != 400 {
            return Err(Failure::Indeterminate);
        }
        let mut bytes = Vec::new();
        const MAX: u64 = 4 * 1024 * 1024;
        response
            .into_body()
            .into_reader()
            .take(MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Failure::Indeterminate)?;
        if bytes.len() > MAX as usize {
            return Err(Failure::InvalidResult);
        }
        decode_batch(status, &bytes, batch.len())
    }
}

fn decode_batch(status: u16, body: &[u8], expected: usize) -> Result<BatchResult, Failure> {
    let decoded: Response = serde_json::from_slice(body).map_err(|_| Failure::Indeterminate)?;
    if !decoded.success {
        // D1 reports SQLite statement errors as a bad request with code 7500.
        // A gateway/server failure can arrive after the original batch committed.
        if status == 400
            && decoded.errors.iter().any(|error| {
                error.code == Some(7500) && error.message.contains(": SQLITE_CONSTRAINT")
            })
        {
            return Err(Failure::RolledBack);
        }
        return Err(Failure::Indeterminate);
    }
    let results = decoded
        .result
        .filter(|results| (200..300).contains(&status) && results.len() == expected)
        .ok_or(Failure::InvalidResult)?;
    if results.iter().any(|query| {
        !query.success || query.meta.as_ref().and_then(|meta| meta.served_by_primary) == Some(false)
    }) {
        return Err(Failure::Indeterminate);
    }
    Ok(results.into_iter().map(|query| query.results).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONSTRAINT_ERROR: &[u8] = br#"{"success":false,"errors":[{"code":7500,"message":"CHECK constraint failed: id = 1: SQLITE_CONSTRAINT (extended: SQLITE_CONSTRAINT_CHECK)"}]}"#;

    #[test]
    fn a_server_error_does_not_establish_rollback() {
        assert_eq!(
            decode_batch(400, CONSTRAINT_ERROR, 2),
            Err(Failure::RolledBack)
        );
        assert_eq!(
            decode_batch(503, CONSTRAINT_ERROR, 2),
            Err(Failure::Indeterminate)
        );
        assert_eq!(
            decode_batch(200, CONSTRAINT_ERROR, 2),
            Err(Failure::Indeterminate)
        );
    }

    #[test]
    fn constraint_text_in_an_unclassified_error_does_not_establish_rollback() {
        let body = br#"{"success":false,"errors":[{"code":1000,"message":"upstream: SQLITE_CONSTRAINT"}]}"#;
        assert_eq!(decode_batch(400, body, 2), Err(Failure::Indeterminate));
    }
}
