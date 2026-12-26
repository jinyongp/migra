#![cfg(feature = "native-crypto")]

use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{
        DriverLimits, Endpoint, Password, PgSession, Protection, QueryLimits, QueryValue,
        ServerRequirement, TlsTrust, TransactionEndFailure,
    },
    guard::DatabaseGuard,
    ledger::{
        AuthorityBootstrapOutcome, AuthorityIdentity, BootstrapDestination, BootstrapFailure,
        BootstrapMetadata, BootstrapMode, LedgerMutation, LedgerPreparation, LedgerRecordKey,
        LedgerRecordObservation, LedgerWriteOutcome,
    },
    sql::{Identifier, SchemaCommand, SqlBuildLimits, generate},
};
use migra_app::execution::{Digest, PhysicalTargetId, ScalarSemantics, StandardScalars};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

struct Fixture {
    port: u16,
    files: PathBuf,
    major: u16,
}

#[path = "first_migration/inspection.rs"]
mod inspection;

#[path = "first_migration/bootstrap_rewrite.rs"]
mod bootstrap_rewrite;

#[path = "first_migration/script.rs"]
mod script;

impl Fixture {
    fn from_runner() -> Self {
        let address = std::env::var("MIGRA_PG_FIXTURE_ADDRESS")
            .expect("fixture address from isolated test runner")
            .parse::<SocketAddrV4>()
            .expect("fixture address");
        assert_eq!(*address.ip(), Ipv4Addr::LOCALHOST);
        let files = std::env::var_os("MIGRA_PG_FIXTURE_FILES").expect("isolated fixture directory");
        let major = std::env::var("MIGRA_PG_FIXTURE_MAJOR")
            .expect("explicit fixture major")
            .parse::<u16>()
            .expect("numeric version");
        assert!([17, 18].contains(&major));
        Self {
            port: address.port(),
            files: Path::new(&files).to_owned(),
            major,
        }
    }

    fn server(&self) -> ServerRequirement {
        ServerRequirement {
            major: self.major,
            minimum_version_num: u32::from(self.major) * 10_000,
        }
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            address: Ipv4Addr::LOCALHOST.into(),
            port: self.port,
            server_name: "localhost".into(),
            database: "migra_fixture".into(),
            user: "migra_fixture".into(),
            application_name: "migra isolated migration test".into(),
            connect_timeout: Duration::from_secs(5),
        }
    }

    async fn connect(&self, deadline: Instant) -> PgSession {
        let trust = TlsTrust::new(
            vec![std::fs::read(self.files.join("ca.der")).expect("fixture certificate")],
            builtin_provider(),
        )
        .expect("fixture trust");
        self.connect_over(Protection::Tls(trust), deadline).await
    }

    async fn connect_over(&self, protection: Protection, deadline: Instant) -> PgSession {
        PgSession::connect(
            self.endpoint(),
            Password::new(std::fs::read(self.files.join("password")).expect("fixture password"))
                .expect("valid fixture password"),
            protection,
            self.server(),
            DriverLimits {
                statement_bytes: 16 * 1024,
                parameters: 32,
                columns: 16,
                response_frame_bytes: 1024 * 1024,
                response_bytes: 8 * 1024 * 1024,
            },
            deadline,
        )
        .await
        .expect("connect to private PostgreSQL")
    }

    async fn expected_database(&self, deadline: Instant) -> PhysicalTargetId {
        let mut session = self.connect(deadline).await;
        let statement = session.prepare(
            "SELECT c.system_identifier, d.oid::bigint FROM pg_catalog.pg_control_system() c, pg_catalog.pg_database d WHERE d.datname = 'migra_fixture'",
            &[], deadline,
        ).await.unwrap();
        let reply = session
            .query(
                &statement,
                &[],
                QueryLimits {
                    rows: 1,
                    cell_bytes: 8,
                    total_bytes: 2048,
                },
                deadline,
            )
            .await
            .unwrap();
        let [row] = reply.rows() else {
            panic!("fixture database must exist");
        };
        let [QueryValue::Int64(cluster), QueryValue::Int64(database)] = row.as_slice() else {
            panic!("fixture database must have an identity");
        };
        let bytes = [
            cluster.to_be_bytes().as_slice(),
            u32::try_from(*database).unwrap().to_be_bytes().as_slice(),
        ]
        .concat();
        let hash =
            migra_contracts::codec::domain_digest("migra/postgresql-database-identity/1", &bytes)
                .unwrap();
        StandardScalars
            .identity(format!(
                "postgresql:{}",
                hash.0.strip_prefix("sha256:").unwrap()
            ))
            .unwrap()
    }

    async fn guard(&self, deadline: Instant) -> DatabaseGuard {
        let Some(writer) = DatabaseGuard::acquire(self.connect(deadline).await, deadline)
            .await
            .expect("take writer guard")
        else {
            panic!("isolated database must have no competing writer")
        };
        writer
    }
}

fn digest(domain: &str, bytes: &[u8]) -> Digest {
    migra_contracts::raw_core::digest(
        &migra_contracts::codec::domain_digest(domain, bytes).expect("fixture meaning"),
        domain,
    )
    .expect("fixture digest")
}

fn bootstrap_failure(failure: BootstrapFailure) -> ! {
    match failure {
        BootstrapFailure::Driver(error) => panic!("ledger request failed: {error:?}"),
        BootstrapFailure::Finalization(
            TransactionEndFailure::NotSent { failure, .. }
            | TransactionEndFailure::Rejected { failure, .. }
            | TransactionEndFailure::Unknown { failure, .. },
        ) => panic!("ledger finalization failed: {failure:?}"),
    }
}

#[test]
#[ignore = "devtools run test:postgres-first-migration provisions an isolated TLS database"]
fn schema_effect_and_original_result_survive_new_sessions() {
    let fixture = Fixture::from_runner();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(scenario(fixture));
}

async fn scenario(fixture: Fixture) {
    let deadline = Instant::now() + Duration::from_secs(25);
    let endpoint = fixture.endpoint();
    let schemas = ["public".into()];
    let physical = fixture.expected_database(deadline).await;
    let mut writer = fixture.guard(deadline).await;
    assert!(
        DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
            .await
            .expect("probe competing writer")
            .is_none()
    );

    let bootstrap = BootstrapMetadata {
        physical_target_id: physical,
        target_incarnation: StandardScalars
            .identity("fixture-incarnation".into())
            .unwrap(),
        request_id: StandardScalars
            .identity("fixture-bootstrap".into())
            .unwrap(),
        meaning_digest: digest("fixture/bootstrap", b"first migration database"),
        record: b"fixture bootstrap record".to_vec(),
    };
    let authority = AuthorityIdentity {
        physical_target_id: bootstrap.physical_target_id.clone(),
        target_incarnation: bootstrap.target_incarnation.clone(),
    };
    let mut wrong_identity = bootstrap.clone();
    wrong_identity.physical_target_id = StandardScalars.identity("other-database".into()).unwrap();
    let destination = |mode| BootstrapDestination {
        endpoint: &endpoint,
        required_schemas: &schemas,
        mode,
        adoption: None,
        evidence: None,
    };
    assert!(matches!(
        writer
            .bootstrap_authority_metadata(
                destination(BootstrapMode::Create),
                wrong_identity,
                async { Ok(()) },
                deadline
            )
            .await,
        AuthorityBootstrapOutcome::IdentityMismatch
    ));
    assert!(matches!(
        writer
            .bootstrap_authority_metadata(
                BootstrapDestination {
                    endpoint: &endpoint,
                    required_schemas: &["missing_scope".into()],
                    mode: BootstrapMode::Create,
                    adoption: None,
                    evidence: None,
                },
                bootstrap.clone(),
                async { Ok(()) },
                deadline
            )
            .await,
        AuthorityBootstrapOutcome::ScopeMismatch
    ));
    match writer
        .bootstrap_authority_metadata(
            destination(BootstrapMode::Create),
            bootstrap.clone(),
            async { Ok(()) },
            deadline,
        )
        .await
    {
        AuthorityBootstrapOutcome::Created(value) => assert_eq!(value.revision, 1),
        AuthorityBootstrapOutcome::NotSent { failure, .. }
        | AuthorityBootstrapOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
        _ => panic!("fixture must create metadata exactly once"),
    }

    let statement = generate(
        SchemaCommand::CreateSchema {
            name: Identifier::new("first_change".into()).unwrap(),
        },
        SqlBuildLimits {
            statement_bytes: 1024,
            columns: 16,
        },
    )
    .expect("generate first schema change");
    let request = LedgerMutation {
        request_id: StandardScalars.identity("fixture-apply".into()).unwrap(),
        meaning_digest: digest("fixture/apply", statement.sql().as_bytes()),
        authority,
        expected_authority_revision: 1,
        key: LedgerRecordKey::Effect {
            run_id: StandardScalars.identity("fixture-run".into()).unwrap(),
            effect_id: StandardScalars.identity("fixture-effect".into()).unwrap(),
        },
        expected_record_revision: None,
        record: b"fixture effect result".to_vec(),
    };
    let LedgerPreparation::Ready(mut prepared) = writer
        .prepare_ledger_mutation(request.clone(), deadline)
        .await
        .expect("prepare original before dispatch")
    else {
        panic!("first request must be new")
    };
    prepared
        .execute_schema(&statement, deadline)
        .await
        .expect("execute typed PostgreSQL schema change");
    let receipt = match prepared.commit(deadline).await {
        LedgerWriteOutcome::Committed(receipt) => receipt,
        LedgerWriteOutcome::NotCommitted { failure, .. }
        | LedgerWriteOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
    };
    assert_eq!(receipt.record_revision, 1);
    assert_eq!(receipt.authority_revision, 2);
    writer
        .release(deadline)
        .await
        .expect("release writer guard");

    let Some(mut replay_writer) = DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
        .await
        .expect("reopen writer")
    else {
        panic!("original guard was released")
    };
    match replay_writer
        .bootstrap_authority_metadata(
            destination(BootstrapMode::Recover),
            bootstrap.clone(),
            async { panic!("recovery cannot authorize creation") },
            deadline,
        )
        .await
    {
        AuthorityBootstrapOutcome::Existing(metadata) => {
            assert_eq!(metadata.revision, 2);
            assert!(metadata.bootstrap == bootstrap);
        }
        _ => panic!("an identical bootstrap returns the original creation record"),
    }
    let replay = match replay_writer
        .prepare_ledger_mutation(request.clone(), deadline)
        .await
        .expect("same request with original revisions")
    {
        LedgerPreparation::Original(replay) => replay,
        LedgerPreparation::Ready(_) => panic!("replay must not expose another dispatch"),
        LedgerPreparation::Conflict | LedgerPreparation::Busy => {
            panic!("identical request must restore original result")
        }
    };
    assert_eq!(replay.record, receipt.record);
    assert_eq!(replay.record_revision, receipt.record_revision);
    assert_eq!(replay.authority_revision, receipt.authority_revision);
    let mut changed = request.clone();
    changed.meaning_digest = digest("fixture/apply", b"other operation");
    assert!(matches!(
        replay_writer
            .prepare_ledger_mutation(changed, deadline)
            .await
            .expect("changed meaning"),
        LedgerPreparation::Conflict
    ));

    let rejected = LedgerMutation {
        request_id: StandardScalars
            .identity("fixture-rejected-effect".into())
            .unwrap(),
        expected_authority_revision: 2,
        key: LedgerRecordKey::Effect {
            run_id: StandardScalars.identity("fixture-run".into()).unwrap(),
            effect_id: StandardScalars
                .identity("fixture-rejected-effect".into())
                .unwrap(),
        },
        ..request.clone()
    };
    let LedgerPreparation::Ready(mut pending) = replay_writer
        .prepare_ledger_mutation(rejected.clone(), deadline)
        .await
        .expect("prepare failure fixture")
    else {
        panic!("failure fixture was not prepared");
    };
    assert!(pending.execute_schema(&statement, deadline).await.is_err());
    assert!(matches!(
        pending.commit(deadline).await,
        LedgerWriteOutcome::NotCommitted { original, rollback_failure: None, .. }
            if original.request_id == rejected.request_id
    ));

    let mut observer = fixture.connect(deadline).await;
    let failed_receipt = observer
        .read_ledger_record(&rejected.authority, &rejected.key, deadline)
        .await
        .unwrap_or_else(|failure| bootstrap_failure(failure));
    assert!(matches!(
        failed_receipt,
        LedgerRecordObservation::AbsentCurrentIndex {
            observed_authority_revision: 2
        }
    ));
    let state = observer
        .read_ledger_record(&request.authority, &request.key, deadline)
        .await
        .unwrap_or_else(|failure| bootstrap_failure(failure));
    assert!(matches!(
        state,
        LedgerRecordObservation::Found {
            record_revision: 1, observed_authority_revision: 2, record
        } if record == request.record
    ));
    let lookup = observer
        .prepare(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'first_change')",
            &[],
            deadline,
        )
        .await
        .expect("inspect schema independently");
    let query = observer
        .query(
            &lookup,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 8,
                total_bytes: 128,
            },
            deadline,
        )
        .await
        .expect("observe persisted DDL");
    assert!(
        matches!(query.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)])),
        "committed schema must exist after the original session is closed"
    );
    loopback(&fixture, &mut observer, deadline).await;
}

/// A plaintext session to this machine is canceled like one over TLS.
async fn loopback(fixture: &Fixture, observer: &mut PgSession, deadline: Instant) {
    async fn holds(session: &mut PgSession, sql: &str, deadline: Instant) -> bool {
        let statement = session.prepare(sql, &[], deadline).await.expect("prepare");
        let limits = QueryLimits {
            rows: 1,
            cell_bytes: 8,
            total_bytes: 128,
        };
        let reply = session.query(&statement, &[], limits, deadline).await;
        let reply = reply.expect("one answer");
        matches!(reply.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]))
    }
    let encrypted =
        "SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()";
    let sleeping = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity \
         WHERE wait_event = 'PgSleep')";
    assert!(holds(observer, encrypted, deadline).await);
    let mut session = fixture.connect_over(Protection::Loopback, deadline).await;
    assert!(!holds(&mut session, encrypted, deadline).await);
    let control = session.control();
    let sleep = "SELECT pg_catalog.pg_sleep(60) IS NULL";
    let statement = session.prepare(sleep, &[], deadline).await.expect("sleep");
    let slept = tokio::spawn(async move {
        let limits = QueryLimits {
            rows: 1,
            cell_bytes: 8,
            total_bytes: 128,
        };
        let reply = session.query(&statement, &[], limits, deadline).await;
        reply.is_err()
    });
    while !holds(observer, sleeping, deadline).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(control.cancel(deadline).await.is_ok());
    assert!(slept.await.unwrap());
    // Without the request, the server would go on sleeping.
    while holds(observer, sleeping, deadline).await {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
