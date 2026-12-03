#![cfg(feature = "native-crypto")]

use migra_adapter_postgres::{
    crypto::builtin_provider,
    driver::{
        DriverLimits, Endpoint, Password, PgSession, QueryLimits, QueryValue, ServerRequirement,
        TlsTrust, TransactionEndFailure,
    },
    guard::{DatabaseGuard, GuardAcquisition},
    ledger::{
        AuthorityBootstrapOutcome, AuthorityIdentity, BootstrapFailure, BootstrapMetadata,
        LedgerMutation, LedgerPreparation, LedgerRecordKey, LedgerRecordObservation,
        LedgerWriteOutcome,
    },
    sql::{Identifier, SchemaCommand, SqlBuildLimits, generate},
};
use migra_app::execution::{Digest, ScalarSemantics, StandardScalars};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

struct Fixture {
    port: u16,
    files: PathBuf,
}

#[path = "first_migration/inspection.rs"]
mod inspection;

impl Fixture {
    async fn connect(&self, deadline: Instant) -> PgSession {
        let trust = TlsTrust::new(
            vec![std::fs::read(self.files.join("ca.der")).expect("fixture certificate")],
            builtin_provider(),
        )
        .expect("fixture trust");
        PgSession::connect(
            Endpoint {
                address: Ipv4Addr::LOCALHOST.into(),
                port: self.port,
                server_name: "localhost".into(),
                database: "migra_fixture".into(),
                user: "migra_fixture".into(),
                application_name: "migra isolated migration test".into(),
                connect_timeout: Duration::from_secs(5),
            },
            Password::new(std::fs::read(self.files.join("password")).expect("fixture password"))
                .expect("valid fixture password"),
            trust,
            ServerRequirement {
                major: 18,
                minimum_version_num: 180000,
            },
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
        .expect("connect to private PG18 over TLS")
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
    let address = std::env::var("MIGRA_PG_FIXTURE_ADDRESS")
        .expect("fixture address from isolated test runner")
        .parse::<SocketAddrV4>()
        .expect("fixture address");
    assert_eq!(*address.ip(), Ipv4Addr::LOCALHOST);
    let files = std::env::var_os("MIGRA_PG_FIXTURE_FILES").expect("isolated fixture directory");
    let fixture = Fixture {
        port: address.port(),
        files: Path::new(&files).to_owned(),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(scenario(fixture));
}

async fn scenario(fixture: Fixture) {
    let deadline = Instant::now() + Duration::from_secs(25);
    let GuardAcquisition::Acquired(mut writer) =
        DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
            .await
            .expect("take writer guard")
    else {
        panic!("fresh database must have no competing writer")
    };
    assert!(matches!(
        DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
            .await
            .expect("probe competing writer"),
        GuardAcquisition::Busy
    ));

    let bootstrap = BootstrapMetadata {
        physical_target_id: StandardScalars.identity("fixture-database".into()).unwrap(),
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
    match writer
        .bootstrap_authority_metadata(bootstrap, deadline)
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
        LedgerWriteOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
    };
    assert_eq!(receipt.record_revision, 1);
    assert_eq!(receipt.authority_revision, 2);
    writer
        .release(deadline)
        .await
        .expect("release writer guard");

    let GuardAcquisition::Acquired(mut replay_writer) =
        DatabaseGuard::acquire(fixture.connect(deadline).await, deadline)
            .await
            .expect("reopen writer")
    else {
        panic!("original guard was released")
    };
    let replay = match replay_writer
        .prepare_ledger_mutation(request.clone(), deadline)
        .await
        .expect("same request with original revisions")
    {
        LedgerPreparation::Original(replay) => replay,
        LedgerPreparation::Ready(_) => panic!("replay must not expose another dispatch"),
        LedgerPreparation::Conflict => panic!("identical request must restore original result"),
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

    let mut observer = fixture.connect(deadline).await;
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
}
