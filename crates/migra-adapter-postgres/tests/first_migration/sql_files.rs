//! SQL files run on a real server and recorded in the history of the tool that
//! wrote them, or refused without a trace.
use super::{
    adoption::{ledger, run},
    *,
};
use crate::bootstrap_failure;
use migra_adapter_postgres::{
    catalog,
    driver::PgSession,
    history::{AdoptionExpectation, AllowedLedger},
    ledger::{
        AuthorityBootstrapOutcome, BootstrapDestination, FileRecord, FileRefusal, FileState,
        FileStep, RecordedValue, SqlFile, SqlFileBefore, SqlFileFailure,
    },
};

const TOOL_LOCK: i64 = 42;

const SETUP: &[&str] = &[
    // Files see what the role starts with, not what reading a history sets.
    "ALTER ROLE migra_fixture SET timezone = 'Asia/Seoul'",
    "CREATE SCHEMA app",
    "CREATE SCHEMA ops",
    "CREATE SCHEMA other",
    "CREATE TABLE ops.schema_version (version integer NOT NULL)",
    "INSERT INTO ops.schema_version VALUES (3)",
    "CREATE TABLE public.applied (id serial PRIMARY KEY, name text NOT NULL UNIQUE, \
     checksum bytea, ok boolean NOT NULL, at timestamp NOT NULL)",
    "INSERT INTO public.applied (name, checksum, ok, at) VALUES ('001_a.sql', '\\x01', true, now())",
    "CREATE TABLE public.items (id integer PRIMARY KEY)",
    "INSERT INTO public.items VALUES (1)",
    "CREATE TABLE other.t (id integer PRIMARY KEY)",
    "CREATE SEQUENCE other.s",
    "CREATE FUNCTION other.touch() RETURNS integer LANGUAGE plpgsql \
     AS $$BEGIN INSERT INTO other.t VALUES (1); RETURN 1; END$$",
    "CREATE FUNCTION other.log() RETURNS trigger LANGUAGE plpgsql \
     AS $$BEGIN INSERT INTO other.t VALUES (2); RETURN NEW; END$$",
    "CREATE FUNCTION other.skew() RETURNS trigger LANGUAGE plpgsql \
     AS $$BEGIN NEW.version := 7; RETURN NEW; END$$",
];

enum Attempt {
    Conflict,
    Replayed(i64),
    Failed(SqlFileFailure),
    Committed(i64),
}

struct Harness<'a> {
    fixture: &'a Fixture,
    codec: PostgresRecordCodec,
    context: BootstrapContext,
    authority: AuthorityIdentity,
    schemas: Vec<String>,
    deadline: Instant,
}

impl Harness<'_> {
    async fn attempt(
        &self,
        request: &str,
        revision: i64,
        before: &SqlFileBefore,
        record: &FileRecord,
        statements: &[&str],
        limit: Duration,
    ) -> Attempt {
        // A connection given up while a statement runs keeps its lock until
        // the statement ends.
        let mut guard = loop {
            let session = self.fixture.connect(self.deadline).await;
            match DatabaseGuard::acquire(session, self.deadline)
                .await
                .unwrap()
            {
                Some(guard) => break guard,
                None => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        };
        let attempt = self
            .run(
                &mut guard, request, revision, before, record, statements, limit,
            )
            .await;
        let released = guard.release(self.deadline).await;
        assert!(released.is_ok() || matches!(attempt, Attempt::Failed(_)));
        attempt
    }

    #[expect(clippy::too_many_arguments, reason = "one call of the harness")]
    async fn run(
        &self,
        guard: &mut DatabaseGuard,
        request: &str,
        revision: i64,
        before: &SqlFileBefore,
        record: &FileRecord,
        statements: &[&str],
        limit: Duration,
    ) -> Attempt {
        let deadline = self.deadline;
        let endpoint = self.fixture.endpoint();
        let mutation = LedgerMutation {
            request_id: id(request),
            meaning_digest: digest("fixture/meaning", request.as_bytes()),
            authority: self.authority.clone(),
            expected_authority_revision: revision,
            key: LedgerRecordKey::Effect {
                run_id: id(request),
                effect_id: id("sql"),
            },
            expected_record_revision: None,
            record: request.as_bytes().to_vec(),
        };
        let prepared = guard
            .prepare_scoped_sql_file(
                mutation,
                ScopedLedgerTarget {
                    endpoint: &endpoint,
                    context: &self.context,
                    scope: &artifact("scope"),
                    schemas: &self.schemas,
                    absent_relations: &[],
                    codec: &self.codec,
                },
                before.clone(),
                deadline,
            )
            .await
            .unwrap_or_else(|error| panic!("{request}: {error:?}"));
        let mut pending = match prepared {
            LedgerPreparation::Conflict => return Attempt::Conflict,
            LedgerPreparation::Original(receipt) => {
                return Attempt::Replayed(receipt.authority_revision);
            }
            LedgerPreparation::Ready(pending) => pending,
        };
        let file = SqlFile {
            statements,
            search_path: &["public".into(), "app".into()],
            record,
        };
        if let Err(failure) = pending.apply_sql_file(&file, Instant::now() + limit).await {
            // A mutation whose file did not finish can never be committed.
            assert!(matches!(
                pending.commit(deadline).await,
                LedgerWriteOutcome::NotCommitted { .. }
            ));
            return Attempt::Failed(failure);
        }
        match pending.commit(deadline).await {
            LedgerWriteOutcome::Committed(receipt) => {
                Attempt::Committed(receipt.authority_revision)
            }
            LedgerWriteOutcome::NotCommitted { failure, .. }
            | LedgerWriteOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
        }
    }

    /// The schema and one history as they are now.
    async fn observe(&self, spec: &LedgerObservationSpec) -> (serde_json::Value, ObservedLedger) {
        let authority = TestAuthority::new(None);
        let auth = authority.issuer.issue_authorization(true);
        let secrets = Arc::new(HandleIssuer::create());
        let secret_auth = secrets.issue_authorization(());
        let clock = |_: &CallContext| Ok(stamp().observed_at);
        let call = CallContext {
            correlation_id: id("sql-files"),
            deadline: Some(self.deadline),
            budget: ResourceBudget {
                limits: Default::default(),
            },
        };
        let mut target = target();
        target.expected_identity = Some(ObservedTargetIdentity::Database {
            physical_target_id: self.authority.physical_target_id.clone(),
            target_incarnation: Some(self.authority.target_incarnation.clone()),
            authority_presence: AuthorityPresence::Present,
        });
        let mut registered = registration(self.fixture, &target);
        registered.limits.statement_bytes = 64 * 1024;
        let scope = registered.scope.as_mut().unwrap();
        scope.schemas = self.schemas.clone();
        scope.ledgers = allowed();
        scope.authority_context = Some(self.context.clone());
        let inspector =
            PostgresInspector::new(registered, &authority, &self.codec, &clock, &issue).unwrap();
        let lease = || {
            Some(CredentialLease {
                auth: &secret_auth,
                lease: Box::new(FixtureLease {
                    issuer: Arc::clone(&secrets),
                    provider: artifact("credentials"),
                    purpose: credential_purpose(&authority.actor, &target),
                    password: Zeroizing::new(
                        std::fs::read(self.fixture.files.join("password")).unwrap(),
                    ),
                    closed: Arc::new(AtomicUsize::new(0)),
                }),
            })
        };
        let snapshot = inspector
            .inspect_database(
                InspectRequest {
                    ctx: &call,
                    auth: &auth,
                    actor: &authority.actor,
                    credential: lease(),
                    target: target.clone(),
                    include_scope: true,
                    requested_facts: vec![],
                },
                true,
            )
            .await
            .unwrap()
            .catalog
            .expect("catalog of the confirmed database");
        let report = inspector
            .observe_ledgers(LedgerObservationRequest {
                ctx: &call,
                auth: &auth,
                actor: &authority.actor,
                target: target.clone(),
                ledgers: vec![spec.clone()],
                record_check: false,
                credential: lease(),
            })
            .await
            .unwrap();
        (snapshot, report.ledgers.into_iter().next().unwrap())
    }

    async fn before(
        &self,
        spec: &LedgerObservationSpec,
        others: &[(&str, &str)],
        lock: Option<i64>,
    ) -> SqlFileBefore {
        let (snapshot, observed) = self.observe(spec).await;
        SqlFileBefore {
            adopted: AdoptionExpectation {
                catalog: snapshot,
                ledgers: vec![(spec.clone(), observed)],
                allowed: allowed(),
                others: others
                    .iter()
                    .map(|(schema, table)| ((*schema).into(), (*table).into()))
                    .collect(),
            },
            lock,
        }
    }
}

fn allowed() -> Vec<AllowedLedger> {
    vec![AllowedLedger {
        schema: "ops".into(),
        table: "schema_version".into(),
        columns: vec!["version".into()],
    }]
}

async fn truth(session: &mut PgSession, sql: &str, deadline: Instant) -> bool {
    let statement = session.prepare(sql, &[], deadline).await.unwrap();
    let limits = QueryLimits {
        rows: 1,
        cell_bytes: 8,
        total_bytes: 256,
    };
    let reply = session
        .query(&statement, &[], limits, deadline)
        .await
        .unwrap();
    matches!(reply.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]))
}

#[test]
#[ignore = "devtools run test:postgres-sql-files provisions an isolated TLS database"]
fn files_run_with_their_record_or_leave_nothing() {
    let fixture = Fixture::from_runner();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(scenario(fixture));
}

async fn scenario(fixture: Fixture) {
    let deadline = Instant::now() + Duration::from_secs(55);
    let mut admin = fixture.connect(deadline).await;
    for sql in SETUP {
        run(&mut admin, sql, deadline).await;
    }
    let physical = fixture.expected_database(deadline).await;
    let context = BootstrapContext {
        project_id: id("fixture-project"),
        scope_id: id("fixture-scope"),
        graph_id: None,
    };
    let codec = record_codec();
    let metadata = codec
        .freeze_bootstrap(&BootstrapRecord {
            binding: BootstrapBinding {
                target: target(),
                observed_physical_target_id: physical.clone(),
                intended_incarnation: id("initial-incarnation"),
                context: context.clone(),
                candidate: artifact("candidate"),
                plan: artifact("metadata-plan"),
                request_id: id("original-bootstrap"),
                meaning_digest: digest("fixture/meaning", b"fixed original bootstrap"),
            },
            physical_target_id: physical.clone(),
            target_incarnation: id("initial-incarnation"),
            run_id: id("original-bootstrap-run"),
            creation_receipt: artifact("original creation receipt"),
            authority_revision: StandardScalars.revision("1".into()).unwrap(),
            created_at: stamp().observed_at,
        })
        .unwrap();
    let harness = Harness {
        fixture: &fixture,
        codec,
        context,
        authority: AuthorityIdentity {
            physical_target_id: physical,
            target_incarnation: id("initial-incarnation"),
        },
        schemas: vec!["public".into(), "app".into()],
        deadline,
    };
    let mut guard = fixture.guard(deadline).await;
    let created = guard
        .bootstrap_authority_metadata(
            BootstrapDestination {
                endpoint: &fixture.endpoint(),
                required_schemas: &harness.schemas,
                mode: BootstrapMode::Create,
                adoption: None,
            },
            metadata,
            async { Ok(()) },
            deadline,
        )
        .await;
    assert!(matches!(created, AuthorityBootstrapOutcome::Created(_)));
    guard.release(deadline).await.unwrap();

    let versions = ledger(
        "ops",
        "schema_version",
        &[("version", LedgerScalar::Integer)],
        &["version"],
    );
    let before = harness
        .before(&versions, &[("public", "applied")], Some(TOOL_LOCK))
        .await;
    let advance = FileRecord::Advance {
        column: "version".into(),
        version: "004".into(),
    };
    let limit = Duration::from_secs(20);

    // Each of these leaves the database as it was.
    let relation = |name: &str| SqlFileFailure::Refused(FileRefusal::OutsideRelation(name.into()));
    let written = |name: &str| SqlFileFailure::Refused(FileRefusal::History(name.into()));
    let definition = SqlFileFailure::Refused(FileRefusal::OutsideDefinition);
    for (number, (statements, expected)) in [
        (&["INSERT INTO other.t VALUES (1)"][..], relation("other.t")),
        (
            &["DO $$BEGIN PERFORM other.touch(); END$$"],
            relation("other.t"),
        ),
        (&["SELECT nextval('other.s')"], relation("other.s")),
        (
            &["CREATE TABLE app.c (id integer REFERENCES other.t)"],
            relation("other.t"),
        ),
        (
            &["UPDATE _migra.authority SET revision = revision"],
            relation("_migra.authority"),
        ),
        (
            &["CREATE FUNCTION other.f() RETURNS integer LANGUAGE sql AS 'SELECT 1'"],
            definition.clone(),
        ),
        (&["DROP TABLE other.t"], definition.clone()),
        (
            &["DO $$BEGIN CREATE SCHEMA more; END$$"],
            definition.clone(),
        ),
        (
            &["UPDATE ops.schema_version SET version = 4"],
            written("ops.schema_version"),
        ),
        (&["DELETE FROM applied"], written("public.applied")),
        (
            &["SELECT pg_advisory_unlock_all()"],
            SqlFileFailure::Refused(FileRefusal::Lock),
        ),
        (
            &["DO $$BEGIN DROP SCHEMA app; END$$"],
            SqlFileFailure::Refused(FileRefusal::Schema),
        ),
        (
            &["CREATE AGGREGATE total(integer) (SFUNC = int4pl, STYPE = integer)"],
            SqlFileFailure::Refused(FileRefusal::UnsupportedObject(
                "public.total(integer)".into(),
            )),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let request = format!("refused-{number}");
        let attempt = harness
            .attempt(&request, 1, &before, &advance, statements, limit)
            .await;
        assert!(
            matches!(&attempt, Attempt::Failed(failure) if *failure == expected),
            "{statements:?}: {}",
            match &attempt {
                Attempt::Failed(failure) => format!("{failure:?}"),
                Attempt::Committed(_) => "committed".into(),
                _ => "not started".into(),
            }
        );
    }
    for (request, statements, step, state) in [
        (
            "second-statement",
            &["CREATE TABLE left_over ()", "SELECT 1 / 0"][..],
            FileStep::Statement(1),
            "22012",
        ),
        (
            "grant",
            &[
                "ALTER TABLE items ADD COLUMN extra integer",
                "SET ROLE pg_signal_backend",
                "GRANT SELECT (extra) ON items TO PUBLIC",
            ],
            FileStep::Statement(2),
            "42501",
        ),
        (
            "two-in-one",
            &["SELECT 1; SELECT 2"],
            FileStep::Statement(0),
            "42601",
        ),
        (
            "parameter",
            &["SELECT $1::integer"],
            FileStep::Statement(0),
            "42P02",
        ),
        (
            "deferred",
            &[
                "CREATE TABLE left_over (id integer REFERENCES items DEFERRABLE INITIALLY DEFERRED)",
                "INSERT INTO left_over VALUES (99)",
            ],
            FileStep::Deferred,
            "23503",
        ),
    ] {
        let attempt = harness
            .attempt(request, 1, &before, &advance, statements, limit)
            .await;
        assert!(
            matches!(&attempt, Attempt::Failed(SqlFileFailure::Rejected { step: at, failure })
                if *at == step && failure.sqlstate.as_deref() == Some(state)),
            "{request}"
        );
    }
    let attempt = harness
        .attempt(
            "too-slow",
            1,
            &before,
            &advance,
            &["CREATE TABLE left_over ()", "SELECT pg_sleep(4)"],
            Duration::from_millis(500),
        )
        .await;
    assert!(
        matches!(attempt, Attempt::Failed(SqlFileFailure::Driver(failure))
            if failure.code == DriverFailureCode::Deadline)
    );
    // The history's own triggers count too.
    for (body, expected) in [
        ("AFTER UPDATE", relation("other.t")),
        (
            "BEFORE UPDATE",
            SqlFileFailure::Refused(FileRefusal::Record),
        ),
    ] {
        let function = if body == "AFTER UPDATE" {
            "log"
        } else {
            "skew"
        };
        run(
            &mut admin,
            &format!(
                "CREATE TRIGGER added {body} ON ops.schema_version \
                 FOR EACH ROW EXECUTE FUNCTION other.{function}()"
            ),
            deadline,
        )
        .await;
        let attempt = harness
            .attempt(body, 1, &before, &advance, &["SELECT 1"], limit)
            .await;
        assert!(matches!(attempt, Attempt::Failed(failure) if failure == expected));
        run(
            &mut admin,
            "DROP TRIGGER added ON ops.schema_version",
            deadline,
        )
        .await;
    }

    // Not started: the schema, the history or the settings are not the
    // planned ones, or the earlier tool is at work.
    let mut other = fixture.connect(deadline).await;
    for (request, change, undo) in [
        (
            "schema",
            "CREATE TABLE app.drift ()",
            "DROP TABLE app.drift",
        ),
        (
            "history",
            "UPDATE ops.schema_version SET version = 5",
            "UPDATE ops.schema_version SET version = 3",
        ),
        (
            "strings",
            "ALTER ROLE migra_fixture SET standard_conforming_strings = off",
            "ALTER ROLE migra_fixture RESET standard_conforming_strings",
        ),
        (
            "tool-lock",
            "DO $$BEGIN PERFORM pg_advisory_lock(42); END$$",
            "DO $$BEGIN PERFORM pg_advisory_unlock(42); END$$",
        ),
        ("open-row", "BEGIN", "ROLLBACK"),
    ] {
        run(&mut other, change, deadline).await;
        if request == "open-row" {
            run(
                &mut other,
                "UPDATE ops.schema_version SET version = 4",
                deadline,
            )
            .await;
        }
        let attempt = harness
            .attempt(request, 1, &before, &advance, &["SELECT 1"], limit)
            .await;
        assert!(matches!(attempt, Attempt::Conflict), "{request}");
        run(&mut other, undo, deadline).await;
    }
    assert!(
        truth(
            &mut admin,
            "SELECT (SELECT version FROM ops.schema_version) = 3 \
             AND (SELECT revision FROM _migra.authority) = 1 \
             AND NOT EXISTS (SELECT FROM _migra.journal) AND NOT EXISTS (SELECT FROM other.t) \
             AND NOT EXISTS (SELECT FROM _migra.records \
                 WHERE namespace = 'effect' OR id_right = 'migra.file-state/1') \
             AND (SELECT count(*) FROM public.applied) = 1 \
             AND to_regclass('public.left_over') IS NULL \
             AND NOT EXISTS (SELECT FROM pg_attribute \
                 WHERE attrelid = 'public.items'::regclass AND attname = 'extra')",
            deadline
        )
        .await
    );

    // A file sees the role's own settings and may change them, returns rows of
    // any type, and leaves nothing for the commit to run.
    let statements = [
        "CREATE TABLE seen AS SELECT current_setting('TimeZone') AS zone, \
         current_setting('row_security') AS security, current_setting('search_path') AS path",
        "SELECT gen_random_uuid(), 1::numeric, '{}'::json, ARRAY[1], point(1, 2), \
         NULL::public.items, now(), 8, 9, 10, 11, 12, 13, 14, 15, 16, 17",
        // Another session changes the row while this waits.
        "SELECT pg_advisory_xact_lock(7)",
        "UPDATE items SET id = id + 1",
        "CREATE TABLE app.extra (id serial PRIMARY KEY)",
        "INSERT INTO app.extra DEFAULT VALUES RETURNING *",
        "CREATE TEMP TABLE scratch AS SELECT 1 AS id",
        "SELECT * FROM other.t",
        "DECLARE later CURSOR WITH HOLD FOR SELECT other.touch()",
        "SET timezone = 'UTC'",
        "SET search_path = other",
        "SET ROLE pg_read_all_data",
    ];
    run(
        &mut other,
        "DO $$BEGIN PERFORM pg_advisory_lock(7); END$$",
        deadline,
    )
    .await;
    let concurrent = tokio::spawn(async move {
        let waiting = "SELECT EXISTS (SELECT FROM pg_locks \
             WHERE locktype = 'advisory' AND objid = 7 AND NOT granted)";
        while !truth(&mut other, waiting, deadline).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        run(&mut other, "UPDATE public.items SET id = 10", deadline).await;
        run(
            &mut other,
            "DO $$BEGIN PERFORM pg_advisory_unlock(7); END$$",
            deadline,
        )
        .await;
    });
    let attempt = harness
        .attempt("file-4", 1, &before, &advance, &statements, limit)
        .await;
    concurrent.await.unwrap();
    assert!(
        matches!(attempt, Attempt::Committed(2)),
        "{}",
        match attempt {
            Attempt::Failed(failure) => format!("{failure:?}"),
            _ => "not started".into(),
        }
    );
    assert!(
        truth(
            &mut admin,
            "SELECT (SELECT version FROM ops.schema_version) = 4 \
             AND (SELECT zone = 'Asia/Seoul' AND security = 'on' AND path = '\"public\", \"app\"' \
                  FROM public.seen) \
             AND (SELECT id FROM public.items) = 11 \
             AND (SELECT count(*) FROM app.extra) = 1 AND NOT EXISTS (SELECT FROM other.t)",
            deadline
        )
        .await
    );
    let again = harness
        .attempt("file-4", 1, &before, &advance, &statements, limit)
        .await;
    assert!(matches!(again, Attempt::Replayed(2)));

    // The kept digest is the one a later observation computes.
    let history = ledger(
        "public",
        "applied",
        &[
            ("name", LedgerScalar::Text),
            ("checksum", LedgerScalar::Blob),
        ],
        &["name"],
    );
    let locations = [
        ("ops".to_owned(), "schema_version".to_owned()),
        ("public".to_owned(), "applied".to_owned()),
    ];
    let (snapshot, _) = harness.observe(&history).await;
    let kept = state(&mut admin, "2", deadline).await;
    assert_eq!(kept.catalog_format, catalog::CATALOG_FORMAT);
    assert_eq!(
        kept.catalog,
        catalog::digest(&catalog::exclude(&snapshot, &locations)).unwrap()
    );
    let first = kept.catalog;

    // A history that gains a row for each file.
    let before = harness
        .before(&history, &[("ops", "schema_version")], None)
        .await;
    let insert = FileRecord::Insert {
        columns: vec![
            ("name".into(), RecordedValue::Text("002_b's.sql".into())),
            ("checksum".into(), RecordedValue::Bytes(vec![0, 255])),
            ("ok".into(), RecordedValue::Text("t".into())),
            ("at".into(), RecordedValue::AppliedAt),
        ],
    };
    let attempt = harness
        .attempt(
            "other-history",
            2,
            &before,
            &insert,
            &["UPDATE ops.schema_version SET version = 9"],
            limit,
        )
        .await;
    assert!(
        matches!(attempt, Attempt::Failed(failure) if failure == written("ops.schema_version"))
    );
    let missing = FileRecord::Insert {
        columns: vec![("name".into(), RecordedValue::Text("002".into()))],
    };
    let attempt = harness
        .attempt("not-null", 2, &before, &missing, &["SELECT 1"], limit)
        .await;
    assert!(
        matches!(attempt, Attempt::Failed(SqlFileFailure::Rejected { step: FileStep::Record, failure })
            if failure.sqlstate.as_deref() == Some("23502"))
    );
    let attempt = harness
        .attempt(
            "file-002",
            2,
            &before,
            &insert,
            &["CREATE TABLE app.second ()"],
            limit,
        )
        .await;
    assert!(matches!(attempt, Attempt::Committed(3)));
    // Written in the role's time zone, like the earlier tool writes it.
    assert!(
        truth(
            &mut admin,
            "SELECT count(*) = 1 FROM public.applied WHERE name = '002_b''s.sql' \
             AND checksum = '\\x00ff' AND ok \
             AND (now() AT TIME ZONE 'Asia/Seoul') - at BETWEEN '0' AND '1 minute'",
            deadline
        )
        .await
    );
    assert_ne!(state(&mut admin, "3", deadline).await.catalog, first);
}

async fn state(session: &mut PgSession, revision: &str, deadline: Instant) -> FileState {
    let statement = session
        .prepare(
            &format!(
                "SELECT record FROM _migra.records WHERE namespace = 'admission' \
                 AND id_left = '{revision}' AND id_right = 'migra.file-state/1'"
            ),
            &[],
            deadline,
        )
        .await
        .unwrap();
    let limits = QueryLimits {
        rows: 1,
        cell_bytes: 4096,
        total_bytes: 8192,
    };
    let reply = session
        .query(&statement, &[], limits, deadline)
        .await
        .unwrap();
    match reply.rows() {
        [row] if let [QueryValue::Bytes(bytes)] = row.as_slice() => {
            serde_json::from_slice(bytes).unwrap()
        }
        _ => panic!("one kept state for revision {revision}"),
    }
}
