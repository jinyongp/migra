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
        AuthorityBootstrapOutcome, BootstrapDestination, FailedSqlFile, FileRecord, FileRefusal,
        FileState, FileStep, NewHistory, RecordedValue, SqlFile, SqlFileBefore, SqlFileFailure,
        version_table_holds, version_table_usable,
    },
    script,
};
use migra_contracts::sql_source::{CheckPhase, VersionTable};

const TOOL_LOCK: i64 = 42;

const SETUP: &[&str] = &[
    // Files see what the role starts with, not what reading a history sets.
    "ALTER ROLE migra_fixture SET timezone = 'Asia/Seoul'",
    "CREATE SCHEMA app",
    "CREATE SCHEMA ops",
    "CREATE SCHEMA other",
    "CREATE TYPE public.kind AS ENUM ('a')",
    "CREATE TABLE ops.schema_version (version integer NOT NULL)",
    "INSERT INTO ops.schema_version VALUES (3)",
    "CREATE TABLE public.applied (id serial PRIMARY KEY, name text NOT NULL UNIQUE, \
     checksum bytea, ok boolean NOT NULL, at timestamp NOT NULL)",
    "INSERT INTO public.applied (name, checksum, ok, at) VALUES ('001_a.sql', '\\x01', true, now())",
    "CREATE TABLE public.items (id integer PRIMARY KEY)",
    "INSERT INTO public.items VALUES (1)",
    "CREATE TABLE other.t (id integer PRIMARY KEY)",
    "CREATE SEQUENCE other.s",
    "CREATE MATERIALIZED VIEW other.counted AS SELECT 1 AS id",
    "CREATE TABLE other.cache (id integer PRIMARY KEY)",
    "CREATE FUNCTION other.touch() RETURNS integer LANGUAGE plpgsql \
     AS $$BEGIN INSERT INTO other.t VALUES (1); RETURN 1; END$$",
    "CREATE FUNCTION other.log() RETURNS trigger LANGUAGE plpgsql \
     AS $$BEGIN INSERT INTO other.t VALUES (2); RETURN NEW; END$$",
    "CREATE FUNCTION other.skew() RETURNS trigger LANGUAGE plpgsql \
     AS $$BEGIN NEW.version := 7; RETURN NEW; END$$",
];

enum Attempt {
    Conflict,
    Busy,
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
    /// Asked around every file.
    checks: Vec<(CheckPhase, CheckQuery)>,
    deadline: Instant,
}

const SEARCH_PATH: [&str; 2] = ["public", "app"];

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
        let files = [(record, statements)];
        match self
            .attempt_files(request, revision, before, &files, limit)
            .await
        {
            Ok(attempt) => attempt,
            Err(failed) => {
                assert_eq!(failed.file, 0);
                Attempt::Failed(failed.failure)
            }
        }
    }

    async fn attempt_files(
        &self,
        request: &str,
        revision: i64,
        before: &SqlFileBefore,
        files: &[(&FileRecord, &[&str])],
        limit: Duration,
    ) -> Result<Attempt, FailedSqlFile> {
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
            .run(&mut guard, request, revision, before, files, limit)
            .await;
        let released = guard.release(self.deadline).await;
        assert!(released.is_ok() || attempt.is_err());
        attempt
    }

    async fn run(
        &self,
        guard: &mut DatabaseGuard,
        request: &str,
        revision: i64,
        before: &SqlFileBefore,
        files: &[(&FileRecord, &[&str])],
        limit: Duration,
    ) -> Result<Attempt, FailedSqlFile> {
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
            LedgerPreparation::Conflict => return Ok(Attempt::Conflict),
            LedgerPreparation::Busy => return Ok(Attempt::Busy),
            LedgerPreparation::Original(receipt) => {
                return Ok(Attempt::Replayed(receipt.authority_revision));
            }
            LedgerPreparation::Ready(pending) => pending,
        };
        let search_path = SEARCH_PATH.map(str::to_owned);
        let files: Vec<_> = files
            .iter()
            .map(|(record, statements)| SqlFile {
                statements,
                search_path: &search_path,
                record,
                version: match record {
                    FileRecord::Advance { version, .. } => version,
                    FileRecord::Insert { columns } | FileRecord::Remove { columns } => (columns
                        .iter())
                    .find_map(|(_, value)| match value {
                        RecordedValue::Text(text) => Some(text.as_str()),
                        _ => None,
                    })
                    .unwrap_or_default(),
                },
                checks: &self.checks,
            })
            .collect();
        if let Err(failed) = pending
            .apply_sql_files(&files, Instant::now() + limit)
            .await
        {
            // A mutation whose files did not finish can never be committed.
            assert!(matches!(
                pending.commit(deadline).await,
                LedgerWriteOutcome::NotCommitted { .. }
            ));
            return Err(failed);
        }
        match pending.commit(deadline).await {
            LedgerWriteOutcome::Committed(receipt) => {
                Ok(Attempt::Committed(receipt.authority_revision))
            }
            LedgerWriteOutcome::NotCommitted { failure, .. }
            | LedgerWriteOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
        }
    }

    /// The schema and one history as they are now, and the state a file left
    /// under `revision`.
    async fn observe(
        &self,
        spec: Option<&LedgerObservationSpec>,
        revision: i64,
    ) -> (serde_json::Value, Option<ObservedLedger>, Option<FileState>) {
        let (snapshot, report) = self.report(spec, revision, None).await;
        (
            snapshot,
            report.ledgers.into_iter().next(),
            report
                .file_state
                .map(|bytes| serde_json::from_slice(&bytes).unwrap()),
        )
    }

    /// What the checks `queries` find before any file runs.
    async fn answers(&self, queries: &[&str]) -> Vec<CheckAnswer> {
        let checks = Checks {
            search_path: SEARCH_PATH.map(str::to_owned).to_vec(),
            queries: queries
                .iter()
                .map(|sql| script::check(sql).unwrap())
                .collect(),
        };
        self.report(None, 1, Some(checks)).await.1.checks
    }

    async fn report(
        &self,
        spec: Option<&LedgerObservationSpec>,
        revision: i64,
        checks: Option<Checks>,
    ) -> (serde_json::Value, LedgerObservationReport) {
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
                SchemaCapture::Catalog,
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
                ledgers: spec.cloned().into_iter().collect(),
                record_check: false,
                file_state: Some(revision),
                checks,
                credential: lease(),
            })
            .await
            .unwrap();
        (snapshot, report)
    }

    async fn before(
        &self,
        spec: &LedgerObservationSpec,
        others: &[(&str, &str)],
        lock: Option<i64>,
    ) -> SqlFileBefore {
        // No file was committed under the first revision.
        let (snapshot, Some(observed), None) = self.observe(Some(spec), 1).await else {
            panic!("a file left a state before it ran");
        };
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
            baseline: None,
            lock,
            version_tables: vec![],
            version: None,
            roles: false,
        }
    }

    /// The schemas as they are now, and the history a baseline has to leave.
    async fn unfounded(&self, spec: &LedgerObservationSpec, tern: bool) -> SqlFileBefore {
        SqlFileBefore {
            adopted: AdoptionExpectation {
                catalog: self.observe(None, 1).await.0,
                ledgers: vec![],
                allowed: vec![],
                others: vec![],
            },
            baseline: Some(NewHistory {
                spec: spec.clone(),
                tern,
            }),
            lock: Some(TOOL_LOCK),
            version_tables: vec![],
            version: None,
            roles: false,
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
    let mut harness = Harness {
        fixture: &fixture,
        codec,
        context,
        authority: AuthorityIdentity {
            physical_target_id: physical,
            target_incarnation: id("initial-incarnation"),
        },
        schemas: vec!["public".into(), "app".into()],
        checks: vec![],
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
                evidence: None,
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
    let definition = |catalog: &str| {
        let name = format!("pg_catalog.{catalog}");
        SqlFileFailure::Refused(FileRefusal::OutsideDefinition(name))
    };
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
            definition("pg_proc"),
        ),
        (&["DROP TABLE other.t"], definition("pg_class")),
        (
            &["CREATE EXTENSION citext WITH SCHEMA other"],
            definition("pg_extension"),
        ),
        (
            &["CREATE CAST (kind AS integer) WITH INOUT"],
            definition("pg_cast"),
        ),
        (
            &["ALTER DEFAULT PRIVILEGES IN SCHEMA other GRANT SELECT ON TABLES TO PUBLIC"],
            definition("pg_default_acl"),
        ),
        (
            &["DO $$BEGIN CREATE SCHEMA more; END$$"],
            definition("pg_namespace"),
        ),
        // Roles and the database belong to no schema.
        (
            &["DO $$BEGIN CREATE ROLE left_over; END$$"],
            relation("pg_catalog.pg_auth_members"),
        ),
        (
            &["DO $$BEGIN ALTER ROLE migra_fixture CONNECTION LIMIT 99; END$$"],
            relation("pg_catalog.pg_authid"),
        ),
        (
            &["DO $$BEGIN ALTER ROLE migra_fixture SET work_mem = '8MB'; END$$"],
            relation("pg_catalog.pg_db_role_setting"),
        ),
        (
            &["DO $$BEGIN REVOKE TEMP ON DATABASE migra_fixture FROM PUBLIC; END$$"],
            definition("pg_database"),
        ),
        (
            &["DO $$BEGIN GRANT CREATE ON TABLESPACE pg_default TO PUBLIC; END$$"],
            definition("pg_tablespace"),
        ),
        (
            &["DO $$BEGIN GRANT SET ON PARAMETER work_mem TO PUBLIC; END$$"],
            definition("pg_parameter_acl"),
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
    // An operator who lets files change roles still keeps the rest out, and a
    // role goes with the file that fails.
    let roles = SqlFileBefore {
        roles: true,
        ..before.clone()
    };
    for (request, statements, expected) in [
        (
            "roles-row",
            &["CREATE ROLE left_over", "INSERT INTO other.t VALUES (1)"][..],
            relation("other.t"),
        ),
        (
            "roles-database-settings",
            &["DO $$BEGIN CREATE ROLE left_over; \
               ALTER DATABASE migra_fixture SET work_mem = '8MB'; END$$"],
            definition("pg_db_role_setting"),
        ),
        (
            "roles-every-role",
            &["DO $$BEGIN ALTER ROLE ALL SET work_mem = '8MB'; END$$"],
            definition("pg_db_role_setting"),
        ),
        (
            "roles-database",
            &["DO $$BEGIN CREATE ROLE left_over; \
               GRANT TEMP ON DATABASE migra_fixture TO left_over; END$$"],
            definition("pg_database"),
        ),
    ] {
        let attempt = harness
            .attempt(request, 1, &roles, &advance, statements, limit)
            .await;
        assert!(
            matches!(&attempt, Attempt::Failed(failure) if *failure == expected),
            "{request}: {}",
            match &attempt {
                Attempt::Failed(failure) => format!("{failure:?}"),
                _ => "not refused".into(),
            }
        );
        let left = "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_roles \
                      WHERE rolname = 'left_over') \
                    AND NOT EXISTS (SELECT FROM pg_catalog.pg_db_role_setting WHERE setrole = 0)";
        assert!(truth(&mut admin, left, deadline).await, "{request}");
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
            "history-gone",
            "ALTER TABLE ops.schema_version RENAME TO gone",
            "ALTER TABLE ops.gone RENAME TO schema_version",
        ),
        (
            "history-schema-gone",
            "ALTER SCHEMA ops RENAME TO gone",
            "ALTER SCHEMA gone RENAME TO ops",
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
        let busy = matches!(request, "tool-lock" | "open-row");
        assert!(
            matches!(
                (attempt, busy),
                (Attempt::Busy, true) | (Attempt::Conflict, false)
            ),
            "{request}"
        );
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
        // Another session changes the row while this waits, and fills relations
        // outside the schemas again, which changes none of their definitions.
        "SELECT pg_advisory_xact_lock(7)",
        // The operator lets this one change roles, and how it does is up to it.
        "CREATE ROLE file_reader NOLOGIN",
        "DO $$BEGIN CREATE ROLE file_writer; CREATE ROLE left_over; END$$",
        "GRANT file_reader TO file_writer",
        "ALTER ROLE file_writer IN DATABASE migra_fixture SET work_mem = '8MB'",
        "COMMENT ON ROLE file_reader IS 'reads'",
        "DROP ROLE left_over",
        "GRANT SELECT ON items TO file_reader",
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
        for sql in [
            "UPDATE public.items SET id = 10",
            "REFRESH MATERIALIZED VIEW other.counted",
            "TRUNCATE other.cache",
            "REINDEX TABLE other.cache",
            "VACUUM FULL other.cache",
            "DO $$BEGIN PERFORM pg_advisory_unlock(7); END$$",
        ] {
            run(&mut other, sql, deadline).await;
        }
    });
    let attempt = harness
        .attempt("file-4", 1, &roles, &advance, &statements, limit)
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
             AND (SELECT count(*) FROM app.extra) = 1 AND NOT EXISTS (SELECT FROM other.t) \
             AND (SELECT count(*) FROM pg_roles WHERE rolname IN ('file_reader', 'file_writer')) = 2 \
             AND pg_has_role('file_writer', 'file_reader', 'MEMBER') \
             AND EXISTS (SELECT FROM pg_db_role_setting WHERE setrole = 'file_writer'::regrole) \
             AND to_regrole('left_over') IS NULL",
            deadline
        )
        .await
    );
    let again = harness
        .attempt("file-4", 1, &roles, &advance, &statements, limit)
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
    let (snapshot, _, kept) = harness.observe(None, 2).await;
    let kept = kept.expect("a kept state");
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
    let (_, _, second) = harness.observe(None, 3).await;
    assert_ne!(second.expect("a kept state").catalog, first);
    ranges(&harness, &mut admin, &history).await;
    baselines(&harness, &mut admin).await;
    checks(&mut harness, &mut admin).await;
    version_tables(&harness, &mut admin).await;
}

/// Tables that repeat the version for other readers move with the history.
async fn version_tables(harness: &Harness<'_>, admin: &mut PgSession) {
    let deadline = harness.deadline;
    let limit = Duration::from_secs(20);
    empty(admin, deadline).await;
    let history = ledger(
        "app",
        "schema_version",
        &[("version", LedgerScalar::IntegerOrText)],
        &["version"],
    );
    let repeated = || {
        [("release", "name"), ("marker", "at")]
            .map(|(table, column)| VersionTable {
                schema: "app".into(),
                table: table.into(),
                column: column.into(),
            })
            .to_vec()
    };
    let mut before = harness.unfounded(&history, true).await;
    before.version_tables = repeated();
    let hundred = FileRecord::Insert {
        columns: vec![("version".into(), RecordedValue::Text("0100".into()))],
    };
    let release = "CREATE TABLE app.release (name text NOT NULL, note text)";
    let marker = "CREATE TABLE app.marker (at integer NOT NULL)";
    let (left, differs): (_, fn(String) -> FileRefusal) =
        ("app.marker".to_owned(), FileRefusal::VersionTable);
    for (request, statements, expected) in [
        (
            "none",
            &[release][..],
            FileRefusal::NoVersionTable(left.clone()),
        ),
        (
            "another-version",
            &[release, marker, "INSERT INTO app.marker VALUES (99)"],
            differs(left.clone()),
        ),
        (
            "two-rows",
            &[
                release,
                marker,
                "INSERT INTO app.marker VALUES (100), (100)",
            ],
            differs(left.clone()),
        ),
    ] {
        let attempt = harness
            .attempt(request, 8, &before, &hundred, statements, limit)
            .await;
        assert!(
            matches!(&attempt, Attempt::Failed(SqlFileFailure::Refused(refusal))
                if *refusal == expected),
            "{request}"
        );
    }
    // One of the tables has its row already.
    let statements = [release, marker, "INSERT INTO app.marker VALUES (100)"];
    let attempt = harness
        .attempt("founded", 8, &before, &hundred, &statements, limit)
        .await;
    assert!(matches!(attempt, Attempt::Committed(9)));
    let says = |version: &str, number: u32| {
        format!(
            "SELECT (SELECT version FROM app.schema_version) = {number} \
             AND (SELECT count(*) = 1 AND min(name) = '{version}' FROM app.release) \
             AND (SELECT count(*) = 1 AND min(at) = {number} FROM app.marker)"
        )
    };
    assert!(truth(admin, &says("0100", 100), deadline).await);

    let mut before = harness.before(&history, &[], None).await;
    before.version_tables = repeated();
    before.version = Some("100".into());
    let to = |version: &str| FileRecord::Advance {
        column: "version".into(),
        version: version.into(),
    };
    let (next, later) = (to("0101"), to("0102"));
    for (request, change, undo) in [
        (
            "moved",
            "UPDATE app.marker SET at = 99",
            "UPDATE app.marker SET at = 100",
        ),
        (
            "emptied",
            "DELETE FROM app.marker",
            "INSERT INTO app.marker VALUES (100)",
        ),
        (
            "renamed",
            "ALTER TABLE app.marker RENAME TO gone",
            "ALTER TABLE app.gone RENAME TO marker",
        ),
    ] {
        run(admin, change, deadline).await;
        let attempt = harness
            .attempt(request, 9, &before, &next, &["SELECT 1"], limit)
            .await;
        assert!(matches!(attempt, Attempt::Conflict), "{request}");
        run(admin, undo, deadline).await;
    }
    let one = "CREATE TABLE app.seen (at integer)";
    for (request, second, expected) in [
        (
            "written",
            "UPDATE app.release SET note = 'x'",
            FileRefusal::History("app.release".into()),
        ),
        (
            "written-as-planned",
            "UPDATE app.marker SET at = 102",
            FileRefusal::History("app.marker".into()),
        ),
        (
            "remade",
            "DO $$BEGIN DROP TABLE app.marker; CREATE TABLE app.marker AS SELECT 101 AS at; END$$",
            FileRefusal::History("app.marker".into()),
        ),
        // Runs with the record, after the file was checked.
        (
            "outside-with-record",
            "CREATE TRIGGER added AFTER UPDATE ON app.schema_version \
             FOR EACH ROW EXECUTE FUNCTION other.log()",
            FileRefusal::OutsideRelation("other.t".into()),
        ),
    ] {
        let files = [(&next, &[one][..]), (&later, &[second][..])];
        let failed = harness
            .attempt_files(request, 9, &before, &files, limit)
            .await
            .err()
            .expect(request);
        let expected = SqlFileFailure::Refused(expected);
        assert_eq!(failed.failure, expected, "{request}");
        assert_eq!(failed.file, 1, "{request}");
    }
    assert!(truth(admin, &says("0100", 100), deadline).await);

    // The second file sees what the first one was recorded as.
    let files = [
        (&next, &[one][..]),
        (
            &later,
            &["INSERT INTO app.seen SELECT at FROM app.marker"][..],
        ),
    ];
    let attempt = harness
        .attempt_files("repeated", 9, &before, &files, limit)
        .await;
    assert!(matches!(attempt, Ok(Attempt::Committed(10))));
    assert!(truth(admin, &says("0102", 102), deadline).await);
    assert!(truth(admin, "SELECT at = 101 FROM app.seen", deadline).await);

    // What a plan asks before it fixes the version.
    let answers = |table: &str, column: &str| {
        let table = VersionTable {
            schema: "app".into(),
            table: table.into(),
            column: column.into(),
        };
        [
            version_table_usable(&table).sql,
            version_table_holds(&table, "0102").sql,
        ]
    };
    run(admin, "CREATE VIEW app.shown AS TABLE app.marker", deadline).await;
    let rejected = |code: &str| CheckAnswer::Rejected(code.into());
    for (table, column, expected) in [
        ("marker", "at", [CheckAnswer::True, CheckAnswer::True]),
        ("seen", "at", [CheckAnswer::True, CheckAnswer::False]),
        ("shown", "at", [CheckAnswer::False, CheckAnswer::True]),
        ("marker", "no", [rejected("42703"), rejected("42703")]),
        ("no", "at", [rejected("42P01"), rejected("42P01")]),
    ] {
        let [usable, holds] = answers(table, column);
        assert_eq!(
            harness.answers(&[&usable, &holds]).await,
            expected,
            "{table}.{column}"
        );
    }
}

/// Checks decide whether a file stays, and change nothing themselves.
async fn checks(harness: &mut Harness<'_>, admin: &mut PgSession) {
    let deadline = harness.deadline;
    let limit = Duration::from_secs(20);
    empty(admin, deadline).await;
    for sql in [
        "CREATE TABLE app.versions (version integer PRIMARY KEY)",
        "INSERT INTO app.versions VALUES (1)",
        "CREATE TABLE app.items (key text, label text)",
        "INSERT INTO app.items VALUES ('a'), ('a'), ('b')",
        "CREATE FUNCTION app.hidden() RETURNS boolean LANGUAGE plpgsql \
         AS $$BEGIN DELETE FROM app.items; RETURN true; END$$",
        "CREATE VIEW app.behind AS SELECT app.hidden() AS ok",
    ] {
        run(admin, sql, deadline).await;
    }
    let history = ledger(
        "app",
        "versions",
        &[("version", LedgerScalar::Integer)],
        &["version"],
    );
    let before = harness.before(&history, &[], None).await;
    let record = |version: &str| FileRecord::Insert {
        columns: vec![("version".into(), RecordedValue::Text(version.into()))],
    };
    let two = record("2");

    let distinct = "SELECT NOT EXISTS (SELECT FROM items GROUP BY key HAVING count(*) > 1)";
    let filled = "SELECT bool_and(label IS NOT NULL) FROM items";
    let rejected = |code: &str| CheckAnswer::Rejected(code.into());
    let found = [
        ("SELECT count(*) = 3 FROM items", CheckAnswer::True),
        (distinct, CheckAnswer::False),
        ("SELECT NULL::boolean", CheckAnswer::Null),
        ("SELECT 1", CheckAnswer::Shape),
        ("SELECT true, true", CheckAnswer::Shape),
        ("SELECT true FROM items", CheckAnswer::Shape),
        // More rows than a session takes. Two are enough to say so.
        (
            "SELECT true FROM generate_series(1, 9999) a, generate_series(1, 9999) b",
            CheckAnswer::Shape,
        ),
        ("SELECT true FROM items WHERE key = 'c'", CheckAnswer::Shape),
        ("SELECT true INTO made", rejected("42601")),
        ("SELECT false -- not yet", CheckAnswer::False),
        ("SELECT \"hidden\"()", CheckAnswer::VolatileFunction),
        ("SELECT missing FROM items", rejected("42703")),
        ("SELECT ok FROM behind", rejected("25006")),
        (
            "SELECT count(*) = 3 FROM (SELECT FROM items FOR UPDATE) i",
            rejected("25006"),
        ),
    ];
    // One that fails does not keep the next from being asked.
    assert_eq!(
        harness
            .answers(&found.each_ref().map(|(sql, _)| *sql))
            .await,
        found.each_ref().map(|(_, answer)| answer.clone())
    );
    let endless = "SELECT count(*) = 0 FROM generate_series(1, 1000000000000)";
    assert_eq!(
        harness.answers(&[endless, distinct]).await,
        [CheckAnswer::TimeLimit, CheckAnswer::TimeLimit]
    );

    let label = "UPDATE items SET label = key WHERE key = 'a'";
    let asked = found[1..]
        .iter()
        .map(|(sql, answer)| (*sql, answer.clone()));
    for (number, (sql, answer)) in asked.enumerate() {
        for phase in [CheckPhase::Before, CheckPhase::After] {
            harness.checks = vec![
                (phase, script::check("SELECT true").unwrap()),
                (phase, script::check(sql).unwrap()),
            ];
            let request = format!("check-{number}-{phase:?}");
            let attempt = harness
                .attempt(&request, 6, &before, &two, &[label], limit)
                .await;
            assert!(
                matches!(&attempt, Attempt::Failed(SqlFileFailure::Check { index: 1, answer: given })
                    if *given == answer),
                "{request}: {sql}"
            );
        }
    }
    // A backfill that forgot a row.
    harness.checks = vec![(CheckPhase::After, script::check(filled).unwrap())];
    let attempt = harness
        .attempt("backfill", 6, &before, &two, &[label], limit)
        .await;
    assert!(matches!(
        attempt,
        Attempt::Failed(SqlFileFailure::Check {
            index: 0,
            answer: CheckAnswer::False
        })
    ));
    assert!(
        truth(
            admin,
            "SELECT count(*) = 3 AND count(label) = 0 \
             AND (SELECT count(*) = 1 FROM app.versions) \
             AND (SELECT revision FROM _migra.authority) = 6 FROM app.items",
            deadline
        )
        .await
    );

    // Around each file: the second one's checks see what the first one did.
    harness.checks = vec![
        (
            CheckPhase::Before,
            script::check(
                "SELECT count(label) = 3 * (SELECT max(version) - 1 FROM versions) \
                 AND current_setting('search_path') = '\"public\", \"app\"' FROM items",
            )
            .unwrap(),
        ),
        (CheckPhase::After, script::check(filled).unwrap()),
    ];
    let label = "UPDATE items SET label = key";
    let settings = "SELECT 1 / (current_setting('transaction_read_only') = 'off' \
                    AND current_setting('statement_timeout') = '0')::integer";
    let three = record("3");
    let files = [
        (&two, &[settings, label][..]),
        (&three, &["INSERT INTO items VALUES ('c', 'c')"][..]),
    ];
    let attempt = harness
        .attempt_files("checked", 6, &before, &files, limit)
        .await;
    assert!(matches!(attempt, Ok(Attempt::Committed(7))));
    assert!(
        truth(
            admin,
            "SELECT count(label) = 4 AND (SELECT max(version) = 3 FROM app.versions) \
             FROM app.items",
            deadline
        )
        .await
    );

    // Undone again, the last file first. Each takes its own row with it.
    harness.checks = vec![];
    let before = harness.before(&history, &[], None).await;
    let gone = |version: &str| FileRecord::Remove {
        columns: vec![("version".into(), RecordedValue::Text(version.into()))],
    };
    let (three, two, nine) = (gone("3"), gone("2"), gone("9"));
    let last = &["DELETE FROM items WHERE key = 'c'"][..];
    let clear = "UPDATE items SET label = NULL";
    for (request, second, expected) in [
        (
            "undo-writes-history",
            (&two, "DELETE FROM versions WHERE version = 1"),
            FileRefusal::History("app.versions".into()),
        ),
        ("undo-no-row", (&nine, clear), FileRefusal::Record),
    ] {
        let files = [(&three, last), (second.0, &[second.1][..])];
        let failed = harness
            .attempt_files(request, 7, &before, &files, limit)
            .await
            .err()
            .expect(request);
        let failure = SqlFileFailure::Refused(expected);
        assert_eq!(failed, FailedSqlFile { file: 1, failure }, "{request}");
    }
    let files = [(&three, last), (&two, &[clear][..])];
    let attempt = harness
        .attempt_files("undone", 7, &before, &files, limit)
        .await;
    assert!(matches!(attempt, Ok(Attempt::Committed(8))));
    assert!(
        truth(
            admin,
            "SELECT count(*) = 3 AND count(label) = 0 \
             AND (SELECT array_agg(version) = '{1}' FROM app.versions) FROM app.items",
            deadline
        )
        .await
    );
}

/// The registered schemas with nothing in them.
async fn empty(admin: &mut PgSession, deadline: Instant) {
    for sql in [
        "DROP SCHEMA public, app CASCADE",
        "CREATE SCHEMA public",
        "CREATE SCHEMA app",
    ] {
        run(admin, sql, deadline).await;
    }
}

/// Schemas that start from one file, which makes the history it is recorded in.
async fn baselines(harness: &Harness<'_>, admin: &mut PgSession) {
    let deadline = harness.deadline;
    let limit = Duration::from_secs(20);
    empty(admin, deadline).await;
    let versions = |schema: &str, table: &str| {
        let columns = [("version", LedgerScalar::IntegerOrText)];
        ledger(schema, table, &columns, &["version"])
    };
    let history = versions("app", "schema_version");
    let record = |version: &str| FileRecord::Insert {
        columns: vec![("version".into(), RecordedValue::Text(version.into()))],
    };
    let hundred = record("0100");
    let before = harness.unfounded(&history, true).await;
    let other = harness.unfounded(&history, false).await;

    let missing = SqlFileFailure::Refused(FileRefusal::NoHistory("app.schema_version".into()));
    let outside = SqlFileFailure::Refused(FileRefusal::OutsideRelation("other.t".into()));
    let made = "CREATE TABLE app.schema_version (version integer NOT NULL)";
    for (request, before, statements, expected) in [
        ("no-table", &other, &["SELECT 1"][..], missing.clone()),
        (
            "wrong-table",
            &before,
            &["CREATE TABLE app.schema_version (version boolean)"],
            missing,
        ),
        (
            "rows",
            &before,
            &[made, "INSERT INTO app.schema_version VALUES (99)"],
            SqlFileFailure::Refused(FileRefusal::History("app.schema_version".into())),
        ),
        (
            "outside",
            &before,
            &["INSERT INTO other.t VALUES (1)"],
            outside.clone(),
        ),
        // Runs with the record, after the file was checked.
        (
            "outside-later",
            &before,
            &[
                made,
                "CREATE TRIGGER added AFTER INSERT ON app.schema_version \
                 FOR EACH ROW EXECUTE FUNCTION other.log()",
            ],
            outside,
        ),
    ] {
        let attempt = harness
            .attempt(request, 4, before, &hundred, statements, limit)
            .await;
        assert!(
            matches!(&attempt, Attempt::Failed(failure) if *failure == expected),
            "{request}"
        );
    }
    let items = "CREATE TABLE app.items (id integer PRIMARY KEY)";
    let grant = "GRANT SELECT ON app.items TO nobody_here";
    let attempt = harness
        .attempt("grant", 4, &before, &hundred, &[items, grant], limit)
        .await;
    assert!(
        matches!(&attempt, Attempt::Failed(SqlFileFailure::Rejected { step, failure })
            if *step == FileStep::Statement(1) && failure.sqlstate.as_deref() == Some("42704"))
    );
    for (change, undo, busy) in [
        ("CREATE TABLE app.early ()", "DROP TABLE app.early", false),
        (
            "DO $$BEGIN PERFORM pg_advisory_lock(42); END$$",
            "DO $$BEGIN PERFORM pg_advisory_unlock(42); END$$",
            true,
        ),
    ] {
        run(admin, change, deadline).await;
        let attempt = harness
            .attempt("not-started", 4, &before, &hundred, &[items], limit)
            .await;
        assert!(matches!(
            (attempt, busy),
            (Attempt::Busy, true) | (Attempt::Conflict, false)
        ));
        run(admin, undo, deadline).await;
    }
    assert!(
        truth(
            admin,
            "SELECT NOT EXISTS (SELECT FROM pg_class \
                 WHERE relnamespace IN ('app'::regnamespace, 'public'::regnamespace)) \
             AND NOT EXISTS (SELECT FROM other.t) \
             AND (SELECT revision FROM _migra.authority) = 4",
            deadline
        )
        .await
    );

    // What pg_dump starts with, and tern's own table. This extension also makes
    // casts, which are in no schema.
    let statements = [
        "SELECT pg_catalog.set_config('search_path', '', false)",
        "SET row_security = off",
        "CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public",
        "COMMENT ON EXTENSION citext IS 'case-insensitive text'",
        items,
    ];
    let attempt = harness
        .attempt("baseline", 4, &before, &hundred, &statements, limit)
        .await;
    assert!(matches!(attempt, Attempt::Committed(5)));
    let (snapshot, left, kept) = harness.observe(Some(&history), 5).await;
    let version = LedgerValue::Integer("100".into());
    assert_eq!(left.unwrap().rows, [[version.clone()]]);
    let locations = [("app".to_owned(), "schema_version".to_owned())];
    assert_eq!(
        kept.expect("a kept state").catalog,
        catalog::digest(&catalog::exclude(&snapshot, &locations)).unwrap()
    );
    let again = harness
        .attempt("again", 5, &before, &hundred, &[items], limit)
        .await;
    assert!(matches!(again, Attempt::Conflict));

    // A table with more columns than the record fills, so the file has to
    // record itself.
    empty(admin, deadline).await;
    let history = versions("app", "schema_migrations");
    let before = harness.unfounded(&history, false).await;
    let statements = [
        "CREATE TABLE app.schema_migrations \
         (version bigint PRIMARY KEY, dirty boolean NOT NULL)",
        "INSERT INTO app.schema_migrations VALUES (100, false)",
    ];
    let attempt = harness
        .attempt("unfilled", 5, &before, &hundred, &statements[..1], limit)
        .await;
    assert!(
        matches!(&attempt, Attempt::Failed(SqlFileFailure::Rejected { step, failure })
            if *step == FileStep::Record && failure.sqlstate.as_deref() == Some("23502"))
    );
    let attempt = harness
        .attempt("own-record", 5, &before, &hundred, &statements, limit)
        .await;
    assert!(matches!(attempt, Attempt::Committed(6)));
    let (_, left, _) = harness.observe(Some(&history), 6).await;
    assert_eq!(left.unwrap().rows, [[version]]);
}

/// Several files in one transaction, each run and recorded as if it were alone.
async fn ranges(harness: &Harness<'_>, admin: &mut PgSession, history: &LedgerObservationSpec) {
    let deadline = harness.deadline;
    let limit = Duration::from_secs(20);
    let before = harness
        .before(history, &[("ops", "schema_version")], None)
        .await;
    let insert = |name: &str| FileRecord::Insert {
        columns: vec![
            ("name".into(), RecordedValue::Text(name.into())),
            ("checksum".into(), RecordedValue::Bytes(vec![1])),
            ("ok".into(), RecordedValue::Text("t".into())),
            ("at".into(), RecordedValue::AppliedAt),
        ],
    };
    let (three, four, five) = (insert("003.sql"), insert("004.sql"), insert("005.sql"));
    let written = |name: &str| SqlFileFailure::Refused(FileRefusal::History(name.into()));
    let one = "CREATE TABLE app.ranged (id integer)";
    // Whatever stops a later file, the earlier ones leave nothing either.
    for (request, second, expected) in [
        // Only `name` and `checksum` are read. `ok` is not.
        (
            "own-history",
            "UPDATE applied SET ok = false WHERE name = '003.sql'",
            written("public.applied"),
        ),
        (
            "own-history-kept",
            "DO $$BEGIN DELETE FROM applied WHERE id = 1; \
             INSERT INTO applied SELECT 1, '001_a.sql', '\\x01', true, now(); END$$",
            written("public.applied"),
        ),
        (
            "other-history-later",
            "UPDATE ops.schema_version SET version = version",
            written("ops.schema_version"),
        ),
        (
            "outside-later",
            "INSERT INTO other.t VALUES (1)",
            SqlFileFailure::Refused(FileRefusal::OutsideRelation("other.t".into())),
        ),
    ] {
        let files = [(&three, &[one][..]), (&four, &[second][..])];
        let failed = harness
            .attempt_files(request, 3, &before, &files, limit)
            .await
            .err()
            .expect(request);
        assert_eq!(
            failed,
            FailedSqlFile {
                file: 1,
                failure: expected
            },
            "{request}"
        );
    }
    // A value an earlier file adds to a type needs its own commit first.
    for (request, first, second, step, state) in [
        (
            "enum",
            "ALTER TYPE mood ADD VALUE 'new'",
            "INSERT INTO moods VALUES ('new')",
            FileStep::Statement(0),
            "55P04",
        ),
        (
            "deferred-later",
            "SET CONSTRAINTS ALL IMMEDIATE",
            "INSERT INTO child VALUES (99, 99)",
            FileStep::Deferred,
            "23503",
        ),
        // Also a constraint outside the schemas that guards a table inside.
        (
            "deferred-outside",
            "SET CONSTRAINTS ALL DEFERRED",
            "DELETE FROM items",
            FileStep::Statement(0),
            "23503",
        ),
    ] {
        run(
            admin,
            "DO $$BEGIN IF to_regtype('public.mood') IS NULL THEN CREATE TYPE public.mood \
             AS ENUM ('old'); CREATE TABLE public.moods (m public.mood); \
             CREATE TABLE public.child (id integer UNIQUE DEFERRABLE, \
               item integer REFERENCES public.items DEFERRABLE INITIALLY DEFERRED); \
             CREATE TABLE other.child (item integer REFERENCES public.items DEFERRABLE); \
             INSERT INTO other.child SELECT id FROM public.items; \
             END IF; END$$",
            deadline,
        )
        .await;
        let before = harness
            .before(history, &[("ops", "schema_version")], None)
            .await;
        let files = [(&three, &[one, first][..]), (&four, &[second][..])];
        let failed = harness
            .attempt_files(request, 3, &before, &files, limit)
            .await
            .err()
            .expect(request);
        assert_eq!(failed.file, 1, "{request}");
        assert!(
            matches!(&failed.failure, SqlFileFailure::Rejected { step: at, failure }
                if *at == step && failure.sqlstate.as_deref() == Some(state)),
            "{request}: {failed:?}"
        );
    }
    assert!(
        truth(
            admin,
            "SELECT to_regclass('app.ranged') IS NULL \
             AND (SELECT count(*) FROM public.applied) = 2 \
             AND (SELECT revision FROM _migra.authority) = 3",
            deadline
        )
        .await
    );

    // Every file starts with its own session: settings, temporary tables and
    // the time constraints are checked at.
    let before = harness
        .before(history, &[("ops", "schema_version")], None)
        .await;
    let files = [
        (
            &three,
            &[
                one,
                "CREATE TEMP TABLE scratch ON COMMIT DROP AS SELECT 1 AS id",
                "SET timezone = 'UTC'",
                "SET search_path = app",
                "SET CONSTRAINTS ALL DEFERRED",
                "SET ROLE pg_read_all_data",
            ][..],
        ),
        (
            &four,
            &[
                // It sees the record of the file before.
                "INSERT INTO app.ranged SELECT count(*) FROM applied",
                "CREATE TEMP TABLE scratch AS SELECT current_setting('TimeZone') AS zone",
                "CREATE TABLE zones AS SELECT zone FROM scratch",
                "INSERT INTO child VALUES (1, 77)",
                "INSERT INTO items VALUES (77)",
                // Not deferred by the file before: caught here, not at the end.
                "DO $$BEGIN INSERT INTO child VALUES (1, NULL); \
                 EXCEPTION WHEN unique_violation THEN \
                 INSERT INTO child VALUES (2, NULL); END$$",
            ],
        ),
        (&five, &["ALTER TABLE child ADD COLUMN note text"]),
    ];
    let attempt = harness
        .attempt_files("range", 3, &before, &files, limit)
        .await
        .unwrap_or_else(|failed| panic!("{failed:?}"));
    assert!(matches!(attempt, Attempt::Committed(4)));
    assert!(
        truth(
            admin,
            "SELECT (SELECT array_agg(name ORDER BY name) FROM public.applied) \
               = ARRAY['001_a.sql', '002_b''s.sql', '003.sql', '004.sql', '005.sql'] \
             AND (SELECT id FROM app.ranged) = 3 \
             AND (SELECT zone FROM public.zones) = 'Asia/Seoul' \
             AND (SELECT count(*) FROM public.child WHERE note IS NULL) = 2 \
             AND (SELECT count(*) FROM _migra.journal) = 3 \
             AND (SELECT count(*) FROM _migra.records \
                  WHERE id_right = 'migra.file-state/1') = 3",
            deadline
        )
        .await
    );
}
