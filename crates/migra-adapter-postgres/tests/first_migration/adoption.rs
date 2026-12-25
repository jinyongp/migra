//! Adoption observation over an existing PostgreSQL schema: business schema
//! evidence, raw ledger reads under explicit locations and roles, and the
//! comparison the bootstrap transaction makes before creating `_migra`.
use super::*;
use crate::bootstrap_failure;
use migra_adapter_postgres::{
    catalog,
    driver::PgSession,
    history::{AdoptionExpectation, AllowedLedger},
    ledger::{AuthorityBootstrapOutcome, BootstrapDestination, BootstrapMetadata},
};

const ROLES: [&str; 3] = ["migra_reader", "migra_bypass", "migra_owner"];

pub(super) async fn run(session: &mut PgSession, sql: &str, deadline: Instant) {
    let statement = session
        .prepare(sql, &[], deadline)
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
    session
        .execute(&statement, &[], deadline)
        .await
        .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
}

async fn migra_absent(session: &mut PgSession, deadline: Instant) -> bool {
    let query = session
        .prepare(
            "SELECT pg_catalog.to_regnamespace('_migra') IS NULL",
            &[],
            deadline,
        )
        .await
        .unwrap();
    let rows = session
        .query(
            &query,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 8,
                total_bytes: 256,
            },
            deadline,
        )
        .await
        .unwrap();
    matches!(rows.rows(), [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]))
}

pub(super) fn ledger(
    schema: &str,
    table: &str,
    columns: &[(&str, LedgerScalar)],
    key: &[&str],
) -> LedgerObservationSpec {
    LedgerObservationSpec {
        source_id: name("fixture-ledger"),
        schema: Some(schema.into()),
        table: table.into(),
        columns: columns
            .iter()
            .map(|(column, scalar)| LedgerColumn {
                name: (*column).into(),
                scalar: *scalar,
            })
            .collect(),
        key: key.iter().map(|column| (*column).into()).collect(),
    }
}

fn history() -> LedgerObservationSpec {
    ledger(
        "public",
        "history",
        &[
            ("version", LedgerScalar::Integer),
            ("name", LedgerScalar::Text),
            ("checksum", LedgerScalar::Blob),
            ("applied", LedgerScalar::Boolean),
            ("applied_at", LedgerScalar::Timestamp),
        ],
        &["version"],
    )
}

fn kinds(snapshot: &serde_json::Value, kind: &str) -> Vec<String> {
    snapshot["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|object| object["kind"] == kind)
        .map(|object| object["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
#[ignore = "devtools run test:postgres-adopt-existing provisions an isolated TLS database"]
fn adoption_reads_schema_and_ledgers_and_refuses_drift() {
    let fixture = Fixture::from_runner();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(scenario(fixture));
}

async fn scenario(fixture: Fixture) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let password = std::fs::read_to_string(fixture.files.join("password")).unwrap();
    let mut admin = fixture.connect(deadline).await;
    for sql in [
        // PostgreSQL renders the timestamptz default in the session's time
        // zone, so the plan and the bootstrap must read it in the same one.
        "ALTER ROLE migra_fixture SET timezone = 'Asia/Seoul'",
        "CREATE TYPE public.mood AS ENUM ('ok', 'bad')",
        "CREATE TABLE public.accounts (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
         email text NOT NULL UNIQUE, note varchar(20) DEFAULT 'x' CHECK (note <> ''), \
         mood public.mood, joined timestamptz DEFAULT '2026-01-01 00:00:00+00')",
        "CREATE INDEX accounts_note ON public.accounts (note)",
        "CREATE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql \
         AS $$BEGIN RETURN NEW; END$$",
        "CREATE TRIGGER accounts_touch BEFORE UPDATE ON public.accounts \
         FOR EACH ROW EXECUTE FUNCTION public.touch()",
        "CREATE VIEW public.account_emails AS SELECT email FROM public.accounts",
        "CREATE TABLE public.history (version bigint PRIMARY KEY, name text NOT NULL, \
         checksum bytea, applied boolean NOT NULL DEFAULT true, applied_at timestamptz NOT NULL)",
        "INSERT INTO public.history VALUES \
         (1, 'init', '\\x0aff', true, '2026-01-02 03:04:05.123456+00'), \
         (2, 'second', NULL, false, '2026-01-03 00:00:00+09')",
        "CREATE SCHEMA ops",
        "CREATE TABLE ops.history (id integer PRIMARY KEY, name text, secret text)",
        "INSERT INTO ops.history VALUES (1, 'ops-one', 'hidden')",
        "CREATE TABLE public.parted (id integer, at date) PARTITION BY RANGE (at)",
        "CREATE TABLE public.parted_2026 PARTITION OF public.parted \
         FOR VALUES FROM ('2026-01-01') TO ('2027-01-01')",
        "CREATE TABLE public.base_log (id integer)",
        "CREATE TABLE public.child_log () INHERITS (public.base_log)",
        "CREATE TABLE public.guarded (id integer PRIMARY KEY, owner text)",
        "INSERT INTO public.guarded VALUES (1, 'a'), (2, 'b')",
        "ALTER TABLE public.guarded ENABLE ROW LEVEL SECURITY",
        "CREATE POLICY guarded_a ON public.guarded FOR SELECT USING (owner = 'a')",
    ] {
        run(&mut admin, sql, deadline).await;
    }
    for role in ROLES {
        let bypass = if role == "migra_bypass" {
            " BYPASSRLS"
        } else {
            ""
        };
        run(
            &mut admin,
            &format!("CREATE ROLE {role} LOGIN{bypass} PASSWORD '{password}'"),
            deadline,
        )
        .await;
        run(
            &mut admin,
            &format!("GRANT USAGE ON SCHEMA public, ops TO {role}"),
            deadline,
        )
        .await;
    }
    for sql in [
        // Column-level grants only: the reader never sees other columns.
        "GRANT SELECT (version, name, checksum, applied, applied_at) ON public.history TO migra_reader",
        "GRANT SELECT ON public.guarded TO migra_reader, migra_bypass",
        "ALTER TABLE public.guarded OWNER TO migra_owner",
        "GRANT SELECT (email), UPDATE (note) ON public.accounts TO migra_reader WITH GRANT OPTION",
        "REVOKE ALL ON public.base_log FROM migra_fixture",
        "REVOKE ALL ON FUNCTION public.touch() FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO migra_reader",
    ] {
        run(&mut admin, sql, deadline).await;
    }

    let authority = TestAuthority::new(None);
    let auth = authority.issuer.issue_authorization(true);
    let secret_issuer = Arc::new(HandleIssuer::create());
    let secret_auth = secret_issuer.issue_authorization(());
    let codec = record_codec();
    let call = CallContext {
        correlation_id: id("adoption"),
        deadline: Some(deadline),
        budget: ResourceBudget {
            limits: Default::default(),
        },
    };
    let clock = |_: &CallContext| Ok(stamp().observed_at);
    let closed = Arc::new(AtomicUsize::new(0));
    let mut target = target();
    // Schema evidence is returned only for a confirmed identity and scope.
    target.expected_identity = Some(ObservedTargetIdentity::Database {
        physical_target_id: fixture.expected_database(deadline).await,
        target_incarnation: None,
        authority_presence: AuthorityPresence::Absent,
    });
    let lease = || {
        Some(CredentialLease {
            auth: &secret_auth,
            lease: Box::new(FixtureLease {
                issuer: Arc::clone(&secret_issuer),
                provider: artifact("credentials"),
                purpose: credential_purpose(&authority.actor, &target),
                password: Zeroizing::new(password.as_bytes().to_vec()),
                closed: closed.clone(),
            }),
        })
    };
    let reader = |user: &str, allowed: Vec<AllowedLedger>| {
        let mut registered = registration(&fixture, &target);
        registered.endpoint.user = user.into();
        registered.limits.statement_bytes = 64 * 1024;
        registered.scope.as_mut().unwrap().ledgers = allowed;
        PostgresInspector::new(registered, &authority, &codec, &clock, &issue).unwrap()
    };
    macro_rules! observe {
        ($inspector:expr, $ledgers:expr $(,)?) => {
            $inspector.observe_ledgers(LedgerObservationRequest {
                ctx: &call,
                auth: &auth,
                actor: &authority.actor,
                target: target.clone(),
                ledgers: $ledgers,
                record_check: true,
                file_state: None,
                checks: None,
                credential: lease(),
            })
        };
    }
    let refused = |result: Result<LedgerObservationReport, PortError>, code| {
        assert!(
            matches!(&result, Err(error) if error.code == code),
            "expected {code:?}, got {:?}",
            result
                .as_ref()
                .map(|report| report.ledgers.len())
                .map_err(|error| error.code)
        );
    };

    // Business schema evidence: every object by kind and logical name.
    let admin_reader = reader(
        "migra_fixture",
        vec![AllowedLedger {
            schema: "ops".into(),
            table: "history".into(),
            columns: vec!["id".into(), "name".into()],
        }],
    );
    let inspected = admin_reader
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
        .unwrap();
    let snapshot = inspected.catalog.expect("a catalog");
    assert_eq!(snapshot["server_major"], u64::from(fixture.major));
    assert_eq!(snapshot["unsupported"], serde_json::json!([]));
    // Stored evidence cannot carry JSON null.
    fn has_null(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Null => true,
            serde_json::Value::Array(items) => items.iter().any(has_null),
            serde_json::Value::Object(map) => map.values().any(has_null),
            _ => false,
        }
    }
    assert!(!has_null(&snapshot));
    assert!(kinds(&snapshot, "table").contains(&"accounts".into()));
    assert!(kinds(&snapshot, "view").contains(&"account_emails".into()));
    assert!(kinds(&snapshot, "trigger").contains(&"accounts.accounts_touch".into()));
    assert!(kinds(&snapshot, "function").contains(&"touch()".into()));
    assert!(kinds(&snapshot, "enum").contains(&"mood".into()));
    assert!(kinds(&snapshot, "policy").contains(&"guarded.guarded_a".into()));
    assert!(kinds(&snapshot, "index").contains(&"accounts_note".into()));
    assert!(kinds(&snapshot, "sequence").contains(&"accounts_id_seq".into()));
    // PostgreSQL 18 NOT NULL rows are represented by the column on both majors.
    let constraints = kinds(&snapshot, "constraint");
    assert!(constraints.contains(&"accounts.accounts_pkey".into()));
    assert!(constraints.contains(&"accounts.accounts_note_check".into()));
    assert!(!constraints.iter().any(|name| name.ends_with("_not_null")));
    assert!(!snapshot.to_string().contains("ops-one"));
    assert!(!snapshot.to_string().contains("\"secret\""));
    // Owners by role name, and privileges only where they are not the default.
    let definition = |kind: &str, name: &str| {
        let found = |object: &&serde_json::Value| object["kind"] == kind && object["name"] == name;
        let object = snapshot["objects"].as_array().unwrap().iter().find(found);
        object.expect(name)["definition"].clone()
    };
    let granted = |grantee: &str, privilege: &str| serde_json::json!({"grantee":grantee,"privileges":[privilege]});
    let grantable = |privilege: &str| serde_json::json!([{"grantee":"migra_reader","privileges":[privilege],"grantable":[privilege]}]);
    let accounts = definition("table", "accounts");
    assert_eq!(accounts["owner"], "migra_fixture");
    assert!(accounts.get("privileges").is_none());
    assert_eq!(
        accounts["column_privileges"],
        serde_json::json!([{"column":"email","privileges":grantable("SELECT")},
            {"column":"note","privileges":grantable("UPDATE")}])
    );
    let guarded = definition("table", "guarded");
    assert_eq!(guarded["owner"], "migra_owner");
    assert_eq!(guarded["privileges"][0], granted("migra_bypass", "SELECT"));
    assert_eq!(guarded["privileges"][1]["grantee"], "migra_owner");
    assert_eq!(guarded["privileges"][2], granted("migra_reader", "SELECT"));
    // Everything revoked is not the same as nothing granted.
    assert_eq!(
        definition("table", "base_log")["privileges"],
        serde_json::json!([])
    );
    assert_eq!(
        definition("function", "touch()")["privileges"],
        serde_json::json!([granted("migra_fixture", "EXECUTE")])
    );
    let public = definition("schema", "public")["privileges"].to_string();
    assert!(ROLES.iter().all(|role| public.contains(role)), "{public}");
    assert_eq!(
        kinds(&snapshot, "default_privileges"),
        ["migra_fixture.functions", "migra_fixture.tables"]
    );
    assert_eq!(
        definition("default_privileges", "migra_fixture.tables")["privileges"],
        serde_json::json!([granted("migra_reader", "SELECT")])
    );

    // Raw ledger rows with portable spellings, in key order.
    let report = observe!(&admin_reader, vec![history()]).await.unwrap();
    let [observed] = report.ledgers.as_slice() else {
        panic!("one ledger");
    };
    assert_eq!(
        observed.rows,
        [
            vec![
                LedgerValue::Integer("1".into()),
                LedgerValue::Text("init".into()),
                LedgerValue::Blob("0aff".into()),
                LedgerValue::Boolean(true),
                LedgerValue::Timestamp("2026-01-02T03:04:05.123456Z".into()),
            ],
            vec![
                LedgerValue::Integer("2".into()),
                LedgerValue::Text("second".into()),
                LedgerValue::Null,
                LedgerValue::Boolean(false),
                LedgerValue::Timestamp("2026-01-02T15:00:00.000000Z".into()),
            ],
        ]
    );
    assert_eq!(observed.definition.columns[0].declared_type, "bigint");
    assert!(observed.definition.columns[1].not_null);
    let ops = |columns: &[&str]| {
        ledger(
            "ops",
            "history",
            &columns
                .iter()
                .map(|column| {
                    (
                        *column,
                        if *column == "id" {
                            LedgerScalar::Integer
                        } else {
                            LedgerScalar::Text
                        },
                    )
                })
                .collect::<Vec<_>>(),
            &["id"],
        )
    };
    let allowed = observe!(&admin_reader, vec![ops(&["id", "name"])])
        .await
        .unwrap();
    assert_eq!(
        allowed.ledgers[0].rows,
        [vec![
            LedgerValue::Integer("1".into()),
            LedgerValue::Text("ops-one".into())
        ]]
    );
    // Outside the scope only the allowed columns of an allowed table.
    refused(
        observe!(&admin_reader, vec![ops(&["id", "secret"])]).await,
        ErrorCode::Denied,
    );
    refused(
        observe!(&reader("migra_fixture", vec![]), vec![ops(&["id", "name"])]).await,
        ErrorCode::Denied,
    );
    // Only plain tables outside partition and inheritance trees are ledgers.
    for table in [
        "parted",
        "parted_2026",
        "base_log",
        "child_log",
        "account_emails",
    ] {
        refused(
            observe!(
                &admin_reader,
                vec![ledger(
                    "public",
                    table,
                    &[("id", LedgerScalar::Integer)],
                    &[]
                )],
            )
            .await,
            ErrorCode::Unsupported,
        );
    }
    refused(
        observe!(
            &admin_reader,
            vec![ledger(
                "public",
                "history",
                &[("name", LedgerScalar::Integer)],
                &[]
            )],
        )
        .await,
        ErrorCode::Conflict,
    );
    refused(
        observe!(
            &admin_reader,
            vec![ledger(
                "public",
                "absent",
                &[("id", LedgerScalar::Integer)],
                &[]
            )],
        )
        .await,
        ErrorCode::Conflict,
    );

    // A SELECT-only role with column grants reads the ledger and the schema.
    let column_reader = reader("migra_reader", vec![]);
    let granted = observe!(&column_reader, vec![history()]).await.unwrap();
    assert_eq!(granted.ledgers[0].rows, observed.rows);
    // Recording in a ledger needs more than reading or inserting: the lock
    // against other writers takes a wider privilege. The role's own string
    // setting is reported too.
    let check = |conforming_strings, lockable| {
        Some(LedgerRecordCheck {
            conforming_strings,
            lockable,
            // `applied` has a default and `checksum` may be null.
            required: ["version", "name", "applied_at"].map(str::to_owned).into(),
        })
    };
    assert_eq!(report.record_check, check(true, true));
    assert_eq!(granted.record_check, check(true, false));
    for (statement, expected) in [
        (
            "GRANT INSERT ON public.history TO migra_reader",
            check(true, false),
        ),
        (
            "GRANT UPDATE ON public.history TO migra_reader",
            check(true, true),
        ),
        (
            "ALTER ROLE migra_reader SET standard_conforming_strings = off",
            check(false, true),
        ),
    ] {
        run(&mut admin, statement, deadline).await;
        let report = observe!(&column_reader, vec![history()]).await.unwrap();
        assert_eq!(report.record_check, expected, "{statement}");
    }
    for statement in [
        "REVOKE INSERT, UPDATE ON public.history FROM migra_reader",
        "ALTER ROLE migra_reader RESET standard_conforming_strings",
    ] {
        run(&mut admin, statement, deadline).await;
    }
    // Row security never returns a filtered subset.
    let guarded = || {
        ledger(
            "public",
            "guarded",
            &[("id", LedgerScalar::Integer)],
            &["id"],
        )
    };
    refused(
        observe!(&column_reader, vec![guarded()]).await,
        ErrorCode::Denied,
    );
    let all_rows = vec![
        vec![LedgerValue::Integer("1".into())],
        vec![LedgerValue::Integer("2".into())],
    ];
    for role in ["migra_bypass", "migra_owner"] {
        let report = observe!(&reader(role, vec![]), vec![guarded()])
            .await
            .unwrap();
        assert_eq!(report.ledgers[0].rows, all_rows, "{role}");
    }
    run(
        &mut admin,
        "ALTER TABLE public.guarded FORCE ROW LEVEL SECURITY",
        deadline,
    )
    .await;
    refused(
        observe!(&reader("migra_owner", vec![]), vec![guarded()]).await,
        ErrorCode::Denied,
    );
    run(
        &mut admin,
        "ALTER TABLE public.guarded NO FORCE ROW LEVEL SECURITY",
        deadline,
    )
    .await;

    // Unsupported objects are reported instead of adopted.
    run(
        &mut admin,
        "CREATE AGGREGATE public.total(integer) (SFUNC = pg_catalog.int4pl, STYPE = integer)",
        deadline,
    )
    .await;
    let partial = admin_reader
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
        .unwrap();
    assert_eq!(partial["unsupported"][0]["kind"], "aggregate");
    run(&mut admin, "DROP AGGREGATE public.total(integer)", deadline).await;

    // The bootstrap transaction compares schema and ledgers before writing.
    let expected = AdoptionExpectation {
        catalog: snapshot.clone(),
        ledgers: vec![(history(), observed.clone())],
        allowed: vec![],
        others: vec![],
    };
    let schemas = ["public".to_owned()];
    let endpoint = fixture.endpoint();
    let metadata = BootstrapMetadata {
        physical_target_id: fixture.expected_database(deadline).await,
        target_incarnation: id("adopted-incarnation"),
        request_id: id("adoption-bootstrap"),
        meaning_digest: crate::digest("fixture/adoption", b"existing database"),
        record: b"fixture adoption record".to_vec(),
    };
    let bootstrap = |expectation: AdoptionExpectation| {
        let metadata = metadata.clone();
        let endpoint = &endpoint;
        let schemas = &schemas;
        let fixture = &fixture;
        async move {
            let mut guard = fixture.guard(deadline).await;
            guard
                .bootstrap_authority_metadata(
                    BootstrapDestination {
                        endpoint,
                        required_schemas: schemas,
                        mode: BootstrapMode::Create,
                        adoption: Some(&expectation),
                        evidence: None,
                    },
                    metadata,
                    async { Ok(()) },
                    deadline,
                )
                .await
        }
    };
    let drift = |outcome: AuthorityBootstrapOutcome| {
        assert!(matches!(outcome, AuthorityBootstrapOutcome::AdoptionDrift));
    };
    let mut other_major = expected.clone();
    other_major.catalog["server_major"] = serde_json::json!(fixture.major + 1);
    drift(bootstrap(other_major).await);
    let mut patch = expected.clone();
    patch.catalog["server_version_num"] = serde_json::json!(1);
    assert!(catalog::same_schema(&patch.catalog, &snapshot));
    // Granting and revoking again leaves an explicit list of the default
    // privileges, which is the same schema.
    for (change, undo) in [
        (
            "GRANT DELETE ON public.accounts TO migra_reader",
            "REVOKE DELETE ON public.accounts FROM migra_reader",
        ),
        (
            "ALTER TABLE public.parted OWNER TO migra_owner",
            "ALTER TABLE public.parted OWNER TO migra_fixture",
        ),
    ] {
        run(&mut admin, change, deadline).await;
        drift(bootstrap(expected.clone()).await);
        run(&mut admin, undo, deadline).await;
    }
    run(
        &mut admin,
        "CREATE OR REPLACE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql \
         AS $$BEGIN RETURN OLD; END$$",
        deadline,
    )
    .await;
    drift(bootstrap(expected.clone()).await);
    run(
        &mut admin,
        "CREATE OR REPLACE FUNCTION public.touch() RETURNS trigger LANGUAGE plpgsql \
         AS $$BEGIN RETURN NEW; END$$",
        deadline,
    )
    .await;
    run(
        &mut admin,
        "INSERT INTO public.history VALUES (3, 'late', NULL, true, '2026-02-01 00:00:00+00')",
        deadline,
    )
    .await;
    drift(bootstrap(expected.clone()).await);
    run(
        &mut admin,
        "DELETE FROM public.history WHERE version = 3",
        deadline,
    )
    .await;
    // A ledger write is not schema drift once the ledger is excluded from it,
    // but a business schema change still is.
    run(
        &mut admin,
        "ALTER TABLE public.accounts ADD COLUMN extra integer",
        deadline,
    )
    .await;
    drift(bootstrap(expected.clone()).await);
    run(
        &mut admin,
        "ALTER TABLE public.accounts DROP COLUMN extra",
        deadline,
    )
    .await;
    assert!(migra_absent(&mut admin, deadline).await);
    match bootstrap(expected.clone()).await {
        AuthorityBootstrapOutcome::Created(created) => assert_eq!(created.revision, 1),
        AuthorityBootstrapOutcome::NotSent { failure, .. }
        | AuthorityBootstrapOutcome::Unknown { failure, .. } => bootstrap_failure(failure),
        _ => panic!("unchanged adoption must create authority"),
    }
    assert!(!migra_absent(&mut admin, deadline).await);
    // The original request is recognized without comparing again.
    drop(expected);
    assert!(matches!(
        bootstrap(AdoptionExpectation {
            catalog: serde_json::json!({}),
            ledgers: vec![],
            allowed: vec![],
            others: vec![],
        })
        .await,
        AuthorityBootstrapOutcome::Existing(_)
    ));
}
