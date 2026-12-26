//! A split SQL file run statement by statement on the actual server.
use super::*;
use migra_adapter_postgres::script;

/// Every statement leaves one row in `public.log`, or an object the next needs.
const FILE: &str = r#"
-- A table; the comment's semicolon ends nothing.
CREATE TABLE public.log (id integer GENERATED ALWAYS AS IDENTITY, note text);
CREATE TABLE public.source (id integer); /* outer /* inner; */ ; */
CREATE RULE copied AS ON INSERT TO public.source DO ALSO
    (INSERT INTO public.log (note) VALUES ('rule;1'); INSERT INTO public.log (note) VALUES ('rule;2'));
INSERT INTO public.source VALUES (1);
CREATE FUNCTION public.classify(value integer) RETURNS text LANGUAGE sql
BEGIN ATOMIC
    SELECT 'ignored;';
    SELECT CASE WHEN $1 > 0 THEN 'positive;' ELSE 'other;' END;
END;
INSERT INTO public.log (note) VALUES (public.classify(1));
DO $한$ BEGIN INSERT INTO public.log (note) VALUES ($$do;$$); END; $한$;
INSERT INTO public.log (note) VALUES (E'escaped\';' -- the string goes on
    ' and \'continued;');
INSERT INTO public.log (note) VALUES ('back\'), (U&'\0061;'), ($a$ $b$; $a$);
ALTER TABLE public.log ADD COLUMN "odd;name" text DEFAULT 'x;'
"#;

const NOTES: [&str; 8] = [
    "rule;1",
    "rule;2",
    "positive;",
    "do;",
    "escaped'; and 'continued;",
    r"back\",
    "a;",
    " $b$; ",
];

#[test]
#[ignore = "devtools run test:postgres-script provisions an isolated PostgreSQL fixture"]
fn split_statements_run_one_at_a_time() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let fixture = Fixture::from_runner();
            let deadline = Instant::now() + Duration::from_secs(15);
            // The extended protocol refuses the file as it is.
            let mut unsplit = fixture.connect(deadline).await;
            let refused = unsplit.prepare(FILE, &[], deadline).await.err().unwrap();
            assert_eq!(refused.sqlstate.as_deref(), Some("42601"));
            let mut session = fixture.connect(deadline).await;
            let spans = script::statements(FILE).unwrap().ranges;
            assert_eq!(spans.len(), 10);
            for span in spans {
                let sql = &FILE[span];
                let statement = session
                    .prepare(sql, &[], deadline)
                    .await
                    .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
                session
                    .execute(&statement, &[], deadline)
                    .await
                    .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
            }
            let query = session
                .prepare("SELECT note FROM public.log ORDER BY id", &[], deadline)
                .await
                .unwrap();
            let limits = QueryLimits {
                rows: 16,
                cell_bytes: 64,
                total_bytes: 1024,
            };
            let reply = session.query(&query, &[], limits, deadline).await.unwrap();
            let notes: Vec<_> = reply
                .rows()
                .iter()
                .map(|row| match row.as_slice() {
                    [QueryValue::Text(note)] => note.as_str(),
                    _ => panic!("one text column"),
                })
                .collect();
            assert_eq!(notes, NOTES);
        });
}
