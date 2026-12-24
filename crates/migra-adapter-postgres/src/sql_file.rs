//! Reads one SQL file the way the tool that wrote it does: the version in its
//! name, the part that is applied, and the values put into that part.
//!
//! The tern rules are those of tern 2.4.3. It cuts the file at the first
//! separator, trims the part above it, and evaluates that part as a Go
//! template. Only `{{.name}}` is supported here. Functions, conditions, nested
//! templates and trim markers are refused, never copied into the SQL.
use migra_contracts::sql_source::{FileFormat, SqlSource, value_name};

const SEPARATOR: &str = "---- create above / drop below ----";
const OWN_TRANSACTION: &str = "---- tern: disable-tx ----";

/// The version of a file to apply. `None` is a file the tool skips.
pub fn version(format: FileFormat, name: &str) -> Result<Option<i64>, &'static str> {
    let Some((number, rest)) = name.split_once('_') else {
        return Ok(None);
    };
    if number.is_empty()
        || !number.bytes().all(|b| b.is_ascii_digit())
        || !rest
            .strip_suffix(".sql")
            .is_some_and(|name| !name.is_empty())
    {
        return Ok(None);
    }
    if format == FileFormat::Plain && rest.ends_with(".down.sql") {
        return Ok(None);
    }
    let version: i64 = number.parse().map_err(|_| "file-version")?;
    // tern counts from 1 and keeps the version in an int4 column.
    if format == FileFormat::Tern && !(1..=i64::from(i32::MAX)).contains(&version) {
        return Err("file-version");
    }
    Ok(Some(version))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rendered {
    pub sql: String,
    /// Line of the file where `sql` starts, from 1. Values never add lines.
    pub line: usize,
    /// The same part before values were put in, when they changed it.
    pub template: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokenReason {
    /// tern would run this file outside a transaction.
    OwnTransaction,
    /// Anything in `{{ }}` other than `.name`.
    Expression,
    /// `{{.name}}` without a declared value.
    UnknownValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Broken {
    pub reason: BrokenReason,
    /// Line in the file, from 1.
    pub line: usize,
}

fn lines(text: &str) -> usize {
    text.bytes().filter(|b| *b == b'\n').count()
}

/// The applied part of `file` with its values filled in.
pub fn render(source: &SqlSource, file: &str) -> Result<Rendered, Broken> {
    match source.format {
        FileFormat::Plain => rendered(source, file, 1),
        FileFormat::Tern => {
            let part = file.split_once(SEPARATOR).map_or(file, |(up, _)| up);
            let start = part.len() - part.trim_start().len();
            rendered(source, part.trim(), 1 + lines(&part[..start]))
        }
    }
}

/// The part of a tern `file` that undoes it. `None` when there is none.
pub fn render_down(source: &SqlSource, file: &str) -> Result<Option<Rendered>, Broken> {
    if source.format != FileFormat::Tern {
        return Ok(None);
    }
    let part = file.split_once(SEPARATOR).map_or("", |(_, down)| down);
    let start = file.len() - part.trim_start().len();
    match part.trim() {
        "" => Ok(None),
        part => rendered(source, part, 1 + lines(&file[..start])).map(Some),
    }
}

fn rendered(source: &SqlSource, part: &str, line: usize) -> Result<Rendered, Broken> {
    let sql = fill(source, part, line)?;
    if source.format == FileFormat::Tern
        && let Some(at) = sql
            .split('\n')
            .position(|text| text.strip_suffix('\r').unwrap_or(text) == OWN_TRANSACTION)
    {
        return Err(Broken {
            reason: BrokenReason::OwnTransaction,
            line: line + at,
        });
    }
    let template = (sql != part).then(|| part.to_owned());
    Ok(Rendered {
        sql,
        line,
        template,
    })
}

/// `part` with its values filled in. It starts at `line` of its file.
pub fn fill(source: &SqlSource, part: &str, line: usize) -> Result<String, Broken> {
    // A plain file is a template only when values are declared for it.
    if source.format == FileFormat::Plain && source.values.is_empty() {
        return Ok(part.to_owned());
    }
    let mut sql = String::with_capacity(part.len());
    let mut rest = part;
    while let Some((before, action)) = rest.split_once("{{") {
        sql.push_str(before);
        let broken = |reason| Broken {
            reason,
            line: line + lines(&part[..part.len() - action.len()]),
        };
        let (action, after) = action
            .split_once("}}")
            .ok_or_else(|| broken(BrokenReason::Expression))?;
        let name = action
            .trim_matches([' ', '\t'])
            .strip_prefix('.')
            .filter(|name| value_name(name))
            .ok_or_else(|| broken(BrokenReason::Expression))?;
        let value = source
            .values
            .get(name)
            .ok_or_else(|| broken(BrokenReason::UnknownValue))?;
        sql.push_str(value.as_str());
        rest = after;
    }
    sql.push_str(rest);
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source(format: &str, values: serde_json::Value) -> SqlSource {
        serde_json::from_value(
            json!({"kind":"migra.sql_source","format_revision":1,"source_id":"app",
                "directory":"sql","format":format,"values":values,"record":{"type":"advance"}}),
        )
        .unwrap()
    }

    #[test]
    fn versions_come_from_file_names() {
        use FileFormat::{Plain, Tern};
        for (name, plain, tern) in [
            ("001_a.sql", Ok(Some(1)), Ok(Some(1))),
            (
                "20240102030405_a.up.sql",
                Ok(Some(20240102030405)),
                Err("file-version"),
            ),
            ("2_a.down.sql", Ok(None), Ok(Some(2))),
            ("0_a.sql", Ok(Some(0)), Err("file-version")),
            (
                "99999999999999999999_a.sql",
                Err("file-version"),
                Err("file-version"),
            ),
            ("1_.sql", Ok(None), Ok(None)),
            ("a_1.sql", Ok(None), Ok(None)),
            ("-1_a.sql", Ok(None), Ok(None)),
            ("1_a.txt", Ok(None), Ok(None)),
            ("readme.md", Ok(None), Ok(None)),
        ] {
            assert_eq!(version(Plain, name), plain, "{name}");
            assert_eq!(version(Tern, name), tern, "{name}");
        }
    }

    #[test]
    fn tern_files_are_cut_trimmed_and_filled() {
        let source = source(
            "tern",
            json!({"schema":{"type":"identifier","value":"app"},"label":{"type":"text","value":"새 이름"}}),
        );
        let file = "\n\nALTER TABLE {{.schema}}.items ADD label text DEFAULT '{{ .label }}';\n\n\
            ---- create above / drop below ----\n\nALTER TABLE {{if .x}}items{{end}} DROP label;\n";
        assert_eq!(
            render(&source, file).unwrap(),
            Rendered {
                sql: "ALTER TABLE app.items ADD label text DEFAULT '새 이름';".into(),
                line: 3,
                template: Some(
                    "ALTER TABLE {{.schema}}.items ADD label text DEFAULT '{{ .label }}';".into()
                ),
            }
        );
        for (text, reason, line) in [
            (
                "\nSELECT 1;\n---- tern: disable-tx ----\n",
                BrokenReason::OwnTransaction,
                3,
            ),
            (
                "---- tern: disable-tx ----\r\nSELECT 1;",
                BrokenReason::OwnTransaction,
                1,
            ),
            (
                "SELECT 1;\nSELECT {{.other}};",
                BrokenReason::UnknownValue,
                2,
            ),
            (
                "\n\nSELECT\n {{.schema}}, {{ template \"a.sql\" . }};",
                BrokenReason::Expression,
                4,
            ),
            ("{{- .schema }}", BrokenReason::Expression, 1),
            ("{{.schema.name}}", BrokenReason::Expression, 1),
            ("{{.schema | upper}}", BrokenReason::Expression, 1),
            ("{{.}}", BrokenReason::Expression, 1),
            ("{{/* note */}}", BrokenReason::Expression, 1),
            ("SELECT '{{1,2},{3,4}}'::int[]", BrokenReason::Expression, 1),
            ("SELECT 1; {{.schema", BrokenReason::Expression, 1),
        ] {
            assert_eq!(
                render(&source, text),
                Err(Broken { reason, line }),
                "{text}"
            );
        }
        // Only the applied part decides.
        let below = "SELECT 1;\n---- create above / drop below ----\n---- tern: disable-tx ----\n";
        assert_eq!(render(&source, below).unwrap().sql, "SELECT 1;");
        assert_eq!(
            render_down(&source, below),
            Err(Broken {
                reason: BrokenReason::OwnTransaction,
                line: 3
            })
        );
    }

    #[test]
    fn the_part_below_the_first_separator_undoes_a_tern_file() {
        let values = json!({"t":{"type":"identifier","value":"items"}});
        let tern = source("tern", values.clone());
        let file = "CREATE TABLE {{.t}} ();\r\n---- create above / drop below ----\r\n\n\
                    DROP TABLE {{.t}};\n---- create above / drop below ----\nSELECT 1;\n";
        let down = render_down(&tern, file).unwrap().unwrap();
        assert_eq!(
            down.sql,
            "DROP TABLE items;\n---- create above / drop below ----\nSELECT 1;"
        );
        assert_eq!((down.line, down.template.is_some()), (4, true));
        for none in [
            "SELECT 1;",
            "SELECT 1;\n---- create above / drop below ----",
            "SELECT 1;\n---- create above / drop below ----\n \n",
        ] {
            assert_eq!(render_down(&tern, none), Ok(None), "{none}");
        }
        let unknown = "SELECT 1;\n---- create above / drop below ----\n\nSELECT {{.u}};";
        assert_eq!(render_down(&tern, unknown).unwrap_err().line, 4);
        assert_eq!(render_down(&source("plain", values), file), Ok(None));
    }

    #[test]
    fn plain_files_are_templates_only_with_values() {
        let text = "\nSELECT '{{1,2},{3,4}}'::int[], '{{.a}}';\n";
        let literal = render(&source("plain", json!({})), text).unwrap();
        assert_eq!((literal.sql.as_str(), literal.line), (text, 1));
        assert_eq!(literal.template, None);
        let values = source("plain", json!({"a":{"type":"text","value":"x"}}));
        assert_eq!(render(&values, " {{.a}} }}\n").unwrap().sql, " x }}\n");
        assert_eq!(
            render(&values, text).unwrap_err().reason,
            BrokenReason::Expression
        );
    }
}
