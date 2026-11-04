use std::{error::Error, path::PathBuf};
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let check = match arguments.as_slice() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => return Err("usage: export_payload_schemas [--check]".into()),
    };
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&migra_adapter_postgres::payload::schema_bundle()?)?
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas/payloads-v1.schema.json");
    if check {
        if std::fs::read(path)? != bytes.as_bytes() {
            return Err("PostgreSQL payload schema is stale".into());
        }
    } else {
        std::fs::write(path, bytes)?;
    }
    Ok(())
}
