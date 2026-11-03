//! Development generator only; this is not a platform provider.
use migra_platform::{NativeFileEvidence, NativePath, RelativePath};
use schemars::schema_for;
use std::{error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let check = match args.as_slice() {
        [] => false,
        [value] if value == "--check" => true,
        _ => return Err("usage: export_schemas [--check]".into()),
    };
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas");
    if !check {
        fs::create_dir_all(&directory)?;
    }
    for (name, schema) in [
        (
            "native-file-evidence-v1.schema.json",
            serde_json::to_value(schema_for!(NativeFileEvidence))?,
        ),
        (
            "native-path-v1.schema.json",
            serde_json::to_value(schema_for!(NativePath))?,
        ),
        (
            "relative-path-v1.schema.json",
            serde_json::to_value(schema_for!(RelativePath))?,
        ),
    ] {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&schema)?);
        let path = directory.join(name);
        if check {
            if fs::read(&path)? != bytes.as_bytes() {
                return Err(format!("generated schema differs: {}", path.display()).into());
            }
        } else {
            fs::write(path, bytes)?;
        }
    }
    Ok(())
}
