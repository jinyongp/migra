# Install Migra

## Use a published release

Check the supported platforms and available installers under [GitHub Releases](https://github.com/jinyongp/migra/releases). The [one-line installers](../README.md#install) follow the approved stable release and verify the downloaded package before installing it.

- On a fresh home directory, the installer selects the installed version. An existing selection stays in place.
- On Linux and WSL, add `$HOME/.local/bin` to your `PATH` if your shell cannot find `migra`.

Check the selected executable with `migra version`.

## Install a fixed version

Copy the exact tag from the release you want. Insert it into the installer URL as `https://jinyongp.dev/migra/<tag>/install.sh` or `https://jinyongp.dev/migra/<tag>/install.ps1`. Use that URL in the same one-line command.

For a project, keep `migra.lock.json` with the project so its tool and interpretation selections stay fixed.

## Build from source

Use Linux or WSL with rustup and a C toolchain. The checkout selects the Rust toolchain and `Cargo.lock` pins dependencies. Run these commands from the repository root.

```sh
cargo build --locked -p migra-cli --features bundled-sqlite --bin migra
export PATH="$(cd "${CARGO_TARGET_DIR:-target}/debug" && pwd):$PATH"
migra version
```

Continue with the [first migration draft](../README.md#first-migration-draft).
