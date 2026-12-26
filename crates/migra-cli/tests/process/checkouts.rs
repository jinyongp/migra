//! One project in several folders and Migra homes.
use super::*;
use serde_json::Value;

const CONFIG: &str = "migra.toml";
const LOCK: &str = "migra.lock.json";

pub(super) struct Machine(Project);
impl Machine {
    pub(super) fn new() -> Self {
        Self(Project::new())
    }
    pub(super) fn folder(&self, name: &str) -> PathBuf {
        let path = self.0.0.join(name);
        fs::create_dir_all(&path).unwrap();
        path
    }
    /// A folder with the project files of `source`, as a checkout has them.
    fn checkout(&self, name: &str, source: &Path) -> PathBuf {
        let path = self.folder(name);
        for file in [CONFIG, LOCK] {
            fs::copy(source.join(file), path.join(file)).unwrap();
        }
        path
    }
}

fn migra(folder: &Path, home: &Path, arguments: &[&str]) -> (i32, Value) {
    let output = run_with_home(
        folder,
        &[arguments, &["--output", "json"]].concat(),
        Some(home),
    );
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "{arguments:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), value)
}
pub(super) fn done(folder: &Path, home: &Path, arguments: &[&str]) -> Value {
    let (code, value) = migra(folder, home, arguments);
    assert_eq!(code, 0, "{arguments:?}: {value}");
    value
}
pub(super) fn refused(folder: &Path, home: &Path, arguments: &[&str], reason: &str) -> Value {
    let (code, value) = migra(folder, home, arguments);
    assert_ne!(code, 0, "{arguments:?}: {value}");
    assert_eq!(value["effect_status"], "none", "{value}");
    let message = value["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains(reason), "{reason} is not in {value}");
    value
}
/// The names of the environments that the project of `folder` has.
fn environments(folder: &Path, home: &Path) -> Vec<String> {
    let value = done(folder, home, &["env", "list"]);
    let mut names: Vec<String> = (value["data"]["items"].as_array().unwrap().iter())
        .map(|row| row["name"].as_str().unwrap().into())
        .collect();
    names.sort();
    names
}
fn files(folder: &Path) -> [Vec<u8>; 2] {
    [CONFIG, LOCK].map(|name| fs::read(folder.join(name)).unwrap())
}

#[test]
fn a_checkout_continues_the_project_without_the_folder_that_created_it() {
    let machine = Machine::new();
    let (home, first) = (machine.folder("home"), machine.folder("first"));
    let project = done(&first, &home, &["init"])["data"]["project_id"].clone();
    done(&first, &home, &["env", "create", "staging"]);
    let second = machine.checkout("second", &first);
    let before = files(&second);

    refused(&second, &home, &["env", "list"], "local.folder-project");
    let advice = run_with_home(&second, &["env", "list"], Some(&home));
    assert!(String::from_utf8_lossy(&advice.stderr).contains("migra init"));

    let connected = done(&second, &home, &["init"]);
    assert_eq!(connected["effect_status"], "complete");
    assert_eq!(connected["data"]["project_id"], project);
    for file in connected["data"]["files"].as_array().unwrap() {
        assert_eq!(file["created"], false, "{file}");
    }
    let again = done(&second, &home, &["init"]);
    assert_eq!(again["effect_status"], "none");
    assert_eq!(again["data"], connected["data"]);
    assert_eq!(files(&second), before);

    fs::remove_dir_all(&first).unwrap();
    assert_eq!(environments(&second, &home), ["staging"]);
    done(&second, &home, &["env", "create", "production"]);
    let third = machine.checkout("third", &second);
    done(&third, &home, &["init", "--request-id", "third"]);
    done(&third, &home, &["init", "--request-id", "third"]);
    assert_eq!(environments(&third, &home), ["production", "staging"]);

    // The folder at the first path is a new one.
    let first = machine.checkout("first", &third);
    refused(&first, &home, &["env", "list"], "local.folder-project");
    done(&first, &home, &["init"]);
    assert_eq!(environments(&first, &home), ["production", "staging"]);
    let listed = done(&third, &home, &["worktree", "list"]);
    let mut paths: Vec<_> = (listed["data"]["worktrees"].as_array().unwrap().iter())
        .map(|row| row["path"].as_str().unwrap())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [&first, &second, &third].map(|path| path.to_str().unwrap()),
        "{listed}"
    );
}

#[test]
fn a_new_home_registers_the_project_of_a_checkout() {
    let machine = Machine::new();
    let (home, first) = (machine.folder("home"), machine.folder("first"));
    let project = done(&first, &home, &["init"])["data"]["project_id"].clone();

    let other_home = machine.folder("other-home");
    let checkout = machine.checkout("checkout", &first);
    let before = files(&checkout);
    refused(
        &checkout,
        &other_home,
        &["env", "list"],
        "local.folder-project",
    );
    assert!(!other_home.join(".migra").exists());
    let registered = done(&checkout, &other_home, &["init"]);
    assert_eq!(registered["data"]["project_id"], project);
    assert_eq!(files(&checkout), before);
    done(&checkout, &other_home, &["env", "create", "local"]);
    assert_eq!(
        done(&checkout, &other_home, &["init"])["effect_status"],
        "none"
    );

    // A repository can leave out the lock file. Every folder then gets the
    // same first one.
    let unlocked = machine.checkout("unlocked", &first);
    fs::remove_file(unlocked.join(LOCK)).unwrap();
    let written = done(&unlocked, &other_home, &["init"]);
    assert_eq!(written["data"]["files"][1]["created"], true);
    assert_eq!(files(&unlocked), before);
    assert_eq!(environments(&unlocked, &other_home), ["local"]);

    // The same folder can belong to both homes.
    done(&checkout, &home, &["init"]);
    assert_eq!(environments(&checkout, &home), Vec::<String>::new());
}

#[test]
fn checkouts_connect_at_the_same_time_in_a_new_home() {
    let machine = Machine::new();
    let first = machine.folder("first");
    done(&first, &machine.folder("home"), &["init"]);
    let home = machine.folder("new-home");
    let checkouts: Vec<_> = (0..4)
        .map(|index| machine.checkout(&format!("checkout-{index}"), &first))
        .collect();
    let projects: Vec<_> = (0..2)
        .map(|index| machine.folder(&format!("project-{index}")))
        .collect();
    std::thread::scope(|scope| {
        for folder in checkouts.iter().chain(&projects) {
            scope.spawn(|| done(folder, &home, &["init"]));
        }
    });
    done(&checkouts[0], &home, &["env", "create", "shared"]);
    for checkout in &checkouts {
        assert_eq!(environments(checkout, &home), ["shared"]);
    }
    for project in &projects {
        assert_eq!(environments(project, &home), Vec::<String>::new());
    }
}

#[test]
fn a_moved_or_restored_home_keeps_its_projects() {
    let machine = Machine::new();
    let (home, first) = (machine.folder("home"), machine.folder("first"));
    done(&first, &home, &["init"]);
    let second = machine.checkout("second", &first);
    done(&second, &home, &["init"]);
    done(&second, &home, &["env", "create", "staging"]);

    let restored = machine.0.0.join("restored");
    let copied = Command::new("cp")
        .args([Path::new("-a"), home.as_path(), restored.as_path()])
        .status()
        .unwrap();
    assert!(copied.success());
    fs::remove_dir_all(&home).unwrap();
    for folder in [&first, &second] {
        assert_eq!(environments(folder, &restored), ["staging"]);
    }
    done(&second, &restored, &["env", "create", "production"]);
    let third = machine.checkout("third", &first);
    done(&third, &restored, &["init"]);
    assert_eq!(environments(&third, &restored), ["production", "staging"]);
}

#[test]
fn a_folder_with_other_project_files_is_refused_before_any_effect() {
    let machine = Machine::new();
    let (home, first) = (machine.folder("home"), machine.folder("first"));
    done(&first, &home, &["init"]);
    let folder = machine.checkout("folder", &first);
    let new_home = machine.folder("new-home");
    for (arguments, reason) in [
        (
            vec!["init", "--project-id", "another"],
            "project.config-identity",
        ),
        (vec!["init", "--name", "another"], "project.config-exists"),
    ] {
        refused(&folder, &home, &arguments, reason);
        refused(&folder, &new_home, &arguments, reason);
    }

    let [config, lock] = files(&folder);
    let other = machine.folder("other");
    done(&other, &home, &["init"]);
    let cases = [
        (
            CONFIG,
            b"kind = 'migra.project'\n".to_vec(),
            "project.config",
        ),
        (LOCK, b"{}\n".to_vec(), "lock.file-invalid"),
        (
            LOCK,
            fs::read(other.join(LOCK)).unwrap(),
            "lock.file-project",
        ),
    ];
    for (name, bytes, reason) in cases {
        fs::write(folder.join(name), bytes).unwrap();
        refused(&folder, &home, &["init"], reason);
        refused(&folder, &new_home, &["init"], reason);
        fs::write(folder.join(CONFIG), &config).unwrap();
        fs::write(folder.join(LOCK), &lock).unwrap();
    }
    assert!(!new_home.join(".migra").exists());
    done(&folder, &home, &["init"]);
}

/// A home gets the documents that a lock pins from the Migra that runs there.
/// If this fails, a document changed that published releases have pinned: put
/// it back, and describe the change in a new revision or profile.
#[test]
fn a_new_home_knows_every_document_that_a_published_lock_pins() {
    let machine = Machine::new();
    let published = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/published-0.5.0");
    let folder = machine.checkout("folder", &published);
    let before = files(&folder);
    done(&folder, &machine.folder("home"), &["init"]);
    assert_eq!(files(&folder), before);
}

#[test]
fn an_unlinked_folder_connects_again_and_can_change_its_project() {
    let machine = Machine::new();
    let (home, first) = (machine.folder("home"), machine.folder("first"));
    done(&first, &home, &["init"]);
    let folder = machine.checkout("folder", &first);
    done(&folder, &home, &["init"]);
    let path = folder.to_str().unwrap();
    let listed = done(&first, &home, &["worktree", "list"]);
    let row = (listed["data"]["worktrees"].as_array().unwrap().iter())
        .find(|row| row["path"] == path)
        .unwrap_or_else(|| panic!("{listed}"));
    let [id, revision] = ["worktree_id", "revision"].map(|name| row[name].as_str().unwrap());
    done(
        &first,
        &home,
        &["worktree", "unlink", id, "--if-revision", revision],
    );
    refused(&folder, &home, &["env", "list"], "local.existing-project");
    done(&folder, &home, &["init"]);
    assert_eq!(environments(&folder, &home), Vec::<String>::new());

    let other = machine.folder("other");
    done(&other, &home, &["init"]);
    done(&other, &home, &["env", "create", "other"]);
    for name in [CONFIG, LOCK] {
        fs::copy(other.join(name), folder.join(name)).unwrap();
    }
    refused(&folder, &home, &["env", "list"], "local.existing-project");
    done(&folder, &home, &["init"]);
    assert_eq!(environments(&folder, &home), ["other"]);
}
