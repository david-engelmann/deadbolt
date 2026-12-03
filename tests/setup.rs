//! The setup pins, translated from the Python setup suite the repo
//! was seeded with. Each test names the same fact its Python original
//! named. Two facts changed with the Rust conversion and the change
//! is stated where it lands. The CI gate commands are the Rust gate
//! commands of amended obligation S2, and the contract substance pin
//! asserts the amended S2 phrases.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const MARKER: &str = "<!-- repo annex below this line -->";
const GATE_COMMAND: &str = "cargo test";
// Mechanical consequence of obligation DK-32 isolating codepoint_scan into crates/codepoint_scan.
const SCAN_COMMAND: &str = "cargo run -p codepoint_scan";

// Mechanical consequence of isolating codepoint_scan into unpublished workspace member
// crates/codepoint_scan so bare `cargo install nightlatch` installs a single binary.
fn codepoint_scan_bin() -> &'static Path {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let main_exe = PathBuf::from(env!("CARGO_BIN_EXE_nightlatch"));
        let exe_name = if cfg!(windows) {
            "codepoint_scan.exe"
        } else {
            "codepoint_scan"
        };
        let sibling = main_exe.parent().expect("bin parent").join(exe_name);
        if !sibling.is_file() {
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let mut cmd = Command::new(cargo);
            cmd.args(["build", "-p", "codepoint_scan"])
                .current_dir(env!("CARGO_MANIFEST_DIR"));
            if let Some(target_dir) = main_exe.parent().and_then(Path::parent) {
                cmd.env("CARGO_TARGET_DIR", target_dir);
            }
            let status = cmd.status().expect("build codepoint_scan");
            assert!(status.success(), "cargo build -p codepoint_scan failed");
        }
        assert!(sibling.is_file(), "missing {}", sibling.display());
        sibling
    })
}

const FMT_COMMAND: &str = "cargo fmt --check";
const CLIPPY_COMMAND: &str = "cargo clippy --all-targets -- -D warnings";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(name: &str) -> String {
    std::fs::read_to_string(root().join(name)).unwrap()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nightlatch-setup-test-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn seed_files_exist() {
    for name in ["README.md", "LICENSE", ".gitignore"] {
        assert!(root().join(name).is_file(), "{name}");
    }
}

#[test]
fn license_starts_with_mit_heading() {
    assert!(read("LICENSE").starts_with("MIT License\n"));
}

#[test]
fn agents_has_marker_and_nightlatch_annex_below_it() {
    let text = read("AGENTS.md");
    assert!(text.contains(MARKER));
    let annex = text.split(MARKER).nth(1).unwrap();
    // Mechanical consequence of obligation DK-32 updating the AGENTS.md annex to nightlatch.
    assert!(annex.contains("nightlatch"));
    assert!(annex.contains("CONTRACT.md"));
    assert!(annex.contains("guards the credentials"));
}

#[test]
fn agents_canonical_part_carries_program_headings() {
    let text = read("AGENTS.md");
    let canonical = text.split(MARKER).next().unwrap();
    assert!(canonical.starts_with("# AGENTS.md\n"));
    assert!(canonical.contains("## The round discipline"));
    assert!(canonical.contains("## Contract first"));
    assert!(canonical.contains("39 repo storefront perfection program"));
}

#[test]
fn contract_names_five_setup_obligations() {
    let text = read("CONTRACT.md");
    for name in ["S1", "S2", "S3", "S4", "S5"] {
        assert!(
            text.contains(&format!("Obligation {name} covers")),
            "{name}"
        );
    }
    assert!(!text.contains("Obligation S6"));
}

fn status_section(text: &str) -> &str {
    let start = text.find("\n## Status\n").unwrap() + "\n## Status\n".len();
    let rest = &text[start..];
    match rest.find("\n## ") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

#[test]
fn readme_status_states_one_hundred_of_one_hundred() {
    let text = read("README.md");
    assert!(text.contains("## Status"));
    let status = status_section(&text);
    // Mechanical consequence of obligation DK-32 retiring the internal rounds-ledger sentence.
    assert!(!status.contains("Closed perfection rounds"));
    assert!(status.contains("08a05b881350c6ca5eb8a42af28d25f194c6d039"));
}

fn flush_step(step_lines: &mut Vec<String>, commands: &mut Vec<String>) {
    if step_lines.is_empty() {
        return;
    }
    let mut disabled = false;
    let mut runs = Vec::new();
    for stripped in step_lines.iter() {
        if let Some(value) = stripped.strip_prefix("if:") {
            let value = value
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_lowercase();
            if value == "false" {
                disabled = true;
            }
        }
        if let Some(pos) = stripped.find("run:") {
            runs.push(stripped[pos + "run:".len()..].trim().to_string());
        }
    }
    if !disabled {
        commands.extend(runs);
    }
    step_lines.clear();
}

fn run_commands(ci_text: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut step_lines: Vec<String> = Vec::new();
    let mut in_steps = false;
    let mut in_test_job = false;
    let mut job_disabled = false;
    for line in ci_text.lines() {
        let stripped = line.trim();
        if stripped.starts_with('#') {
            continue;
        }
        if stripped == "test:" {
            in_test_job = true;
            continue;
        }
        if in_test_job && !in_steps && stripped.starts_with("if:") {
            let value = stripped
                .split_once(':')
                .map(|(_, rest)| rest)
                .unwrap_or_default()
                .trim()
                .trim_matches(|c| c == '\'' || c == '"')
                .to_lowercase();
            if value == "false" {
                job_disabled = true;
            }
            continue;
        }
        if stripped == "steps:" {
            in_steps = true;
            continue;
        }
        if in_steps && stripped.starts_with("- ") {
            flush_step(&mut step_lines, &mut commands);
            step_lines.push(stripped[2..].trim().to_string());
            continue;
        }
        if in_steps {
            step_lines.push(stripped.to_string());
        }
    }
    flush_step(&mut step_lines, &mut commands);
    if job_disabled {
        return Vec::new();
    }
    commands
}

#[test]
fn ci_runs_the_local_gate_commands() {
    let commands = run_commands(&read(".github/workflows/ci.yml"));
    assert!(commands.iter().any(|c| c == GATE_COMMAND));
    assert!(commands.iter().any(|c| c == SCAN_COMMAND));
    assert!(commands.iter().any(|c| c == FMT_COMMAND));
    assert!(commands.iter().any(|c| c == CLIPPY_COMMAND));
}

#[test]
fn ci_runs_on_push_and_on_pull_request() {
    let text = read(".github/workflows/ci.yml");
    let head = text.split("permissions:").next().unwrap();
    let block = head.split("on:").nth(1).unwrap();
    assert!(block.contains("  push:\n"));
    assert!(block.contains("  pull_request:\n"));
}

#[test]
fn ci_carries_the_fleet_credential_hygiene() {
    let text = read(".github/workflows/ci.yml");
    // The workflow asks for no more than it uses. Its token
    // is limited to reading the repository, the checkout
    // leaves no credential behind for later steps, and the
    // toolchain action is pinned to a full commit SHA rather
    // than a moving branch name.
    assert!(text.contains("permissions:"));
    assert!(text.contains("contents: read"));
    assert!(text.contains("persist-credentials: false"));
    // No job level override may widen the read only limit.
    assert!(!text.contains("write-all"));
    assert!(!text.contains("contents: write"));
    assert!(!text.contains("rust-toolchain@master"));
    // Every toolchain step stands judged, not only the first
    // one the file finds: a second job whose toolchain step
    // named a tag, a branch, or a shortened pin would pass a
    // first line pin unseen (DK-A31).
    let toolchain_lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("dtolnay/rust-toolchain@"))
        .collect();
    assert!(
        !toolchain_lines.is_empty(),
        "the workflow carries no toolchain step"
    );
    for toolchain_line in toolchain_lines {
        let pin = toolchain_line
            .split("dtolnay/rust-toolchain@")
            .nth(1)
            .unwrap()
            .trim();
        assert_eq!(pin.len(), 40, "{}", toolchain_line);
        assert!(pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
}

#[test]
fn ci_gate_parser_skips_a_step_disabled_with_if_false() {
    let ci_text = read(".github/workflows/ci.yml");
    let gate_step = "      - name: Run the local gate\n        run: cargo test";
    assert!(ci_text.contains(gate_step));
    for flag in ["false", "\"false\"", "'false'", "False"] {
        let disabled = ci_text.replace(
            gate_step,
            &format!(
                "      - name: Run the local gate\n        if: {flag}\n        run: cargo test"
            ),
        );
        let commands = run_commands(&disabled);
        assert!(!commands.iter().any(|c| c == GATE_COMMAND));
        assert!(commands.iter().any(|c| c == SCAN_COMMAND));
    }
}

#[test]
fn ci_gate_parser_rejects_a_job_disabled_with_if_false() {
    let ci_text = read(".github/workflows/ci.yml");
    let job_head = "  test:\n    runs-on: ubuntu-latest";
    assert!(ci_text.contains(job_head));
    for flag in ["false", "\"false\"", "'false'", "False"] {
        let disabled = ci_text.replace(
            job_head,
            &format!("  test:\n    if: {flag}\n    runs-on: ubuntu-latest"),
        );
        let commands = run_commands(&disabled);
        assert!(!commands.iter().any(|c| c == GATE_COMMAND));
        assert!(!commands.iter().any(|c| c == SCAN_COMMAND));
        assert!(!commands.iter().any(|c| c == FMT_COMMAND));
        assert!(!commands.iter().any(|c| c == CLIPPY_COMMAND));
    }
    let commands = run_commands(&ci_text);
    assert!(commands.iter().any(|c| c == GATE_COMMAND));
    assert!(commands.iter().any(|c| c == SCAN_COMMAND));
    assert!(commands.iter().any(|c| c == FMT_COMMAND));
    assert!(commands.iter().any(|c| c == CLIPPY_COMMAND));
}

struct ScanOutput {
    status: i32,
    stdout: String,
    stderr: String,
}

fn scan_tree(root: &Path) -> ScanOutput {
    let output = Command::new(codepoint_scan_bin())
        .arg(root)
        .output()
        .unwrap();
    ScanOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn scan_tree_with_extra(root: &Path, extra: &str) -> ScanOutput {
    let output = Command::new(codepoint_scan_bin())
        .arg(root)
        .arg(extra)
        .output()
        .unwrap();
    ScanOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[test]
fn codepoint_scan_reports_zero_for_the_repo() {
    let result = scan_tree(&root());
    assert_eq!(result.status, 0, "{}", result.stdout);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
}

const CANONICAL_ABOVE_MARKER_SHA256: &str =
    "bb3e2fc1790b13729da3495c3f0902b968577f4e45ceb27e48e90b489f36e1a7";

#[test]
fn agents_canonical_part_matches_pinned_digest() {
    let agents = std::fs::read(root().join("AGENTS.md")).unwrap();
    let marker: &[u8] = b"<!-- repo annex below this line -->";
    let position = agents
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(&agents[..position]);
    let digest: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(digest, CANONICAL_ABOVE_MARKER_SHA256);
}

#[test]
fn readme_has_exactly_one_status_section() {
    let text = read("README.md");
    assert_eq!(text.matches("\n## Status\n").count(), 1);
}

#[test]
fn readme_carries_no_wrong_arc_label() {
    assert!(!read("README.md").contains("Fleet Operations"));
}

#[test]
fn codepoint_scan_counts_an_em_dash() {
    let dir = temp_dir("em-dash");
    std::fs::write(dir.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
    assert!(result.stdout.contains("note.md"));
}

#[test]
fn codepoint_scan_counts_an_en_dash() {
    let dir = temp_dir("en-dash");
    std::fs::write(dir.join("note.md"), "a\u{2013}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("en dash U+2013 count 1"));
    assert!(result.stdout.contains("em dash U+2014 count 0"));
}

#[test]
fn codepoint_scan_defaults_to_the_working_directory() {
    let dir = temp_dir("default-root");
    std::fs::write(dir.join("note.md"), "a\u{2014}b").unwrap();
    let output = Command::new(codepoint_scan_bin())
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(stdout.contains("em dash U+2014 count 1"), "{stdout}");
    let clean = temp_dir("default-root-clean");
    std::fs::write(clean.join("clean.md"), "clean").unwrap();
    let output = Command::new(codepoint_scan_bin())
        .current_dir(&clean)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(stdout.contains("em dash U+2014 count 0"), "{stdout}");
    assert!(stdout.contains("en dash U+2013 count 0"), "{stdout}");
}

#[test]
fn codepoint_scan_scans_a_root_under_an_excluded_ancestor() {
    let dir = temp_dir("excluded-ancestor").join("venv").join("tree");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

#[test]
fn codepoint_scan_skips_excluded_dirs_below_the_root() {
    let dir = temp_dir("excluded-dirs");
    let cache = dir.join("build");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("note.md"), "a\u{2014}b").unwrap();
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
}

#[test]
fn contract_obligations_carry_their_substance() {
    let text = read("CONTRACT.md");
    for phrase in [
        "present from the first commit",
        "every later change lands through a pull request",
        "no paid service",
        "cargo test plus the codepoint scan run through cargo",
        "0 of 100 until a full cycle",
        "no file carries a real trace or a real transcript or a real name",
        "SHA-256 digest of the part above the marked line",
    ] {
        assert!(text.contains(phrase), "{phrase}");
    }
}

#[test]
fn codepoint_scan_fails_loudly_on_undecodable_input() {
    let dir = temp_dir("undecodable");
    std::fs::write(dir.join("note.md"), b"\xff\xfe not utf-8").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 2);
    assert!(result.stderr.contains("note.md"));
}

#[test]
fn codepoint_scan_counts_a_dash_in_a_file_with_no_suffix() {
    let dir = temp_dir("no-suffix");
    std::fs::write(dir.join("LICENSE"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

// Linux alone stages this pin: macOS refuses a file name carrying a raw
// 0xFF byte with EILSEQ, so the staging is impossible there by construction.
#[cfg(target_os = "linux")]
#[test]
fn codepoint_scan_counts_a_dash_in_a_file_whose_name_is_not_utf8() {
    use std::os::unix::ffi::OsStringExt;
    let dir = temp_dir("non-utf8-name");
    let mut name_bytes = b"bad.m".to_vec();
    name_bytes.push(0xFF);
    let name = std::ffi::OsString::from_vec(name_bytes);
    std::fs::write(dir.join(name), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

#[test]
fn codepoint_scan_counts_a_dash_in_an_uppercase_suffix_file() {
    let dir = temp_dir("upper-suffix");
    std::fs::write(dir.join("UPPER.MD"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

#[test]
fn codepoint_scan_skips_a_file_with_an_uppercase_binary_suffix() {
    let dir = temp_dir("upper-binary");
    std::fs::write(dir.join("FAKE.PNG"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
}

// Audit finding DK-A3: the scanner collects regular files only.
// Before the fix a FIFO was collected as a file and its read
// blocked forever, so the FIFO pin drives the scanner under a
// deadline: against the old code the deadline expires and the
// pin fails on the missing answer, where against the fix the
// scan answers at once.

// Portability adaptation gates mkfifo and Unix symlink staging to Unix.
#[cfg(unix)]
fn scan_tree_with_deadline(root: &Path) -> Option<ScanOutput> {
    let mut child = Command::new(codepoint_scan_bin())
        .arg(root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match child.try_wait().unwrap() {
            Some(_) => {
                let output = child.wait_with_output().unwrap();
                return Some(ScanOutput {
                    status: output.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn codepoint_scan_skips_a_fifo_and_terminates() {
    let dir = temp_dir("fifo");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    let made = Command::new("mkfifo")
        .arg(dir.join("pipe"))
        .output()
        .unwrap();
    assert!(made.status.success());
    let result = scan_tree_with_deadline(&dir).expect("the scan terminated");
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
}

#[cfg(unix)]
#[test]
fn codepoint_scan_counts_a_dash_through_a_symlink_to_a_file() {
    let dir = temp_dir("symlink-file");
    std::fs::write(dir.join("real.md"), "a\u{2014}b").unwrap();
    std::os::unix::fs::symlink(dir.join("real.md"), dir.join("link.md")).unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 2"));
}

#[cfg(unix)]
#[test]
fn codepoint_scan_skips_a_dangling_symlink() {
    let dir = temp_dir("symlink-dangling");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    std::os::unix::fs::symlink(dir.join("missing.md"), dir.join("link.md")).unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
}

#[test]
fn portability_workflow_carries_the_fleet_credential_hygiene() {
    let port_text = read(".github/workflows/portability.yml");
    assert!(port_text.contains("permissions:\n  contents: read"));
    assert!(!port_text.contains("write-all"));
    assert!(!port_text.contains("contents: write"));
    let checkouts = port_text.matches("actions/checkout@").count();
    assert_eq!(checkouts, 3);
    assert_eq!(
        port_text.matches("persist-credentials: false").count(),
        checkouts
    );
    assert!(!port_text.contains("rust-toolchain@master"));
    let toolchain_lines: Vec<&str> = port_text
        .lines()
        .filter(|line| line.contains("dtolnay/rust-toolchain@"))
        .collect();
    assert_eq!(toolchain_lines.len(), 3);
    for toolchain_line in toolchain_lines {
        let pin = toolchain_line
            .split("dtolnay/rust-toolchain@")
            .nth(1)
            .unwrap()
            .trim();
        assert_eq!(pin.len(), 40, "{}", toolchain_line);
        assert!(pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
}

#[test]
fn portability_workflow_runs_on_push_and_on_pull_request() {
    let text = read(".github/workflows/portability.yml");
    let head = text.split("permissions:").next().unwrap();
    let block = head.split("on:").nth(1).unwrap();
    assert!(block.contains("  push:\n"));
    assert!(block.contains("  pull_request:\n"));
}

#[test]
fn portability_workflow_runs_the_local_gate_commands() {
    let text = read(".github/workflows/portability.yml");
    let jobs = job_sections(&text);
    for job_name in ["test-macos", "test-windows"] {
        let (_, body) = jobs
            .iter()
            .find(|(name, _)| name == job_name)
            .unwrap_or_else(|| panic!("the portability workflow carries no {job_name} job"));
        // Mechanical consequence of obligation DK-32 isolating codepoint_scan into crates/codepoint_scan.
        for run_line in [
            "        run: cargo test",
            "        run: cargo run -p codepoint_scan",
            "        run: cargo fmt --check",
            "        run: cargo clippy --all-targets -- -D warnings",
        ] {
            assert!(
                body.lines().any(|line| line == run_line),
                "{job_name} is missing the run line {run_line}"
            );
        }
    }
}

#[test]
fn portability_workflow_arms_the_live_secret_service_round_trip() {
    let port_text = read(".github/workflows/portability.yml");
    assert!(port_text.contains("NIGHTLATCH_LIVE_KEYCHAIN_TEST: \"1\""));
    assert!(port_text.contains("dbus-run-session"));
    assert!(port_text.contains("gnome-keyring-daemon --unlock"));
    assert!(port_text.contains(
        "cargo test --test custody platform_custody_round_trips_against_a_live_service_when_armed"
    ));
    let custody_text = read("tests/custody.rs");
    assert!(
        custody_text.contains("fn platform_custody_round_trips_against_a_live_service_when_armed")
    );
    assert!(custody_text.contains("NIGHTLATCH_LIVE_KEYCHAIN_TEST"));
}

#[test]
fn codepoint_scan_extra_argument_on_dead_stderr_exits_two() {
    use std::io::Write;
    let dir = temp_dir("extra-argument-dead-stderr");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    // Portability adaptation retries pipe creation when a concurrent child
    // spawn on macOS inherits reader before FIOCLEX closes the race window.
    let writer = (0..64)
        .find_map(|_| {
            let (reader, mut writer) = std::io::pipe().unwrap();
            drop(reader);
            if writer.write_all(b"probe").is_err() {
                Some(writer)
            } else {
                std::thread::sleep(std::time::Duration::from_millis(5));
                None
            }
        })
        .expect("writes to a closed pipe must fail");
    let status = Command::new(codepoint_scan_bin())
        .arg(&dir)
        .arg("second-root")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(writer))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

// Audit finding DK-A42: the scanner refuses an argument standing
// after the scan root. Before the fix the extra argument was
// dropped silently and the scan answered for the root alone, so
// the first pin below failed on the missing refusal and the
// second on the count report the old code printed instead.

#[test]
fn codepoint_scan_refuses_an_argument_after_the_root() {
    let dir = temp_dir("extra-argument");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    let result = scan_tree_with_extra(&dir, "second-root");
    assert_eq!(result.status, 2, "{}", result.stdout);
    assert!(
        result.stderr.contains("at most one argument"),
        "{}",
        result.stderr
    );
    assert_eq!(result.stderr.lines().count(), 1, "{}", result.stderr);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
}

#[test]
fn codepoint_scan_refuses_an_extra_argument_before_scanning() {
    let dir = temp_dir("extra-argument-dirty");
    std::fs::write(dir.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree_with_extra(&dir, "second-root");
    assert_eq!(result.status, 2, "{}", result.stdout);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
}

// Audit finding DK-A44: the scanner answers a scan error at exit 2
// when the scan root does not stand, a deliberate difference from
// the setup scanner the module record names, which exited 0 with
// zero counts. This pin is a preservation pin: it passes against
// the standing code by design and fails on the plausible wrong
// form, a scanner that reads a missing root as an empty tree and
// answers the zero counts at exit 0.

#[test]
fn codepoint_scan_refuses_a_root_that_does_not_stand() {
    let dir = temp_dir("missing-root");
    let missing = dir.join("no-such-tree");
    let result = scan_tree(&missing);
    assert_eq!(result.status, 2, "{}", result.stdout);
    assert!(result.stderr.contains("cannot read"), "{}", result.stderr);
    assert!(
        result.stderr.contains(&missing.display().to_string()),
        "{}",
        result.stderr
    );
    assert_eq!(result.stderr.lines().count(), 1, "{}", result.stderr);
    assert!(result.stdout.is_empty(), "{}", result.stdout);
}

#[test]
fn codepoint_scan_counts_both_dashes_in_one_tree() {
    let dir = temp_dir("both-dashes");
    std::fs::write(dir.join("alpha.md"), "a\u{2014}b\u{2014}c\u{2013}d").unwrap();
    std::fs::write(dir.join("beta.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1, "{}", result.stderr);
    let expected = format!(
        "{}: em dash 2, en dash 1\n{}: em dash 1, en dash 0\nem dash U+2014 count 3\nen dash U+2013 count 1\n",
        dir.join("alpha.md").display(),
        dir.join("beta.md").display()
    );
    assert_eq!(result.stdout, expected);
}

#[test]
fn codepoint_scan_counts_dashes_below_nested_subdirectories() {
    let dir = temp_dir("nested-dirs");
    let one = dir.join("outer");
    let two = one.join("inner");
    std::fs::create_dir_all(&two).unwrap();
    std::fs::write(one.join("note.md"), "a\u{2014}b").unwrap();
    std::fs::write(two.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 1, "{}", result.stderr);
    assert!(result.stdout.contains("em dash U+2014 count 2"));
    let one_hit = format!("{}: em dash 1, en dash 0", one.join("note.md").display());
    let two_hit = format!("{}: em dash 1, en dash 0", two.join("note.md").display());
    assert!(result.stdout.contains(&one_hit), "{}", result.stdout);
    assert!(result.stdout.contains(&two_hit), "{}", result.stdout);
}

#[test]
fn codepoint_scan_skips_every_excluded_dir_below_the_root() {
    let dir = temp_dir("excluded-dirs-all");
    for name in [
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "node_modules",
        "build",
        "dist",
        "target",
    ] {
        let excluded = dir.join(name);
        std::fs::create_dir_all(&excluded).unwrap();
        std::fs::write(excluded.join("note.md"), "a\u{2014}b").unwrap();
    }
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
    let control = temp_dir("excluded-dirs-all-control");
    let inside = control.join("real-dir");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(inside.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&control);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

#[test]
fn codepoint_scan_skips_every_binary_suffix() {
    let dir = temp_dir("binary-suffixes-all");
    for suffix in [
        "png", "jpg", "jpeg", "gif", "ico", "webp", "pdf", "zip", "gz", "tar", "whl", "so", "dylib",
    ] {
        std::fs::write(dir.join(format!("sample.{suffix}")), "a\u{2014}b").unwrap();
    }
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
    let control = temp_dir("binary-suffixes-all-control");
    std::fs::write(control.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&control);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

// Portability adaptation gates Unix directory symlink staging to Unix.
#[cfg(unix)]
#[test]
fn codepoint_scan_does_not_follow_a_symlink_to_a_directory() {
    let outside = temp_dir("symlink-dir-outside");
    std::fs::write(outside.join("note.md"), "a\u{2014}b").unwrap();
    let dir = temp_dir("symlink-dir");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("linked-dir")).unwrap();
    let result = scan_tree(&dir);
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
    let control = temp_dir("symlink-dir-control");
    let inside = control.join("real-dir");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(inside.join("note.md"), "a\u{2014}b").unwrap();
    let result = scan_tree(&control);
    assert_eq!(result.status, 1);
    assert!(result.stdout.contains("em dash U+2014 count 1"));
}

// Portability adaptation gates mkfifo and symlink-to-FIFO staging to Unix.
#[cfg(unix)]
#[test]
fn codepoint_scan_skips_a_symlink_to_a_fifo_and_terminates() {
    let dir = temp_dir("symlink-fifo");
    std::fs::write(dir.join("clean.md"), "clean").unwrap();
    let pipe_path = dir.join("pipe");
    let made = Command::new("mkfifo").arg(&pipe_path).output().unwrap();
    assert!(made.status.success());
    std::os::unix::fs::symlink(&pipe_path, dir.join("linked-pipe")).unwrap();
    let result = scan_tree_with_deadline(&dir).expect("the scan terminated");
    assert_eq!(result.status, 0, "{}", result.stderr);
    assert!(result.stdout.contains("em dash U+2014 count 0"));
    assert!(result.stdout.contains("en dash U+2013 count 0"));
}

fn job_sections(workflow_text: &str) -> Vec<(String, String)> {
    let mut jobs: Vec<(String, String)> = Vec::new();
    let mut in_jobs = false;
    let mut current_name: Option<String> = None;
    let mut current_body = String::new();
    for line in workflow_text.lines() {
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        let is_job_header = line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
            && !line.trim().contains(' ');
        if is_job_header {
            if let Some(prev) = current_name.take() {
                jobs.push((prev, std::mem::take(&mut current_body)));
            }
            current_name = Some(line.trim().trim_end_matches(':').to_string());
        } else if current_name.is_some() {
            current_body.push_str(line);
            current_body.push('\n');
        }
    }
    if let Some(prev) = current_name {
        jobs.push((prev, current_body));
    }
    jobs
}

// Mechanical consequence of obligation DK-32 advancing nightlatch to version 0.3.0
// and adopting OIDC trusted publishing and SHA256SUMS.txt in release.yml.
#[test]
fn dk29_release_packaging_metadata_and_version_parity() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.3.0");
    let cargo_toml = read("Cargo.toml");
    for required in [
        "name = \"nightlatch\"",
        "version = \"0.3.0\"",
        "rust-version = \"1.91\"",
        "default-run = \"nightlatch\"",
        "readme = \"README.md\"",
        "repository = \"https://github.com/david-engelmann/nightlatch\"",
        "homepage = \"https://david-engelmann.github.io/nightlatch/\"",
        "documentation = \"https://docs.rs/nightlatch\"",
        "keywords = [",
        "categories = [",
        "\".github/**\"",
    ] {
        assert!(cargo_toml.contains(required), "missing {required}");
    }
    assert!(!root().join("bindings").exists());

    let ver_out = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(ver_out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout),
        "nightlatch 0.3.0\n"
    );

    let cargo_lock = read("Cargo.lock");
    assert!(cargo_lock.contains("name = \"nightlatch\"\nversion = \"0.3.0\""));
    assert!(!cargo_lock.contains("name = \"nightlatch\"\nversion = \"0.2"));

    let contract = read("CONTRACT.md");
    assert!(contract.contains("### Obligation DK-32 covers"));

    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("## 0.3.0"));
    assert!(changelog.contains("## 0.2.1"));
    assert!(changelog.contains("## 0.2.0"));
    assert!(changelog.contains("## 0.1.0"));
    let security = read("SECURITY.md");
    assert!(security.contains("0.3.x"));
    assert!(security.contains("Versions prior to `0.3.0`"));
    assert!(
        security.contains("https://github.com/david-engelmann/nightlatch/security/advisories/new")
    );
    assert!(security.contains("GitHub Security Advisories"));
}

fn checkout_steps_all_disable_credentials(workflow_text: &str) -> usize {
    let mut count = 0usize;
    for (_, body) in job_sections(workflow_text) {
        let mut in_checkout = false;
        let mut saw_false = false;
        for line in body.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("- ") {
                if in_checkout {
                    assert!(
                        saw_false,
                        "checkout step missing persist-credentials: false in:\n{body}"
                    );
                }
                in_checkout = trimmed.contains("actions/checkout@");
                saw_false = false;
                if in_checkout {
                    count += 1;
                }
            } else if in_checkout && trimmed == "persist-credentials: false" {
                saw_false = true;
            }
        }
        if in_checkout {
            assert!(
                saw_false,
                "checkout step missing persist-credentials: false in:\n{body}"
            );
        }
    }
    count
}

// Mechanical consequence of obligation DK-32 adopting workflow_dispatch tag inputs,
// crates.io OIDC id-token: write publishing, and LF SHA256SUMS.txt in release.yml.
#[test]
fn dk29_release_workflow_carries_the_fleet_credential_hygiene() {
    let rel_text = read(".github/workflows/release.yml");
    assert!(rel_text.contains("permissions:\n  contents: read"));
    assert!(rel_text.contains("- \"v*\""));
    assert!(rel_text.contains("workflow_dispatch:"));
    assert!(!rel_text.contains("write-all"));
    assert!(!rel_text.contains("rust-toolchain@master"));
    assert!(!rel_text.contains("python3 -"));
    assert!(!rel_text.contains("secrets."));
    let checkouts = checkout_steps_all_disable_credentials(&rel_text);
    assert_eq!(checkouts, 3);
    let toolchain_lines: Vec<&str> = rel_text
        .lines()
        .filter(|line| line.contains("dtolnay/rust-toolchain@"))
        .collect();
    assert!(!toolchain_lines.is_empty());
    for line in toolchain_lines {
        let pin = line.split("dtolnay/rust-toolchain@").nth(1).unwrap().trim();
        assert_eq!(pin.len(), 40, "{line}");
        assert!(pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    let write_lines: Vec<&str> = rel_text
        .lines()
        .filter(|line| {
            line.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .ends_with(": write")
        })
        .collect();
    assert_eq!(
        write_lines,
        vec!["      id-token: write", "      contents: write"]
    );

    let jobs = job_sections(&rel_text);
    let names: Vec<&str> = jobs.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec!["verify", "binaries", "publish-crates", "github-release"]
    );
    for (name, body) in &jobs {
        match name.as_str() {
            "verify" => {
                assert!(body.contains("REF_TYPE:"));
                assert!(body.contains("REF_NAME:"));
                assert!(body.contains("TAG_INPUT:"));
                assert!(body.contains("expected = f\"v{ver}\""));
                assert!(body.contains("if os.environ.get(\"REF_TYPE\") == \"tag\":"));
                assert!(body.contains(
                    "assert actual == expected, f\"tag {actual} does not match Cargo.toml {expected}\""
                ));
                assert!(body.contains("cargo package --locked -p nightlatch"));
            }
            "binaries" => {
                assert!(body.contains("    needs: verify\n"));
                for triple in [
                    "x86_64-unknown-linux-gnu",
                    "aarch64-unknown-linux-gnu",
                    "aarch64-apple-darwin",
                    "x86_64-pc-windows-msvc",
                ] {
                    assert!(body.contains(triple), "missing {triple}");
                }
            }
            "publish-crates" | "github-release" => {
                let (header, _) = body.split_once("\n    steps:\n").expect("steps header");
                assert!(header.lines().any(|l| l == "    needs: [verify, binaries]"));
                assert!(header.lines().any(|l| l == "    if: (github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) || (github.event_name == 'workflow_dispatch' && inputs.tag != '')"));
                if name == "github-release" {
                    assert!(header.lines().any(|l| l == "      contents: write"));
                    assert!(!body.contains("id-token: write"));
                    assert!(body.contains("release-assets/SHA256SUMS.txt"));
                    assert!(body.contains("tr -d '\\r'"));
                    assert!(rel_text.contains("newline=\"\\n\""));
                } else {
                    assert!(!body.contains("contents: write"));
                    assert!(header.lines().any(|l| l == "      id-token: write"));
                    assert!(body.contains(
                        "rust-lang/crates-io-auth-action@3268eb413133e2960fa4ae0e963ca76380c54cd9"
                    ));
                    assert!(body.contains("cargo publish --locked -p nightlatch"));
                }
            }
            other => panic!("unexpected job {other}"),
        }
    }
}

#[test]
fn readme_status_range_matches_the_contract_range() {
    let contract = read("CONTRACT.md");
    let mut highest = 0usize;
    for line in contract.lines() {
        if let Some(rest) = line.trim().strip_prefix("### Obligation DK-") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<usize>() {
                highest = highest.max(n);
            }
        }
    }
    assert_eq!(highest, 32);
    let readme = read("README.md");
    assert!(status_section(&readme).contains(&format!("obligations DK-1 to DK-{highest} state")));
}

fn v030_dead_stream() -> std::process::Stdio {
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/full")
    {
        if file.write_all(b"probe").is_err() {
            return std::process::Stdio::from(file);
        }
    }
    for _ in 0..64 {
        let (reader, mut writer) = std::io::pipe().expect("anonymous pipe");
        drop(reader);
        if writer.write_all(b"probe").is_err() {
            return std::process::Stdio::from(writer);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!("closed pipe write must fail")
}

#[test]
fn dk32_workspace_scanner_isolation_and_single_binary_root() {
    let root_cargo = read("Cargo.toml");
    assert_eq!(
        root_cargo.matches("[[bin]]").count(),
        1,
        "root Cargo.toml must declare exactly one [[bin]] target so bare cargo install works"
    );
    assert!(!root_cargo.contains("name = \"codepoint_scan\""));
    assert!(root_cargo.contains("\"crates/codepoint_scan\""));
    assert!(root_cargo.contains("[package.metadata.binstall]"));

    let scan_cargo = read("crates/codepoint_scan/Cargo.toml");
    assert!(scan_cargo.contains("name = \"codepoint_scan\""));
    assert!(scan_cargo.contains("version = \"0.3.0\""));
    assert!(scan_cargo.contains("publish = false"));
    assert!(!root().join("src/bin/codepoint_scan.rs").exists());
    assert!(root().join("crates/codepoint_scan/src/main.rs").is_file());
}

#[test]
fn dk32_completions_cover_all_four_shells_and_refusal_edges() {
    let help = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
        .args(["completions", "--help"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("completions") && help_out.contains("bash"),
        "{help_out}"
    );

    for (shell, marker) in [
        ("bash", "complete -F _nightlatch_completions nightlatch"),
        ("zsh", "#compdef nightlatch"),
        ("fish", "complete -c nightlatch"),
        (
            "powershell",
            "Register-ArgumentCompleter -Native -CommandName nightlatch",
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell {shell} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(marker),
            "shell {shell} output missing {marker}: {text}"
        );
        assert!(out.stderr.is_empty());
    }

    for bad_args in [
        &["completions"][..],
        &["completions", "tcsh"][..],
        &["completions", "bash", "extra"][..],
    ] {
        let bad = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
            .args(bad_args)
            .output()
            .unwrap();
        assert_eq!(bad.status.code(), Some(2), "args {bad_args:?}");
        assert!(bad.stdout.is_empty(), "args {bad_args:?}");
        assert!(!bad.stderr.is_empty(), "args {bad_args:?}");
    }

    let with_state = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
        .args(["--state", "ignored.json", "completions", "bash"])
        .output()
        .unwrap();
    assert_eq!(with_state.status.code(), Some(2));
    assert!(with_state.stdout.is_empty());
    let broken = Command::new(env!("CARGO_BIN_EXE_nightlatch"))
        .args(["completions", "bash"])
        .stdout(v030_dead_stream())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(broken.status.code(), Some(2));
    assert!(!broken.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn dk32_install_sh_verifies_sha256_and_refuses_tampered_archives() {
    let script = root().join("install.sh");
    assert!(script.is_file());
    let syntax = Command::new("sh").arg("-n").arg(&script).status().unwrap();
    assert!(syntax.success(), "install.sh failed POSIX syntax check");

    let help = Command::new("sh")
        .arg(&script)
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: install.sh"));

    let dir = temp_dir("install-sh-verify");
    let stage_src = dir.join("src-stage");
    let mirror = dir.join("mirror");
    let bin_dest = dir.join("bin-ok");
    let bin_bad = dir.join("bin-tampered");
    std::fs::create_dir_all(&stage_src).unwrap();
    std::fs::create_dir_all(&mirror).unwrap();

    let fake_bin = stage_src.join("nightlatch");
    std::fs::write(&fake_bin, "#!/bin/sh\necho installed-nightlatch-0.3.0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(stage_src.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(stage_src.join("README.md"), "# nightlatch\n").unwrap();

    let target = "x86_64-unknown-linux-gnu";
    let archive_name = format!("nightlatch-v0.3.0-{target}.tar.gz");
    let archive_path = mirror.join(&archive_name);
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage_src)
        .args(["nightlatch", "LICENSE", "README.md"])
        .status()
        .unwrap();
    assert!(tar_status.success(), "tar archive creation failed");

    let archive_bytes = std::fs::read(&archive_path).unwrap();
    let digest = {
        let mut h = Sha256::new();
        h.update(&archive_bytes);
        let raw = h.finalize();
        let mut s = String::with_capacity(64);
        for b in raw {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    std::fs::write(
        mirror.join("SHA256SUMS.txt"),
        // Include Windows CRLF line ending to verify install.sh strips CR cleanly.
        format!("{digest}  *{archive_name}\r\n"),
    )
    .unwrap();

    let base_url = format!("file://{}", mirror.display());
    let ok_install = Command::new("sh")
        .arg(&script)
        .args([
            "--version",
            "0.3.0",
            "--target",
            target,
            "--base-url",
            &base_url,
            "--bin-dir",
            &bin_dest.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_install.status.code(),
        Some(0),
        "install.sh failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_install.stdout),
        String::from_utf8_lossy(&ok_install.stderr)
    );
    let installed_exe = bin_dest.join("nightlatch");
    assert!(installed_exe.is_file());
    let ran = Command::new(&installed_exe).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "installed-nightlatch-0.3.0\n"
    );

    // Tamper with one byte of the archive while keeping SHA256SUMS.txt unchanged:
    // install.sh must refuse the digest mismatch and leave bin-tampered absent.
    let mut tampered = archive_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x5a;
    std::fs::write(&archive_path, tampered).unwrap();

    let bad_install = Command::new("sh")
        .arg(&script)
        .args([
            "--version",
            "v0.3.0",
            "--target",
            target,
            "--base-url",
            &base_url,
            "--bin-dir",
            &bin_bad.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_ne!(bad_install.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&bad_install.stderr).contains("SHA-256 mismatch"),
        "{}",
        String::from_utf8_lossy(&bad_install.stderr)
    );
    assert!(!bin_bad.join("nightlatch").exists());

    // Verify fallback to companion .sha256 file when SHA256SUMS.txt is absent, with HOME unset.
    std::fs::write(
        &archive_path,
        std::fs::read(mirror.join(&archive_name)).unwrap(),
    )
    .unwrap();
    // Restore valid archive bytes and test .sha256 fallback:
    let tar_restore = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage_src)
        .args(["nightlatch", "LICENSE", "README.md"])
        .status()
        .unwrap();
    assert!(tar_restore.success());
    let valid_bytes = std::fs::read(&archive_path).unwrap();
    let valid_digest = {
        let mut h = Sha256::new();
        h.update(&valid_bytes);
        let raw = h.finalize();
        let mut s = String::with_capacity(64);
        for b in raw {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    std::fs::remove_file(mirror.join("SHA256SUMS.txt")).unwrap();
    std::fs::write(
        mirror.join(format!("{archive_name}.sha256")),
        format!("{valid_digest}  {archive_name}\r\n"),
    )
    .unwrap();
    let bin_fallback = dir.join("bin-fallback");
    let fb_install = Command::new("sh")
        .arg(&script)
        .env_remove("HOME")
        .env_remove("CARGO_HOME")
        .args([
            "--version",
            "v0.3.0",
            "--target",
            target,
            "--base-url",
            &base_url,
            "--bin-dir",
            &bin_fallback.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        fb_install.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&fb_install.stderr)
    );
    assert!(bin_fallback.join("nightlatch").is_file());

    // Archive containing a symlink for the binary must be refused.
    let sym_stage = dir.join("sym-stage");
    std::fs::create_dir_all(&sym_stage).unwrap();
    std::os::unix::fs::symlink("/bin/sh", sym_stage.join("nightlatch")).unwrap();
    std::fs::write(sym_stage.join("LICENSE"), "MIT License\n").unwrap();
    assert!(Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&sym_stage)
        .args(["nightlatch", "LICENSE"])
        .status()
        .unwrap()
        .success());
    let sym_bytes = std::fs::read(&archive_path).unwrap();
    let sym_digest = {
        let mut h = Sha256::new();
        h.update(&sym_bytes);
        let raw = h.finalize();
        let mut s = String::with_capacity(64);
        for b in raw {
            s.push_str(&format!("{b:02x}"));
        }
        s
    };
    std::fs::write(
        mirror.join(format!("{archive_name}.sha256")),
        format!("{sym_digest}  {archive_name}\n"),
    )
    .unwrap();
    let sym_install = Command::new("sh")
        .arg(&script)
        .args([
            "--version",
            "v0.3.0",
            "--target",
            target,
            "--base-url",
            &base_url,
            "--bin-dir",
            &dir.join("bin-sym").display().to_string(),
        ])
        .output()
        .unwrap();
    assert_ne!(sym_install.status.code(), Some(0));
    assert!(!dir.join("bin-sym").join("nightlatch").exists());
}

#[test]
fn dk32_docs_workflow_and_mdbook_layout_carry_hygiene() {
    let docs_wf = read(".github/workflows/docs.yml");
    assert!(docs_wf.contains("permissions:\n  contents: read"));
    assert!(docs_wf.contains("  pull_request:\n"));
    assert!(!docs_wf.contains("write-all"));
    let checkouts = checkout_steps_all_disable_credentials(&docs_wf);
    assert_eq!(checkouts, 1);
    assert!(docs_wf.contains(
        "9ef07fd288ba58ff3b99d1c94e6d414d431c9a61fdb20348e5beb74b823d546b  mdbook.tar.gz"
    ));
    assert!(docs_wf.contains("mdbook build book"));
    assert!(docs_wf.contains("path: target/mdbook"));

    let write_lines: Vec<&str> = docs_wf
        .lines()
        .filter(|line| {
            line.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .ends_with(": write")
        })
        .collect();
    assert_eq!(
        write_lines,
        vec!["      pages: write", "      id-token: write"]
    );
    let jobs = job_sections(&docs_wf);
    let (_, deploy) = jobs
        .iter()
        .find(|(n, _)| n == "deploy")
        .expect("docs.yml deploy job");
    assert!(deploy.contains("needs: build"));
    assert!(deploy
        .contains("if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'"));

    let book_toml = read("book/book.toml");
    assert!(book_toml.contains("build-dir = \"../target/mdbook\""));
    let summary = read("book/src/SUMMARY.md");
    for line in summary.lines() {
        if let Some((_, after)) = line.split_once("](./") {
            if let Some((rel, _)) = after.split_once(')') {
                assert!(
                    root().join("book/src").join(rel).is_file(),
                    "missing mdBook chapter book/src/{rel}"
                );
            }
        }
    }
}

#[test]
fn dk32_zero_legacy_working_names_stand_anywhere_in_tracked_tree() {
    fn walk(dir: &std::path::Path, base: &std::path::Path, la: &str, lb: &str) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if matches!(rel.as_str(), ".git" | "target" | ".pytest_cache" | ".venv")
                || rel.ends_with(".png")
                || rel.contains("__pycache__")
            {
                continue;
            }
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                walk(&path, base, la, lb);
            } else if ft.is_file() {
                let bytes = std::fs::read(&path).unwrap();
                let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                assert!(
                    !lower.contains(la),
                    "{rel} still mentions legacy working name"
                );
                assert!(
                    !lower.contains(lb),
                    "{rel} still mentions legacy sibling name"
                );
            }
        }
    }
    let base = root();
    walk(
        &base,
        &base,
        concat!("dead", "bolt"),
        concat!("port", "cullis"),
    );
}
