//! Integration pins for obligations DK-30 and DK-31 covering src/lib.rs obligation
//! range documentation, docs/GUIDE.md, SVG hero and architecture assets,
//! CONTRIBUTING.md, GitHub issue forms, verified README.md installation
//! commands, examples/quickstart.rs, and examples/broker_walkthrough.py.

#[path = "../examples/quickstart.rs"]
mod quickstart;

use std::path::Path;
use std::process::Command;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn find_python() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .args(["-c", "import sys"])
            .status()
            .is_ok_and(|status| status.success())
        {
            return candidate;
        }
    }
    panic!("neither python3 nor python is runnable on PATH");
}

fn strip_markdown_link_targets(line: &str) -> String {
    let mut current = line.to_string();
    loop {
        let mut out = String::with_capacity(current.len());
        let bytes = current.as_bytes();
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            let bang = bytes[i] == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[';
            let open = if bang { i + 1 } else { i };
            if bytes[open] == b'[' {
                if let Some(rel_close) = current[open + 1..].find(']') {
                    let close = open + 1 + rel_close;
                    let label = &current[open + 1..close];
                    if !label.contains('[')
                        && !label.contains(']')
                        && close + 1 < bytes.len()
                        && bytes[close + 1] == b'('
                    {
                        if let Some(rel_end) = current[close + 2..].find(')') {
                            out.push_str(label);
                            i = close + 2 + rel_end + 1;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            let ch = current[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        if !changed {
            return out;
        }
        current = out;
    }
}

fn strip_inline_code_spans(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
        } else if !in_code {
            out.push(ch);
        }
    }
    out
}

fn is_table_delimiter_row(trimmed: &str) -> bool {
    let inner = trimmed.trim_matches('|').trim();
    !inner.is_empty()
        && inner.split('|').all(|cell| {
            let c = cell.trim();
            c.contains('-') && c.chars().all(|ch| matches!(ch, '-' | ':' | ' ' | '\t'))
        })
}

fn check_prose_violations(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if text.contains('\u{2014}') {
        violations.push("em dash U+2014".to_string());
    }
    if text.contains('\u{2013}') {
        violations.push("en dash U+2013".to_string());
    }
    let mut in_fence = false;
    let mut fence_marker = String::new();
    for (idx, raw) in text.lines().enumerate() {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let ch = trimmed.chars().next().unwrap();
            let count = trimmed.chars().take_while(|c| *c == ch).count();
            let marker: String = std::iter::repeat_n(ch, count).collect();
            if !in_fence {
                in_fence = true;
                fence_marker = marker;
            } else if trimmed.starts_with(&fence_marker) {
                in_fence = false;
            }
            continue;
        }
        if in_fence || trimmed.starts_with("<!--") {
            continue;
        }
        let cleaned = if trimmed.starts_with('|') {
            if is_table_delimiter_row(trimmed) {
                continue;
            }
            strip_markdown_link_targets(&strip_inline_code_spans(raw))
        } else {
            strip_markdown_link_targets(raw)
        };
        if cleaned.contains(':') {
            violations.push(format!("line {}: colon in prose: {raw}", idx + 1));
        }
        if cleaned.contains(';') {
            violations.push(format!("line {}: semicolon in prose: {raw}", idx + 1));
        }
    }
    violations
}

fn assert_clean_prose(path: &Path, text: &str) {
    let violations = check_prose_violations(text);
    assert!(
        violations.is_empty(),
        "{} failed prose check: {violations:?}",
        path.display()
    );
}

fn assert_sanitized(path: &Path, text: &str) {
    for forbidden in ["/Users/", "/home/david", "@gmail.com"] {
        assert!(
            !text.contains(forbidden),
            "{} contains unsanitized marker {forbidden:?}",
            path.display()
        );
    }
}

#[test]
fn prose_scanner_rejects_colons_semicolons_and_table_prose_punctuation() {
    assert!(!check_prose_violations("a\u{2014}b").is_empty());
    assert!(!check_prose_violations("a\u{2013}b").is_empty());
    assert!(!check_prose_violations("Plain sentence: bad.").is_empty());
    assert!(!check_prose_violations("Plain sentence; bad.").is_empty());
    assert!(!check_prose_violations("| col | cell: bad |\n").is_empty());
    assert!(!check_prose_violations("| col | cell; bad |\n").is_empty());
    assert!(
        check_prose_violations(
            "Clean [guide](https://example.test/a:b).\n| col | desc |\n| --- | :---: |\n| `a:b` | clean cell |\n"
        )
        .is_empty()
    );
}

#[test]
fn lib_doc_contract_and_guide_satisfy_dk30() {
    // Mechanical update for obligation DK-32 extending the documented span in src/lib.rs to DK-1..DK-32.
    let lib_rs = std::fs::read_to_string(repo_root().join("src/lib.rs")).expect("src/lib.rs");
    assert!(
        lib_rs.contains("DK-1 to DK-32 in CONTRACT.md"),
        "src/lib.rs must name the full obligation range DK-1 to DK-32"
    );
    assert!(!lib_rs.contains("DK-1 to DK-28"));
    assert!(!lib_rs.contains("DK-1 to DK-31"));

    let contract_path = repo_root().join("CONTRACT.md");
    let contract = std::fs::read_to_string(&contract_path).expect("CONTRACT.md exists");
    let (_, dk30_section) = contract
        .split_once(
            "## Operator guide, runnable quickstarters, and verified install paths amendment",
        )
        .expect("DK-30 amendment section present");
    assert_clean_prose(&contract_path, dk30_section);
    assert_sanitized(&contract_path, dk30_section);

    let guide_path = repo_root().join("docs/GUIDE.md");
    let guide = std::fs::read_to_string(&guide_path).expect("docs/GUIDE.md exists");
    assert_clean_prose(&guide_path, &guide);
    assert_sanitized(&guide_path, &guide);
    // Mechanical consequence of obligation DK-32 licensing bare cargo install nightlatch at v0.3.0
    // while isolating codepoint_scan so no cargo install line requires --bin.
    for line in guide.lines() {
        if line.trim().starts_with("cargo install ") {
            assert!(
                !line.contains("--bin "),
                "cargo install must not require --bin: {line}"
            );
        }
    }

    for needle in [
        "nightlatch-envelope/1",
        "XChaCha20-Poly1305",
        "0600",
        "Argon2id",
        "keychain",
        "passphrase",
        "GRANT_TOKEN=",
        "examples/redeem_wrapper.py",
        "status",
        "revoke",
        "cutoff",
        "rotate",
        "replace",
        "retire",
        "rekey",
        "examples/quickstart.rs",
        "examples/broker_walkthrough.py",
        // Mechanical consequence of sibling v0.3.0 rename (mayfly -> mayflybox).
        "ironpost",
        "arvin",
        "mayflybox",
    ] {
        assert!(guide.contains(needle), "docs/GUIDE.md missing {needle:?}");
    }
}

#[test]
fn readme_install_avoids_third_party_bare_crate_and_links_guides() {
    let readme_path = repo_root().join("README.md");
    let readme = std::fs::read_to_string(&readme_path).expect("README.md exists");
    assert_clean_prose(&readme_path, &readme);
    assert_sanitized(&readme_path, &readme);

    // Mechanical consequence of obligation DK-32 advancing nightlatch to v0.3.0.
    for required in [
        "[![Release v0.3.0](https://img.shields.io/github/v/release/david-engelmann/nightlatch)](https://github.com/david-engelmann/nightlatch/releases/tag/v0.3.0)",
        "[the v0.3.0 GitHub Release](https://github.com/david-engelmann/nightlatch/releases/tag/v0.3.0)",
        "cargo install nightlatch",
        "cargo binstall nightlatch",
        "install.sh",
        "cargo install --path .",
        "[docs/GUIDE.md](docs/GUIDE.md)",
        "[examples/README.md](examples/README.md)",
        "[examples/quickstart.rs](examples/quickstart.rs)",
        "[examples/broker_walkthrough.py](examples/broker_walkthrough.py)",
    ] {
        assert!(readme.contains(required), "README.md missing {required:?}");
    }
    for line in readme.lines() {
        if line.trim().starts_with("cargo install ") {
            assert!(
                !line.contains("--bin "),
                "cargo install must not require --bin: {line}"
            );
        }
    }
    assert!(!readme.contains("releases/tag/v0.2.") && !readme.contains("--tag v0.2."));
}

#[test]
fn rust_quickstart_example_runs_end_to_end() {
    let quickstart_path = repo_root().join("examples/quickstart.rs");
    let source = std::fs::read_to_string(&quickstart_path).unwrap();
    assert_sanitized(&quickstart_path, &source);
    assert!(source.contains("Ok(()) => ExitCode::SUCCESS"));
    assert!(source.contains("ExitCode::from(1)"));
    quickstart::run_quickstart().expect("examples/quickstart.rs runs end to end");
}

#[test]
fn python_broker_walkthrough_runs_without_printing_secrets() {
    let script = repo_root().join("examples/broker_walkthrough.py");
    assert_sanitized(&script, &std::fs::read_to_string(&script).unwrap());

    let output = Command::new(find_python())
        .arg(&script)
        .arg("--nightlatch-bin")
        .arg(env!("CARGO_BIN_EXE_nightlatch"))
        .output()
        .expect("spawn examples/broker_walkthrough.py");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "broker_walkthrough.py failed ({:?}): stdout={stdout} stderr={stderr}",
        output.status.code()
    );
    for needle in [
        "1. enrolled storage-api",
        "2. status route= passphrase credentials= 1",
        "4. redeem_wrapper verified child secret injection and env scrubbing",
        "5. scope mismatch refused cleanly",
        "6. cutoff ended 1 grant and revoked subsequent redemption",
        "7. rekeyed store and verified 7 non-secret audit records",
    ] {
        assert!(
            stdout.contains(needle),
            "broker_walkthrough.py stdout missing {needle:?}: {stdout}"
        );
    }
    for secret in [
        "SYNTHETIC-TEST-VALUE-storage-key",
        "SYNTHETIC-TEST-VALUE-passphrase",
        "SYNTHETIC-TEST-VALUE-passphrase-v2",
    ] {
        assert!(!stdout.contains(secret), "secret leaked to stdout");
        assert!(!stderr.contains(secret), "secret leaked to stderr");
    }
}

#[test]
fn visual_assets_contributing_and_issue_forms_satisfy_dk31() {
    let contract_path = repo_root().join("CONTRACT.md");
    let contract = std::fs::read_to_string(&contract_path).expect("CONTRACT.md exists");
    let (_, dk31_section) = contract
        .split_once("## Visual architecture, contributor guide, and issue forms amendment")
        .expect("DK-31 amendment section present");
    assert_clean_prose(&contract_path, dk31_section);
    assert_sanitized(&contract_path, dk31_section);
    assert!(dk31_section.contains("Obligation DK-31"));

    for rel in [
        "docs/assets/hero.svg",
        "docs/assets/architecture.svg",
        "docs/assets/safety-stack.svg",
        "docs/assets/social-card.svg",
    ] {
        let svg_path = repo_root().join(rel);
        let svg = std::fs::read_to_string(&svg_path).unwrap_or_else(|_| panic!("{rel} exists"));
        assert_sanitized(&svg_path, &svg);
        assert!(!svg.contains('\u{2014}') && !svg.contains('\u{2013}'));
        assert!(svg.contains("<svg ") && svg.contains("viewBox=") && svg.contains("</svg>"));
        let status = Command::new(find_python())
            .args([
                "-c",
                "import sys, xml.etree.ElementTree as ET; root = ET.parse(sys.argv[1]).getroot(); assert root.tag in ('{http://www.w3.org/2000/svg}svg', 'svg') and 'viewBox' in root.attrib",
            ])
            .arg(&svg_path)
            .status()
            .expect("parse SVG with ElementTree");
        assert!(status.success(), "{rel} failed strict XML SVG parse");
        assert!(
            svg.contains("prefers-color-scheme: dark"),
            "{rel} missing dark theme rule"
        );
        assert!(
            svg.contains("prefers-color-scheme: light"),
            "{rel} missing light theme rule"
        );
    }
    let reject_notsvg = Command::new(find_python())
        .args([
            "-c",
            "import xml.etree.ElementTree as ET; root = ET.fromstring('<notsvg viewBox=\"0 0 1 1\"><svg/></notsvg>'); assert root.tag in ('{http://www.w3.org/2000/svg}svg', 'svg')",
        ])
        .output()
        .expect("negative SVG root check");
    assert!(!reject_notsvg.status.success());

    let hero_svg =
        std::fs::read_to_string(repo_root().join("docs/assets/hero.svg")).expect("hero.svg");
    assert!(!hero_svg.contains("state hash"));
    assert!(
        hero_svg.contains(">v0.3.0</text>")
            && !hero_svg.contains("v0.2.")
            && hero_svg.contains("nightlatch")
    );
    let arch_svg = std::fs::read_to_string(repo_root().join("docs/assets/architecture.svg"))
        .expect("architecture.svg");
    assert!(arch_svg.contains("header (payload, route, store, opt kdf) AAD"));

    // Mechanical consequence of obligation DK-32 advancing nightlatch to v0.3.0
    // and publishing nightlatch on crates.io and docs.rs (licensing shields.io/crates/).
    let readme = std::fs::read_to_string(repo_root().join("README.md")).expect("README.md");
    for needle in [
        "![nightlatch overview](docs/assets/hero.svg)",
        "![nightlatch architecture](docs/assets/architecture.svg)",
        "![nightlatch safety stack](docs/assets/safety-stack.svg)",
        "## Architecture",
        "grant receipts",
        "ci.yml/badge.svg",
        "portability.yml/badge.svg",
        "crates.io/crates/nightlatch",
        "docs.rs/nightlatch",
        "img.shields.io/github/v/release/david-engelmann/nightlatch",
        "rust-1.91%2B-orange.svg",
        "license-MIT-blue.svg",
        "[Install](#install)",
        "[Quickstart](#quickstart)",
        "[Architecture](#architecture)",
        "[Usage](#usage)",
        "[Guides and examples](#guides-and-examples)",
        "[Operator Guide](docs/GUIDE.md)",
        "[Contributing](CONTRIBUTING.md)",
        "[Contract](CONTRACT.md)",
        "[CONTRIBUTING.md](CONTRIBUTING.md)",
        "[SECURITY.md](SECURITY.md)",
    ] {
        assert!(readme.contains(needle), "README.md missing {needle:?}");
    }
    assert!(!readme.contains("state hashes"));
    // Mechanical consequence of obligation DK-32 publishing nightlatch on crates.io and docs.rs at v0.3.0;
    // repo-wide absence of legacy working names is pinned in tests/setup.rs.

    let guide = std::fs::read_to_string(repo_root().join("docs/GUIDE.md")).expect("docs/GUIDE.md");
    assert!(guide.contains("![nightlatch architecture](assets/architecture.svg)"));

    let contrib_path = repo_root().join("CONTRIBUTING.md");
    let contrib = std::fs::read_to_string(&contrib_path).expect("CONTRIBUTING.md exists");
    assert_clean_prose(&contrib_path, &contrib);
    assert_sanitized(&contrib_path, &contrib);
    for needle in [
        "1.91",
        "libdbus-1-dev",
        "CONTRACT.md",
        "Signed-off-by",
        "cargo test --locked",
        "codepoint_scan",
        "clippy",
        "cargo doc --locked --no-deps",
        "U+2014",
        "U+2013",
        "SYNTHETIC-TEST-VALUE-",
        "[SECURITY.md](SECURITY.md)",
    ] {
        assert!(
            contrib.contains(needle),
            "CONTRIBUTING.md missing {needle:?}"
        );
    }

    fn valid_issue_form_yaml(text: &str) -> bool {
        if text.trim().is_empty() || text.contains('\t') {
            return false;
        }
        let mut block_indent: Option<usize> = None;
        for raw in text.lines() {
            if raw.trim().is_empty() || raw.trim_start().starts_with('#') {
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            if indent % 2 != 0 {
                return false;
            }
            if let Some(min_indent) = block_indent {
                if indent > min_indent {
                    continue;
                }
                block_indent = None;
            }
            let trimmed = raw.trim();
            let rest = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            let Some((_, val)) = rest.split_once(':') else {
                return false;
            };
            let v = val.trim();
            if v == "|" || v == ">" {
                block_indent = Some(indent);
                continue;
            }
            if !valid_yaml_value(v) {
                return false;
            }
        }
        true
    }
    fn valid_yaml_tail(tail: &str) -> bool {
        let trimmed = tail.trim_start();
        trimmed.is_empty() || trimmed.starts_with('#')
    }
    fn valid_double_quote_escape<I: Iterator<Item = char>>(chars: &mut I) -> bool {
        let Some(esc) = chars.next() else {
            return false;
        };
        let hex_len = match esc {
            '0' | 'a' | 'b' | 't' | '\t' | 'n' | 'v' | 'f' | 'r' | 'e' | ' ' | '"' | '/' | '\\'
            | 'N' | '_' | 'L' | 'P' => 0,
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => return false,
        };
        for _ in 0..hex_len {
            match chars.next() {
                Some(h) if h.is_ascii_hexdigit() => {}
                _ => return false,
            }
        }
        true
    }
    fn valid_yaml_value(v: &str) -> bool {
        if v.is_empty() {
            return true;
        }
        if let Some(rest) = v.strip_prefix('\'') {
            let mut chars = rest.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                    } else {
                        let rem: String = chars.collect();
                        return valid_yaml_tail(&rem);
                    }
                }
            }
            return false;
        }
        if let Some(rest) = v.strip_prefix('"') {
            let mut chars = rest.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if !valid_double_quote_escape(&mut chars) {
                        return false;
                    }
                } else if c == '"' {
                    let rem: String = chars.collect();
                    return valid_yaml_tail(&rem);
                }
            }
            return false;
        }
        if v.starts_with('[') {
            let mut depth = 0usize;
            let mut chars = v.chars().peekable();
            let mut expect_elem = true;
            let mut after_elem = false;
            while let Some(c) = chars.next() {
                if c.is_whitespace() {
                    continue;
                }
                if c == '#' {
                    return depth == 0;
                }
                if after_elem {
                    if c == ',' && depth > 0 {
                        expect_elem = true;
                        after_elem = false;
                        continue;
                    } else if c == ']' && depth > 0 {
                        depth -= 1;
                        if depth == 0 {
                            let rem: String = chars.collect();
                            return valid_yaml_tail(&rem);
                        }
                        continue;
                    } else {
                        return false;
                    }
                }
                if expect_elem {
                    if c == '[' {
                        depth += 1;
                        continue;
                    } else if c == ']' && depth > 0 {
                        depth -= 1;
                        if depth == 0 {
                            let rem: String = chars.collect();
                            return valid_yaml_tail(&rem);
                        }
                        expect_elem = false;
                        after_elem = true;
                        continue;
                    } else if c == '\'' {
                        let mut closed = false;
                        while let Some(sc) = chars.next() {
                            if sc == '\'' {
                                if chars.peek() == Some(&'\'') {
                                    chars.next();
                                } else {
                                    closed = true;
                                    break;
                                }
                            }
                        }
                        if !closed {
                            return false;
                        }
                        expect_elem = false;
                        after_elem = true;
                        continue;
                    } else if c == '"' {
                        let mut closed = false;
                        while let Some(dc) = chars.next() {
                            if dc == '\\' {
                                if !valid_double_quote_escape(&mut chars) {
                                    return false;
                                }
                            } else if dc == '"' {
                                closed = true;
                                break;
                            }
                        }
                        if !closed {
                            return false;
                        }
                        expect_elem = false;
                        after_elem = true;
                        continue;
                    } else if c == ',' {
                        return false;
                    } else {
                        while let Some(&pc) = chars.peek() {
                            if pc == ',' || pc == ']' || pc == '[' {
                                break;
                            }
                            if pc.is_whitespace() {
                                chars.next();
                                if chars.peek() == Some(&'#') {
                                    return false;
                                }
                                continue;
                            }
                            chars.next();
                        }
                        expect_elem = false;
                        after_elem = true;
                        continue;
                    }
                }
            }
            return false;
        }
        let mut chars = v.chars().peekable();
        let mut prev_ws = false;
        while let Some(c) = chars.next() {
            if c == '#' && prev_ws {
                break;
            }
            if c == ':' {
                match chars.peek() {
                    None => return false,
                    Some(next) if next.is_whitespace() => return false,
                    _ => {}
                }
            }
            prev_ws = c.is_whitespace();
        }
        true
    }
    assert!(!valid_issue_form_yaml("name: Bug report\nbroken: [\n"));
    assert!(!valid_issue_form_yaml("name: Bug report\n\tbad: true\n"));
    assert!(!valid_issue_form_yaml("name: Bug report\ntitle: '[bug]\n"));
    assert!(!valid_issue_form_yaml("name: Bug report\ntitle: '''\n"));
    assert!(!valid_issue_form_yaml("name: Bug report\ntitle: 'bug''\n"));
    assert!(!valid_issue_form_yaml(
        "name: Bug report\ntitle: 'bug'oops'\n"
    ));
    assert!(!valid_issue_form_yaml(
        "name: Bug report\nlabels: ['enhancement]\n"
    ));
    assert!(!valid_issue_form_yaml(
        "name: Bug report\ntitle: \"bug\\\"\n"
    ));
    assert!(!valid_issue_form_yaml("name: Bug report\ntitle: \"\\q\"\n"));
    assert!(!valid_issue_form_yaml(
        "name: Bug report\nlabels: [\"\\u12\"]\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\ntitle: '[bug]' # comment\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\ntitle: 'it''s ok'\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\ntitle: \"don't\"\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\ndescription: Explain \"expected\" behavior\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\ndescription: Use [workspace] paths\n"
    ));
    assert!(valid_issue_form_yaml(
        "name: Bug report\nlabels: [don't, team's-label]\n"
    ));

    for (rel, markers) in [
        (
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            &[
                "name: Bug report",
                "SECURITY.md",
                "nightlatch --version",
                "placeholder: \"nightlatch 0.3.0\"",
            ][..],
        ),
        (
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            &[
                "name: Feature or contract proposal",
                "SECURITY.md",
                "CONTRACT.md",
            ][..],
        ),
        (
            ".github/ISSUE_TEMPLATE/config.yml",
            &[
                "contact_links:",
                "https://github.com/david-engelmann/nightlatch/security/advisories/new",
            ][..],
        ),
    ] {
        let p = repo_root().join(rel);
        let yml = std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{rel} exists"));
        assert_sanitized(&p, &yml);
        assert!(!yml.contains('\u{2014}') && !yml.contains('\u{2013}'));
        assert!(valid_issue_form_yaml(&yml), "{rel} failed YAML check");
        // Mechanical consequence of obligation DK-32 updating issue templates to nightlatch 0.3.0;
        // repo-wide absence of legacy working names is pinned in tests/setup.rs.
        for m in markers {
            assert!(yml.contains(m), "{rel} missing {m:?}");
        }
    }
}

#[test]
fn dk32_contract_docs_index_examples_index_and_handbook_are_clean() {
    let contract_path = repo_root().join("CONTRACT.md");
    let contract = std::fs::read_to_string(&contract_path).unwrap();
    let (_, dk32_section) = contract
        .split_once("## Workspace scanner isolation, shell completions, operator handbook, and v0.3.0 amendment")
        .expect("DK-32 section present");
    assert_clean_prose(&contract_path, dk32_section);
    assert_sanitized(&contract_path, dk32_section);
    assert!(dk32_section.contains("Obligation DK-32"));

    for rel in [
        "docs/README.md",
        "examples/README.md",
        "book/src/README.md",
        "book/src/guide.md",
        "book/src/architecture.md",
        "book/src/formats.md",
        "book/src/integration.md",
        "book/src/security.md",
    ] {
        let p = repo_root().join(rel);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{rel} exists"));
        assert_clean_prose(&p, &text);
        assert_sanitized(&p, &text);
    }
}
