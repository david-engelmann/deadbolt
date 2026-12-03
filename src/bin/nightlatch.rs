//! The nightlatch command line, a thin front end over the library.
//!
//! The value an enrollment registers arrives from a named value file
//! only, never from an argument. The wall clock UTC instant is passed
//! to every operation and no option overrides it. The custody route
//! is a global option standing after the state path, required exactly
//! when an act creates a store or adopts a plaintext one. The
//! passphrase enters through the NIGHTLATCH_PASSPHRASE environment
//! variable, read once at startup, or through a terminal prompt with
//! echo disabled when the variable stands unset, and never through
//! an argument or a file. Exits follow DK-13, success 0, refusals
//! and corrupt and permission gated states 1, and caller errors 2,
//! with every error as one line on standard error.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

use nightlatch::custody::KeyCustody;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
use nightlatch::custody::{CustodyError, CustodyLoad, StoreKey};
use nightlatch::{Error, PassphraseSource, Route, Scope, Unlock, Zeroizing};

fn main() -> ExitCode {
    match collect_args().and_then(|args| run(&args)) {
        Ok(output) => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            let written = lock.write_all(output.as_bytes()).and_then(|_| lock.flush());
            match written {
                Ok(()) => ExitCode::from(0),
                Err(err) => {
                    error_line(&format!("the output could not be written because {err}"));
                    ExitCode::from(2)
                }
            }
        }
        Err(err) => {
            error_line(&format!("{err}"));
            ExitCode::from(exit_code(&err))
        }
    }
}

/// Write the one error line of DK-13 to standard error through a
/// fallible write that never panics, audit finding DK-A23. The
/// print macros panic when a write fails, and a failed write on
/// the error line itself would replace the exit code its error
/// carries with the panic's 101, outside the DK-13 taxonomy. A
/// failure here has no channel left to report through and is let
/// go, so the exit code always stands.
fn error_line(message: &str) {
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(format!("error: {message}\n").as_bytes());
    let _ = lock.flush();
}

/// The call's arguments, read through the operating system form
/// and converted strictly, audit finding DK-A9. An argument that
/// is not valid Unicode text is a caller error, so every error
/// stays one line on standard error inside the DK-13 taxonomy
/// where std::env::args() panicked and exited 101.
fn collect_args() -> Result<Vec<String>, Error> {
    std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| caller("an argument is not valid Unicode text"))
        })
        .collect()
}

fn exit_code(err: &Error) -> u8 {
    match err {
        Error::Caller(_) | Error::Io(_) => 2,
        Error::Refusal(_) | Error::Redeem(_) | Error::Corrupt(_) | Error::Permission(_) => 1,
    }
}

fn caller(message: &str) -> Error {
    Error::Caller(message.to_string())
}

fn missing_option_value() -> Error {
    caller("an option that takes a value stands with no value after it")
}

fn unknown_command() -> Error {
    caller("the command is not one of enroll, retire, rotate, replace, grant, redeem, revoke, cutoff, audit, status, rekey")
}

fn now_seconds() -> Result<i64, Error> {
    instant_seconds(SystemTime::now().duration_since(UNIX_EPOCH))
}

/// The conversion the clock read stands on, factored so a pin can
/// hold both of its arms, perfection finding DK-P2. A system time
/// standing before the epoch is a caller error naming the case,
/// never the epoch itself standing in as the current instant.
fn instant_seconds(read: Result<Duration, SystemTimeError>) -> Result<i64, Error> {
    read.map(|duration| duration.as_secs() as i64)
        .map_err(|_| caller("the system clock stands before the epoch"))
}

/// The command line's passphrase supply, DK-19.
///
/// The environment variable is read once at startup. A variable
/// standing present, even holding an empty value, is the supply, and
/// the library judges what it holds. Only when the variable stands
/// unset and the standard input is a terminal is a prompt offered,
/// with echo disabled, and the prompted value is asked at most once
/// per invocation and kept in zeroizing memory.
struct CliPassphrase {
    from_env: Option<Zeroizing<Vec<u8>>>,
    prompt_label: &'static str,
    prompted: Mutex<Option<Zeroizing<String>>>,
}

impl CliPassphrase {
    fn from_env_var(var_name: &str, prompt_label: &'static str) -> CliPassphrase {
        let from_env = std::env::var_os(var_name).map(|val| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                Zeroizing::new(val.into_vec())
            }
            #[cfg(not(unix))]
            {
                Zeroizing::new(val.to_string_lossy().as_bytes().to_vec())
            }
        });
        CliPassphrase {
            from_env,
            prompt_label,
            prompted: Mutex::new(None),
        }
    }
}

impl PassphraseSource for CliPassphrase {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(value) = &self.from_env {
            return Some(Zeroizing::new((**value).clone()));
        }
        if !std::io::stdin().is_terminal() {
            return None;
        }
        let mut slot = self.prompted.lock().ok()?;
        if slot.is_none() {
            *slot = rpassword::prompt_password(self.prompt_label)
                .ok()
                .map(Zeroizing::new);
        }
        slot.as_ref()
            .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
    }
}

/// The custody backend for a target with no platform backend.
///
/// The keyring dependency stands only on the three platforms DK-18
/// names, so on any other target this backend stands in its place
/// and every operation reports the custody service as unreachable,
/// which the store layer words as the keychain service not being
/// available. No key is ever held here and no mock store is ever
/// selected in its place.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
struct NoCustodyService;

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
impl KeyCustody for NoCustodyService {
    fn store_key(&self, _store_id: &str, _key: &StoreKey) -> Result<(), CustodyError> {
        Err(CustodyError::new(
            "no keychain backend stands on this platform",
        ))
    }

    fn load_key(&self, _store_id: &str) -> CustodyLoad {
        CustodyLoad::ServiceFailure("no keychain backend stands on this platform".to_string())
    }

    fn delete_key(&self, _store_id: &str) -> Result<(), CustodyError> {
        Err(CustodyError::new(
            "no keychain backend stands on this platform",
        ))
    }
}

/// Select the keychain backend for this platform.
///
/// The selection happens here, once, and never enables the fixture
/// backend the crate's own tests use.
fn platform_backend() -> Box<dyn KeyCustody> {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        nightlatch::custody::platform_custody()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Box::new(NoCustodyService)
    }
}

/// The global options every call carries, consumed by run before
/// the command's own options are read. Their names are never a
/// value for one of the command's options, audit finding DK-A39:
/// the swallow check of DK-A10 consults the command's own lists,
/// and these two names stand in every call beside them.
const GLOBAL_OPTIONS: [&str; 2] = ["--state", "--route"];

/// A minimal option reader over the arguments of one command.
struct Options {
    pairs: Vec<(String, String)>,
}

impl Options {
    fn parse(args: &[String], valued: &[&str]) -> Result<Options, Error> {
        let mut options = Options { pairs: Vec::new() };
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if valued.contains(&arg.as_str()) {
                let value = args.get(index + 1).ok_or_else(missing_option_value)?;
                // A token naming an option this command itself
                // offers is not a value, so the option stands with
                // no value after it, audit finding DK-A10, and the
                // same holds for the global options every call
                // carries, audit finding DK-A39. A value that
                // merely begins with hyphens and names no offered
                // option still parses as a value.
                if valued.contains(&value.as_str()) || GLOBAL_OPTIONS.contains(&value.as_str()) {
                    return Err(missing_option_value());
                }
                options.pairs.push((arg.clone(), value.clone()));
                index += 2;
            } else {
                return Err(caller(
                    "an argument the command does not offer stands in the call",
                ));
            }
        }
        Ok(options)
    }

    fn one(&self, name: &str) -> Result<Option<String>, Error> {
        let found: Vec<&String> = self
            .pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value)
            .collect();
        match found.len() {
            0 => Ok(None),
            1 => Ok(Some(found[0].clone())),
            _ => Err(Error::Caller(format!(
                "the option {name} takes one value and was given more than once"
            ))),
        }
    }

    fn required(&self, name: &str) -> Result<String, Error> {
        self.one(name)?.ok_or_else(|| {
            Error::Caller(format!(
                "the required option {name} is missing from the call"
            ))
        })
    }

    fn many(&self, name: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }
}

fn parse_scope(text: &str) -> Result<Scope, Error> {
    let mut parts = text.split(':');
    let resource = parts.next().unwrap_or_default();
    let action = parts.next().unwrap_or_default();
    if resource.is_empty() || action.is_empty() || parts.next().is_some() {
        return Err(caller(
            "a scope is stated as one resource and one action joined by a colon",
        ));
    }
    Ok(Scope {
        resource: resource.to_string(),
        action: action.to_string(),
    })
}

/// The scopes one command names, collected and parsed.
///
/// Enroll, rotate, and replace share this collection: the scope
/// options as they stand, at least one of them, each parsed
/// through parse_scope. The refusal for an empty list names the
/// act, as each arm has always spoken it. Audit finding DK-A18.
fn scopes_option(options: &Options, act: &str) -> Result<Vec<Scope>, Error> {
    let scope_texts = options.many("--scope");
    if scope_texts.is_empty() {
        return Err(caller(&format!("{act} names at least one scope")));
    }
    let mut scopes = Vec::new();
    for text in &scope_texts {
        scopes.push(parse_scope(text)?);
    }
    Ok(scopes)
}

fn read_value_file(path: &str) -> Result<String, Error> {
    let bytes = std::fs::read(path).map_err(|err| nightlatch::io_refusal(Path::new(path), err))?;
    let text =
        String::from_utf8(bytes).map_err(|_| caller("the value file cannot be read as text"))?;
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    Ok(stripped.to_string())
}

fn completions_script(shell: &str) -> Option<&'static str> {
    match shell {
        "bash" => Some(
            "_nightlatch_completions() {\n    local cur prev\n    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n    if [[ ${COMP_CWORD} -eq 1 ]]; then\n        COMPREPLY=( $(compgen -W \"enroll retire rotate replace grant redeem revoke cutoff audit status rekey completions -h --help -V --version --state --route\" -- \"${cur}\") )\n        return 0\n    fi\n    if [[ \"${prev}\" == \"completions\" ]]; then\n        COMPREPLY=( $(compgen -W \"bash zsh fish powershell\" -- \"${cur}\") )\n        return 0\n    fi\n    COMPREPLY=( $(compgen -W \"enroll retire rotate replace grant redeem revoke cutoff audit status rekey completions -h --help -V --version --state --route\" -- \"${cur}\") )\n}\ncomplete -F _nightlatch_completions nightlatch\n",
        ),
        "zsh" => Some(
            "#compdef nightlatch\n_nightlatch() {\n    local -a subcommands\n    subcommands=('enroll' 'retire' 'rotate' 'replace' 'grant' 'redeem' 'revoke' 'cutoff' 'audit' 'status' 'rekey' 'completions')\n    if (( CURRENT == 2 )); then\n        _describe 'command' subcommands\n    elif [[ ${words[2]} == completions ]]; then\n        compadd bash zsh fish powershell\n    else\n        _files\n    fi\n}\ncompdef _nightlatch nightlatch\n",
        ),
        "fish" => Some(
            "complete -c nightlatch -n '__fish_use_subcommand' -a 'enroll'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'retire'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'rotate'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'replace'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'grant'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'redeem'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'revoke'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'cutoff'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'audit'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'status'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'rekey'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'completions'\ncomplete -c nightlatch -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish powershell'\n",
        ),
        "powershell" => Some(
            "Register-ArgumentCompleter -Native -CommandName nightlatch -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    $items = @('enroll', 'retire', 'rotate', 'replace', 'grant', 'redeem', 'revoke', 'cutoff', 'audit', 'status', 'rekey', 'completions', '-h', '--help', '-V', '--version', '--state', '--route', 'bash', 'zsh', 'fish', 'powershell')\n    $items | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n    }\n}\n",
        ),
        _ => None,
    }
}

const COMPLETIONS_USAGE: &str =
    "usage, nightlatch completions with one of bash, zsh, fish, powershell";
const USAGE_TEXT: &str = "usage, nightlatch --state PATH with an optional --route keychain or passphrase and then one of enroll, retire, rotate, replace, grant, redeem, revoke, cutoff, audit, status, rekey";

fn run(args: &[String]) -> Result<String, Error> {
    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" => return Ok(format!("{USAGE_TEXT}\n")),
            "-V" | "--version" => return Ok(format!("nightlatch {}\n", env!("CARGO_PKG_VERSION"))),
            _ => {}
        }
    }
    if args.first().map(String::as_str) == Some("completions") {
        return match args.get(1).map(String::as_str) {
            Some("-h" | "--help") if args.len() == 2 => Ok(format!("{COMPLETIONS_USAGE}\n")),
            Some(shell) if args.len() == 2 => completions_script(shell)
                .map(str::to_string)
                .ok_or_else(|| caller("the completions shell is bash, zsh, fish, or powershell")),
            _ => Err(caller(COMPLETIONS_USAGE)),
        };
    }
    if args.len() < 3 || args[0] != "--state" {
        return Err(caller(USAGE_TEXT));
    }
    let state = PathBuf::from(&args[1]);
    let mut index = 2;
    let mut route = None;
    if args.get(index).map(String::as_str) == Some("--route") {
        let value = args.get(index + 1).ok_or_else(missing_option_value)?;
        route = Some(match value.as_str() {
            "keychain" => Route::Keychain,
            "passphrase" => Route::Passphrase,
            _ => return Err(caller("the custody route is keychain or passphrase")),
        });
        index += 2;
    }
    let command = args
        .get(index)
        .map(String::as_str)
        .ok_or_else(unknown_command)?;
    let rest = &args[index + 1..];
    let now = now_seconds()?;
    let backend = platform_backend();
    let passphrase = CliPassphrase::from_env_var("NIGHTLATCH_PASSPHRASE", "passphrase: ");
    let new_passphrase =
        CliPassphrase::from_env_var("NIGHTLATCH_NEW_PASSPHRASE", "new passphrase: ");
    let unlock = Unlock {
        route,
        custody: &*backend,
        passphrase: &passphrase,
    };
    match command {
        "enroll" => {
            let options = Options::parse(rest, &["--name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "enroll")?;
            let value = read_value_file(&value_file)?;
            nightlatch::enroll(&state, &unlock, &name, &value, &scopes, now)?;
            Ok(format!("{}\n", serde_json::json!({"enrolled": name})))
        }
        "retire" => {
            let options = Options::parse(rest, &["--name"])?;
            let name = options.required("--name")?;
            let ended = nightlatch::retire(&state, &unlock, &name, now)?;
            Ok(format!(
                "{}\n",
                serde_json::json!({"retired": name, "grants_ended": ended})
            ))
        }
        "rotate" => {
            let options =
                Options::parse(rest, &["--name", "--new-name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let new_name = options.required("--new-name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "rotate")?;
            let value = read_value_file(&value_file)?;
            let ended =
                nightlatch::rotate(&state, &unlock, &name, &new_name, &value, &scopes, now)?;
            Ok(format!(
                "{}\n",
                serde_json::json!({"rotated": name, "successor": new_name, "grants_ended": ended})
            ))
        }
        "replace" => {
            let options = Options::parse(rest, &["--name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "replace")?;
            let value = read_value_file(&value_file)?;
            let (ended, incarnation) =
                nightlatch::replace(&state, &unlock, &name, &value, &scopes, now)?;
            Ok(format!(
                "{}\n",
                serde_json::json!({"replaced": name, "incarnation": incarnation, "grants_ended": ended})
            ))
        }
        "grant" => {
            let options = Options::parse(rest, &["--credential", "--scope", "--ttl", "--run"])?;
            let credential = options.required("--credential")?;
            let scope = parse_scope(&options.required("--scope")?)?;
            let ttl_text = options.required("--ttl")?;
            let ttl: u64 = ttl_text.parse().map_err(|_| {
                // A whole-number text accepted by the unsigned grammar
                // (digits with at most one leading plus sign) that fails
                // the parse has overflowed the type, so it draws the range
                // wording the library speaks for that condition,
                // audit finding DK-A25 and perfection finding DK-P40.
                let digits = ttl_text.strip_prefix('+').unwrap_or(&ttl_text);
                let overflowed =
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
                if overflowed {
                    Error::Caller(format!(
                        "the time to live must stand from {} to {} seconds",
                        nightlatch::TTL_MIN,
                        nightlatch::TTL_MAX
                    ))
                } else {
                    caller("the time to live is not a whole number of seconds")
                }
            })?;
            let run = options.one("--run")?;
            let receipt = nightlatch::grant(
                &state,
                &unlock,
                &credential,
                &scope,
                ttl,
                run.as_deref(),
                now,
            )?;
            Ok(format!(
                "{}\n",
                serde_json::json!({
                    "grant_id": receipt.grant_id,
                    "token": receipt.token,
                    "expires_at": receipt.expires_at,
                })
            ))
        }
        "redeem" => {
            let options = Options::parse(rest, &["--token", "--scope"])?;
            let token = options.required("--token")?;
            let scope = parse_scope(&options.required("--scope")?)?;
            let value = nightlatch::redeem(&state, &unlock, &token, &scope, now)?;
            Ok(format!("{value}\n"))
        }
        "revoke" => {
            let options = Options::parse(rest, &["--grant"])?;
            let grant_id = options.required("--grant")?;
            nightlatch::revoke(&state, &unlock, &grant_id, now)?;
            Ok(format!("{}\n", serde_json::json!({"revoked": grant_id})))
        }
        "cutoff" => {
            let options = Options::parse(rest, &["--run"])?;
            let run = options.required("--run")?;
            let ended = nightlatch::cutoff(&state, &unlock, &run, now)?;
            Ok(format!(
                "{}\n",
                serde_json::json!({"run_id": run, "grants_ended": ended})
            ))
        }
        "audit" => {
            let _options = Options::parse(rest, &[])?;
            let entries = nightlatch::audit(&state, &unlock, now)?;
            let mut out = String::new();
            for entry in &entries {
                out.push_str(&serde_json::to_string(entry).unwrap_or_default());
                out.push('\n');
            }
            Ok(out)
        }
        "status" => {
            let _options = Options::parse(rest, &[])?;
            let summary = nightlatch::status(&state, &unlock, now)?;
            Ok(format!(
                "{}\n",
                serde_json::to_string(&summary).unwrap_or_default()
            ))
        }
        "rekey" => {
            let options = Options::parse(rest, &["--to-route"])?;
            let to_route_text = options.required("--to-route")?;
            let to_route = match to_route_text.as_str() {
                "keychain" => Route::Keychain,
                "passphrase" => Route::Passphrase,
                _ => return Err(caller("the target custody route is keychain or passphrase")),
            };
            let from_route = nightlatch::rekey(&state, &unlock, to_route, &new_passphrase, now)?;
            Ok(format!(
                "{}\n",
                serde_json::json!({
                    "rekeyed": true,
                    "from_route": from_route.name(),
                    "to_route": to_route.name(),
                })
            ))
        }
        _ => Err(unknown_command()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_standing_before_the_epoch_answers_the_caller_error() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        let read = before.duration_since(UNIX_EPOCH);
        assert!(read.is_err());
        let err = instant_seconds(read).unwrap_err();
        assert!(matches!(err, Error::Caller(_)));
        assert_eq!(format!("{err}"), "the system clock stands before the epoch");
    }

    #[test]
    fn a_clock_at_or_after_the_epoch_builds_its_instant() {
        assert_eq!(instant_seconds(Ok(Duration::ZERO)).unwrap(), 0);
        assert_eq!(instant_seconds(Ok(Duration::from_secs(90))).unwrap(), 90);
    }
}
