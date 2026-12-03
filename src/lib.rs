//! The nightlatch broker core.
//!
//! One state file holds credentials, grants, and the audit trail as a
//! single JSON document in the nightlatch-state/1 format, sealed inside
//! the nightlatch-envelope/1 envelope of the envelope module under a
//! key the custody module holds. Every change is published by atomic
//! rename under one exclusive advisory lock, and on Unix the state
//! file mode is gated on every open. The obligations this code
//! answers to are DK-1 to DK-32 in CONTRACT.md.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use custody::{
    derive_key, derive_key_with_params, CustodyLoad, DerivationError, KeyCustody, StoreKey,
    ARGON2_MEMORY_KIB, ARGON2_TIME, KEY_LEN, SALT_LEN,
};
use envelope::{Header, Kdf, Sealed};

pub mod custody;
pub mod envelope;

use zeroize::Zeroize;
pub use zeroize::Zeroizing;

/// The format name the state document carries, DK-2.
pub const FORMAT: &str = "nightlatch-state/1";
/// The shortest time to live in seconds a grant may carry, DK-12.
pub const TTL_MIN: u64 = 1;
/// The longest time to live in seconds a grant may carry, DK-12.
pub const TTL_MAX: u64 = 86_400;
/// The smallest instant the broker keeps, DK-12.
pub const INSTANT_MIN: i64 = 0;
/// The largest instant the broker keeps, DK-12.
pub const INSTANT_MAX: i64 = 253_402_300_799;
/// The longest safe name in characters, DK-12.
pub const NAME_MAX: usize = 64;

/// A typed broker error. The command line maps the variants to exit
/// codes, caller errors and Io errors to 2, and every refusal,
/// corruption, and permission failure to 1.
#[derive(Debug)]
pub enum Error {
    /// The request itself is malformed, bad names, bad shapes, an
    /// unreadable value file. Raised before the state is opened.
    Caller(String),
    /// The broker understood the request and refused it against the
    /// loaded state.
    Refusal(String),
    /// A redemption refusal, distinct per reason as DK-7 requires.
    Redeem(RedeemRefusal),
    /// The state document failed strict reading.
    Corrupt(String),
    /// The state file mode grants group or other access.
    Permission(String),
    /// The filesystem refused an operation the broker needed.
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Caller(message) => write!(f, "{message}"),
            Error::Refusal(message) => write!(f, "{message}"),
            Error::Redeem(reason) => write!(f, "redeem refused, {}", reason.word()),
            Error::Corrupt(message) => write!(f, "{message}"),
            Error::Permission(message) => write!(f, "{message}"),
            Error::Io(err) => write!(f, "{err}"),
        }
    }
}

// The error chain, audit finding DK-A35. The Io variant carries
// the filesystem error that explains it, and source hands that
// error to a caller walking the chain. Every other variant
// carries its whole account in its own text and answers none.
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(std::io::Error::new(
            err.kind(),
            format!("the filesystem refused an operation, {err}"),
        ))
    }
}

/// The environment failure for a filesystem refusal on an operator
/// supplied path. The line names the path and names the failure as
/// the filesystem refusing it, as DK-13 states.
pub fn io_refusal(path: &Path, err: std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        err.kind(),
        format!("the filesystem refused the path {}, {err}", path.display()),
    ))
}

/// The four distinct redemption refusal reasons of DK-7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemRefusal {
    /// The token is not the token of any grant the store records.
    UnknownToken,
    /// The grant was ended by a revoke, a cutoff, or a retirement.
    Revoked,
    /// The grant outlived its expiry instant.
    Expired,
    /// The scope presented does not match the scope the grant names.
    ScopeMismatch,
}

impl RedeemRefusal {
    /// The word the refusal and its audit outcome carry.
    pub fn word(&self) -> &'static str {
        match self {
            RedeemRefusal::UnknownToken => "unknown token",
            RedeemRefusal::Revoked => "revoked",
            RedeemRefusal::Expired => "expired",
            RedeemRefusal::ScopeMismatch => "scope mismatch",
        }
    }
}

/// The custody route a store is bound to at creation, DK-20.
///
/// The route is a creation fact the envelope header records, and no
/// later act re-decides it. An open follows the recorded route only,
/// so a keychain store never opens by derivation and a passphrase
/// store never opens by a keychain lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    /// The unlock key stands in the operating system keychain.
    Keychain,
    /// The unlock key is derived from a passphrase on every open.
    Passphrase,
}

impl Route {
    /// The word the envelope header and the adoption audit entry
    /// name for this route.
    pub fn name(&self) -> &'static str {
        match self {
            Route::Keychain => "keychain",
            Route::Passphrase => "passphrase",
        }
    }
}

/// The caller's supply of the passphrase for the passphrase route.
///
/// The library takes the passphrase as data from its caller, as it
/// takes a credential value as data under DK-3, and the caller owns
/// the channel the passphrase arrived by. The source is consulted
/// only when an act meets the passphrase route, and a caller that
/// cannot supply a passphrase for such an act answers none.
pub trait PassphraseSource {
    /// Answer the passphrase for this act, if the caller can.
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>>;
}

/// Everything an act needs to open its store besides the path.
///
/// The route stands only at a store creating act or at the adoption
/// of a plaintext store, and beside a store that already stands in
/// an envelope its presence is a caller error, DK-20. The custody
/// backend serves the keychain route and the passphrase source
/// serves the passphrase route, and each is consulted only on its
/// own route.
pub struct Unlock<'a> {
    /// The custody route the caller names for this act, if any.
    pub route: Option<Route>,
    /// The backend the keychain route stores and loads keys through.
    pub custody: &'a dyn KeyCustody,
    /// The supply the passphrase route derives from.
    pub passphrase: &'a dyn PassphraseSource,
}

/// One scope, a resource and an action stated as a pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// The resource the scope names, such as bucket.
    pub resource: String,
    /// The action the scope allows on the resource, such as read.
    pub action: String,
}

/// What a successful grant hands back, exactly once.
///
/// The Debug form is written by hand in the StoreKey pattern of
/// the custody module: it prints the grant id and the expiry
/// instant and stands the token as redacted, because the token
/// is the one value DK-6 and DK-10 confine to a single
/// appearance and secret material never prints, audit finding
/// DK-A8.
pub struct GrantReceipt {
    /// The id of the new grant, the handle revoke takes.
    pub grant_id: String,
    /// The capability token, printed once and stored only as its hash.
    pub token: String,
    /// The instant the grant expires, in Unix seconds.
    pub expires_at: i64,
}

impl std::fmt::Debug for GrantReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantReceipt")
            .field("grant_id", &self.grant_id)
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// One audit entry. Entries never carry a value, a token, or a token
/// hash, so the whole record is safe to print.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// The position of the entry in the audit log, counted from 1.
    pub seq: u64,
    /// The instant the entry was recorded, in Unix seconds.
    pub at: i64,
    /// The act the entry records, such as enroll, grant, or redeem.
    pub kind: String,
    /// The credential the act named, if it named one.
    pub credential: Option<String>,
    /// The scope resource the act named, if it named a scope.
    pub resource: Option<String>,
    /// The scope action the act named, if it named a scope.
    pub action: Option<String>,
    /// The run tag the act carried, if it carried one.
    pub run_id: Option<String>,
    /// What the act came to, such as enrolled, or refused with its reason.
    pub outcome: String,
}

/// The standing status of a grant at the instant of a status read, DK-28.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantStatus {
    /// The grant can still be redeemed.
    Live,
    /// The grant outlived its expiry instant.
    Expired,
    /// The grant was ended by revoke, cutoff, or retirement.
    Revoked,
}

/// The non-secret summary of one enrolled credential, DK-28.
///
/// This record never carries a credential value, keeping DK-10 whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSummary {
    /// The name the credential was enrolled under.
    pub name: String,
    /// The scopes the credential may be granted for.
    pub scopes: Vec<Scope>,
    /// The instant the credential was enrolled, in Unix seconds.
    pub enrolled_at: i64,
    /// The incarnation of the credential, counted from 1 and raised by each replacement.
    pub incarnation: u64,
}

/// The non-secret summary of one recorded grant, DK-28.
///
/// This record never carries a grant token or a token hash, keeping
/// DK-6 and DK-10 whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSummary {
    /// The id of the grant.
    pub id: String,
    /// The credential the grant releases.
    pub credential: String,
    /// The scope resource the grant names.
    pub resource: String,
    /// The scope action the grant names.
    pub action: String,
    /// The run tag the grant carries, if it was granted with one.
    pub run_id: Option<String>,
    /// The instant the grant was made, in Unix seconds.
    pub granted_at: i64,
    /// The instant the grant expires, in Unix seconds.
    pub expires_at: i64,
    /// The instant an act ended the grant, if one did.
    pub ended_at: Option<i64>,
    /// The act that ended the grant, such as revoked, cutoff, or retired.
    pub end_reason: Option<String>,
    /// The credential incarnation the grant was made against.
    pub incarnation: u64,
    /// The standing of the grant at the instant of the status read.
    pub status: GrantStatus,
}

/// The non-secret standing summary of a store, DK-28.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreStatus {
    /// The custody route the store is bound to.
    pub route: Route,
    /// The random id of the current envelope, which a rekey replaces and the keychain route names its key entry by.
    pub store: String,
    /// Every enrolled credential, without its value.
    pub credentials: Vec<CredentialSummary>,
    /// Every recorded grant, without its token or token hash.
    pub grants: Vec<GrantSummary>,
    /// The number of entries in the audit log.
    pub audit_entries: usize,
}

/// The incarnation a record written before the mark existed
/// reads at, DK-27. The count starts at 1, so the default is an
/// explicit function and never the u64 default of 0, which the
/// reader refuses as corruption.
fn incarnation_one() -> u64 {
    1
}

/// Whether an incarnation skips rendering its key, DK-27. The
/// key stands exactly when the value stands above 1, so the key
/// is skipped while the value stands at 1, and a document no
/// replacement has touched renders without the key anywhere.
fn incarnation_stands_at_one(incarnation: &u64) -> bool {
    *incarnation <= 1
}

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    name: String,
    value: String,
    scopes: Vec<Scope>,
    enrolled_at: i64,
    #[serde(
        default = "incarnation_one",
        skip_serializing_if = "incarnation_stands_at_one"
    )]
    incarnation: u64,
}

impl Drop for Credential {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
    }
}

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    credential: String,
    resource: String,
    action: String,
    run_id: Option<String>,
    token_hash: String,
    granted_at: i64,
    expires_at: i64,
    ended_at: Option<i64>,
    end_reason: Option<String>,
    #[serde(
        default = "incarnation_one",
        skip_serializing_if = "incarnation_stands_at_one"
    )]
    incarnation: u64,
}

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format: String,
    /// The store identifier this document is stamped with, DK-20.
    ///
    /// The stamp stands only inside a keychain envelope, set at
    /// creation or adoption, and stands empty everywhere else. While
    /// it stands empty the field is not rendered, so an unstamped
    /// document renders byte for byte as the broker has always
    /// rendered it, and a document written before the stamp existed
    /// reads with the field standing empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    store_id: String,
    credentials: Vec<Credential>,
    grants: Vec<Grant>,
    audit: Vec<AuditEntry>,
}

impl State {
    fn empty() -> State {
        State {
            format: FORMAT.to_string(),
            store_id: String::new(),
            credentials: Vec::new(),
            grants: Vec::new(),
            audit: Vec::new(),
        }
    }

    fn record(
        &mut self,
        at: i64,
        kind: &str,
        credential: Option<&str>,
        scope: Option<&Scope>,
        run_id: Option<&str>,
        outcome: String,
    ) {
        let seq = self.audit.len() as u64 + 1;
        self.audit.push(AuditEntry {
            seq,
            at,
            kind: kind.to_string(),
            credential: credential.map(str::to_string),
            resource: scope.map(|s| s.resource.clone()),
            action: scope.map(|s| s.action.clone()),
            run_id: run_id.map(str::to_string),
            outcome,
        });
    }
}

/// Strict reading of a state document, DK-2. Parsing goes into the
/// typed structures only, which refuse duplicated keys, unknown
/// fields, wrong types, and out of range numbers, and the cross
/// field invariants are checked here on every read.
fn parse_state(text: &str) -> Result<State, Error> {
    let state: State = serde_json::from_str(text).map_err(|_| {
        Error::Corrupt("the state file does not parse as the nightlatch-state/1 format".to_string())
    })?;
    if state.format != FORMAT {
        return Err(Error::Corrupt(
            "the state file names a format this broker does not read".to_string(),
        ));
    }
    let mut names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for credential in &state.credentials {
        if !names.insert(credential.name.as_str()) {
            return Err(Error::Corrupt(format!(
                "the state file carries the credential name {} more than once",
                credential.name
            )));
        }
        if credential.incarnation == 0 {
            return Err(Error::Corrupt(format!(
                "the credential {} carries an incarnation of 0 in the state file",
                credential.name
            )));
        }
        check_stored_instant(credential.enrolled_at)?;
        if credential.scopes.is_empty() {
            return Err(Error::Corrupt(format!(
                "the credential {} stands with no scopes in the state file",
                credential.name
            )));
        }
        let mut scopes: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
        for scope in &credential.scopes {
            if !scopes.insert((scope.resource.as_str(), scope.action.as_str())) {
                return Err(Error::Corrupt(format!(
                    "the credential {} carries one scope twice in the state file",
                    credential.name
                )));
            }
        }
    }
    // The live grant check below resolves the credential each
    // live grant names. The loop above has already refused any
    // name standing twice, so the names stand proven unique here,
    // and a map built once answers for every grant exactly what a
    // search of the vector would answer, at one lookup per grant
    // instead of one search per grant, audit finding DK-A36.
    let credentials_by_name: std::collections::HashMap<&str, &Credential> = state
        .credentials
        .iter()
        .map(|credential| (credential.name.as_str(), credential))
        .collect();
    let mut ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut hashes: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Live in DK-2 carries the meaning DK-7 gives it, judged against
    // the latest instant the document itself records in its audit
    // trail. A grant already dead by expiry at that instant is not
    // live, so it may name a credential that retirement removed,
    // exactly as DK-4 leaves it standing unended.
    let document_floor = state
        .audit
        .iter()
        .map(|entry| entry.at)
        .max()
        .unwrap_or(INSTANT_MIN);
    for grant in &state.grants {
        if !ids.insert(grant.id.as_str()) {
            return Err(Error::Corrupt(
                "the state file carries one grant id more than once".to_string(),
            ));
        }
        if !hashes.insert(grant.token_hash.as_str()) {
            return Err(Error::Corrupt(
                "the state file carries one token hash more than once".to_string(),
            ));
        }
        if grant.incarnation == 0 {
            return Err(Error::Corrupt(
                "a grant in the state file carries an incarnation of 0".to_string(),
            ));
        }
        check_stored_instant(grant.granted_at)?;
        check_stored_instant(grant.expires_at)?;
        if grant.expires_at <= grant.granted_at {
            return Err(Error::Corrupt(
                "a grant in the state file expires no later than it was granted".to_string(),
            ));
        }
        match (&grant.ended_at, &grant.end_reason) {
            (None, None) => {
                if grant.expires_at > document_floor {
                    // A live grant is checked against the name and
                    // the incarnation together, DK-27. A grant that
                    // stands ended, or that stands dead by expiry at
                    // the document floor, may carry any incarnation
                    // from 1 whether its credential stands or does
                    // not stand, and no upper bound stands on it,
                    // because a name retired and enrolled again
                    // begins again at 1 beside its ended grants.
                    match credentials_by_name.get(grant.credential.as_str()).copied() {
                        None => {
                            return Err(Error::Corrupt(
                                "a live grant in the state file names a credential that does not stand"
                                    .to_string(),
                            ));
                        }
                        Some(credential) => {
                            if grant.incarnation != credential.incarnation {
                                return Err(Error::Corrupt(
                                    "a live grant in the state file carries an incarnation its credential does not stand at"
                                        .to_string(),
                                ));
                            }
                        }
                    }
                }
            }
            (Some(ended_at), Some(reason)) => {
                check_stored_instant(*ended_at)?;
                if !matches!(reason.as_str(), "revoked" | "cutoff" | "retired") {
                    return Err(Error::Corrupt(
                        "a grant in the state file carries an end reason the format does not name"
                            .to_string(),
                    ));
                }
            }
            _ => {
                return Err(Error::Corrupt(
                    "a grant in the state file carries an ending in only one of its two fields"
                        .to_string(),
                ));
            }
        }
    }
    for (index, entry) in state.audit.iter().enumerate() {
        if entry.seq != index as u64 + 1 {
            return Err(Error::Corrupt(
                "the audit sequence in the state file does not stand gapless from one".to_string(),
            ));
        }
        check_stored_instant(entry.at)?;
    }
    Ok(state)
}

fn check_stored_instant(instant: i64) -> Result<(), Error> {
    if !(INSTANT_MIN..=INSTANT_MAX).contains(&instant) {
        return Err(Error::Corrupt(
            "the state file carries an instant outside the range the format allows".to_string(),
        ));
    }
    Ok(())
}

/// Whether two loaded documents stand equal field by field.
///
/// The adoption proof of DK-23 compares the document it loaded
/// against the document its rendered envelope decrypts to, and the
/// comparison runs over the document fields rather than rendered
/// bytes, because the proof vouches for the document and the
/// envelope is only its carrier. The comparison is the derived
/// equality of the document structures, audit finding DK-A17,
/// so it covers every field the structures carry by
/// construction and cannot drift from them.
fn state_documents_equal(a: &State, b: &State) -> bool {
    a == b
}

/// Request shape validation. Failures here are caller errors, raised
/// before the state is opened and never recorded, as DK-9 states.
fn check_name(what: &str, name: &str) -> Result<(), Error> {
    let valid = !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(Error::Caller(format!(
            "the {what} is not a safe name of one to {NAME_MAX} characters"
        )));
    }
    Ok(())
}

fn check_scope(scope: &Scope) -> Result<(), Error> {
    check_name("resource", &scope.resource)?;
    check_name("action", &scope.action)?;
    Ok(())
}

/// The scope list shape every scope taking act shares, DK-3 as
/// DK-25 and DK-27 cite it: at least one scope, each one checked,
/// and no scope repeated. The act phrase names the act in the two
/// refusal wordings, which stand as each act has always spoken
/// them, and the checks run in the order the acts have always run
/// them, the nonempty refusal first and the repeat count inside
/// the per scope loop. Audit finding DK-A15.
fn check_scopes(act: &str, scopes: &[Scope]) -> Result<(), Error> {
    if scopes.is_empty() {
        return Err(Error::Caller(format!("{act} must name at least one scope")));
    }
    let mut counts: HashMap<(&str, &str), usize> = HashMap::with_capacity(scopes.len());
    for scope in scopes {
        *counts
            .entry((scope.resource.as_str(), scope.action.as_str()))
            .or_insert(0) += 1;
    }
    for scope in scopes {
        check_scope(scope)?;
        if counts
            .get(&(scope.resource.as_str(), scope.action.as_str()))
            .copied()
            .unwrap_or(0)
            > 1
        {
            return Err(Error::Caller(format!("{act} must not repeat a scope")));
        }
    }
    Ok(())
}

fn check_instant(now: i64) -> Result<(), Error> {
    if !(INSTANT_MIN..=INSTANT_MAX).contains(&now) {
        return Err(Error::Caller(
            "the supplied instant stands outside the range the broker keeps".to_string(),
        ));
    }
    Ok(())
}

fn check_value(value: &str) -> Result<(), Error> {
    if value.is_empty() || value.contains('\n') || value.contains('\r') {
        return Err(Error::Caller(
            "the credential value must be one nonempty line of text".to_string(),
        ));
    }
    Ok(())
}

/// The refusal for an envelope standing in the wrong place, DK-22.
fn transplant_refusal() -> Error {
    Error::Refusal(
        "the store is locked because the envelope does not belong to this store".to_string(),
    )
}

/// The refusal when the keychain service cannot be reached, DK-22.
fn keychain_unavailable_refusal() -> Error {
    Error::Refusal("the store is locked because the keychain service is not available".to_string())
}

/// The caller refusal when a route is named beside a store that already stands, DK-20.
fn route_beside_standing_store() -> Error {
    Error::Caller("the custody route stands beside a store that already stands".to_string())
}

/// Fill a slice from the operating system random source, DK-P28.
pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(dest).map_err(|_| Error::Io(std::io::Error::other("the random source refused")))
}

/// Take and validate the passphrase for one act, DK-19.
///
/// The passphrase is a byte string of 1 to 1024 bytes. A caller that
/// cannot supply one, or supplies one outside that standing, is a
/// caller error, and no error here echoes the passphrase or reports
/// its length. Validation runs when the source is consulted, which
/// precedes any derivation, custody write, or publish in every path
/// that consults it.
fn take_passphrase(unlock: &Unlock) -> Result<Zeroizing<Vec<u8>>, Error> {
    let passphrase = unlock.passphrase.passphrase().ok_or_else(|| {
        Error::Caller("the passphrase route needs a passphrase and none was supplied".to_string())
    })?;
    if passphrase.is_empty() || passphrase.len() > 1024 {
        return Err(Error::Caller(
            "the passphrase must stand from 1 to 1024 bytes".to_string(),
        ));
    }
    Ok(passphrase)
}

/// Map a key derivation failure on the open path to its store error class, DK-22.
///
/// Rejected derivation parameters answer as envelope corruption under DK-17,
/// while a runtime derivation failure answers as an operational I/O error.
pub fn unlock_derivation_error(err: DerivationError) -> Error {
    match err {
        DerivationError::InvalidParameters => Error::Corrupt(
            "the envelope header records KDF parameters the derivation refuses".to_string(),
        ),
        DerivationError::DerivationFailed => {
            Error::Io(std::io::Error::other("the key derivation failed"))
        }
    }
}

/// Obtain the key a standing envelope opens under, DK-20 and DK-22.
///
/// The open follows the recorded route only. Custody failures word
/// themselves here, because the refusal wording lives in the store
/// layer where refusals are worded, and the backend diagnostic text,
/// whose vocabulary the broker does not control, is never printed.
fn unlock_key(sealed: &Sealed, unlock: &Unlock) -> Result<StoreKey, Error> {
    match sealed.header.route {
        Route::Keychain => match unlock.custody.load_key(&sealed.header.store) {
            CustodyLoad::Key(key) => Ok(key),
            CustodyLoad::Absent => Err(Error::Refusal(
                "the store is locked because its keychain entry is missing, and the broker holds no other copy and no fallback will be tried".to_string(),
            )),
            CustodyLoad::ServiceFailure(_) => Err(keychain_unavailable_refusal()),
            CustodyLoad::MalformedEntry(_) => Err(Error::Refusal(
                "the store is locked because its keychain entry does not hold a store key"
                    .to_string(),
            )),
        },
        Route::Passphrase => {
            let passphrase = take_passphrase(unlock)?;
            let kdf = sealed
                .header
                .kdf
                .as_ref()
                .ok_or_else(envelope::header_field_set_mismatch)?;
            derive_key_with_params(&passphrase, &kdf.salt, kdf.memory, kdf.time)
                .map_err(unlock_derivation_error)
        }
    }
}

/// Establish custody for a store that has none yet, DK-20 and DK-23.
///
/// Creation and adoption share this act. On the keychain route the
/// key and a fresh store identifier are drawn from the random
/// source and the key is stored under the identifier before
/// anything is published, and the document is stamped with the
/// identifier. On the passphrase route the salt is drawn and the key
/// derived at the pinned parameters of DK-19, and the document
/// stamp stands empty. Either way the returned header is the header
/// every envelope this store writes will carry.
fn establish_custody(
    route: Route,
    unlock: &Unlock,
    state: &mut State,
) -> Result<(Header, StoreKey), Error> {
    match route {
        Route::Keychain => {
            let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
            fill_random(&mut *key_bytes)?;
            let key = StoreKey::from_zeroizing(key_bytes);
            let store_id = random_hex(32)?;
            unlock
                .custody
                .store_key(&store_id, &key)
                .map_err(|_| keychain_unavailable_refusal())?;
            state.store_id = store_id.clone();
            Ok((
                Header {
                    payload: FORMAT.to_string(),
                    route,
                    store: store_id,
                    kdf: None,
                },
                key,
            ))
        }
        Route::Passphrase => {
            let passphrase = take_passphrase(unlock)?;
            let mut salt = [0u8; SALT_LEN];
            fill_random(&mut salt)?;
            let key = derive_key(&passphrase, &salt)
                .map_err(|_| Error::Io(std::io::Error::other("the key derivation failed")))?;
            let store_id = random_hex(32)?;
            state.store_id = String::new();
            Ok((
                Header {
                    payload: FORMAT.to_string(),
                    route,
                    store: store_id,
                    kdf: Some(Kdf {
                        memory: ARGON2_MEMORY_KIB,
                        time: ARGON2_TIME,
                        salt,
                    }),
                },
                key,
            ))
        }
    }
}

struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Render a document and seal it in its envelope under a header
/// and a key.
///
/// Every seal of a document in this crate is this one sequence,
/// the pretty rendering with its trailing newline under the one
/// serialization wording, so the rendering discipline stands in
/// exactly one place.
fn seal_document(state: &State, header: &Header, key: &StoreKey) -> Result<String, Error> {
    let mut count = ByteCount(0);
    serde_json::to_writer_pretty(&mut count, state).map_err(|_| {
        Error::Corrupt("the state could not be written in its own format".to_string())
    })?;
    let mut plain = Zeroizing::new(Vec::with_capacity(count.0 + 1));
    serde_json::to_writer_pretty(&mut *plain, state).map_err(|_| {
        Error::Corrupt("the state could not be written in its own format".to_string())
    })?;
    plain.push(b'\n');
    envelope::seal(header, key, &plain)
}

/// Open a sealed envelope and strictly read the document inside
/// it.
///
/// Every read of a sealed document in this crate is this one
/// sequence, the opening, the UTF-8 conversion under the one
/// wording, and the strict read, so the reading discipline stands
/// in exactly one place.
fn open_document(sealed: &envelope::Sealed, key: &StoreKey) -> Result<State, Error> {
    let plain = Zeroizing::new(envelope::open_sealed(sealed, key)?);
    let plain_text = std::str::from_utf8(&plain).map_err(|_| {
        Error::Corrupt("the state document inside the envelope is not valid UTF-8 text".to_string())
    })?;
    parse_state(plain_text)
}

/// Prove a freshly sealed adoption envelope in memory, DK-23.
///
/// The proof seals the loaded document, decrypts the rendering,
/// strictly reads the result, and compares it against the loaded
/// document field by field. Returning the exact rendered envelope
/// string lets the caller publish the proved bytes directly, so a
/// failed proof leaves the prior store standing untouched and a
/// passing proof writes the exact envelope it verified.
fn prove_adoption(state: &State, header: &Header, key: &StoreKey) -> Result<String, Error> {
    let rendered = seal_document(state, header, key)?;
    let sealed = envelope::parse_envelope(&rendered)?;
    let proven = open_document(&sealed, key)?;
    if !state_documents_equal(state, &proven) {
        return Err(Error::Corrupt(
            "the adopted envelope does not decrypt to the document it was sealed from".to_string(),
        ));
    }
    Ok(rendered)
}

/// How the standing store is sealed, or that no store stands yet.
///
/// A session that finds no state file carries the offered route and
/// establishes custody only if a publish creates the store, so an
/// act that refuses against an empty state creates nothing and
/// needs no route. A session over an envelope carries the header
/// and the key it opened under, so every publish re-seals under the
/// recorded route and no act re-decides it, DK-20 and DK-21.
enum Sealing {
    Uncreated { route: Option<Route> },
    Sealed { header: Header, key: StoreKey },
}

/// One open state under its lock. Opening performs the permission
/// gate of DK-11 and the unlock path of DK-21, being envelope
/// reading and custody and authentication and the strict reading of
/// DK-2, in the order DK-22 names.
struct Session<'a> {
    state_path: PathBuf,
    state: State,
    exists: bool,
    sealing: Sealing,
    unlock: &'a Unlock<'a>,
    _lock: File,
}

fn lock_identity_holds(lock: &File, lock_path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let held = lock.metadata()?;
        match std::fs::metadata(lock_path) {
            Ok(standing) => Ok(held.dev() == standing.dev() && held.ino() == standing.ino()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        // On Windows, acquire_lock opens the lock file without
        // FILE_SHARE_DELETE so the operating system prevents
        // unlinking or renaming while the handle stands open.
        let _ = (lock, lock_path);
        Ok(true)
    }
}

fn acquire_lock(state_path: &Path) -> Result<File, Error> {
    let mut lock_os = state_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    for _ in 0..16 {
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0x00000001 | 0x00000002);
        }
        let lock = options
            .open(&lock_path)
            .map_err(|err| io_refusal(state_path, err))?;
        lock.lock_exclusive()
            .map_err(|err| io_refusal(state_path, err))?;
        if lock_identity_holds(&lock, &lock_path).map_err(|err| io_refusal(state_path, err))? {
            return Ok(lock);
        }
    }
    Err(io_refusal(
        state_path,
        std::io::Error::other("the lock file kept changing while opening the store"),
    ))
}

impl<'a> Session<'a> {
    fn open(state_path: &Path, unlock: &'a Unlock<'a>, now: i64) -> Result<Session<'a>, Error> {
        let lock = acquire_lock(state_path)?;
        match std::fs::metadata(state_path) {
            Ok(metadata) => {
                #[cfg(unix)]
                {
                    let mode = metadata.mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(Error::Permission(format!(
                            "the state file mode {mode:o} grants group or other access, and the broker refuses to operate on it"
                        )));
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = metadata;
                }
                let text = Zeroizing::new(std::fs::read_to_string(state_path).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::InvalidData {
                        Error::Corrupt("the state file is not valid UTF-8 text".to_string())
                    } else {
                        io_refusal(state_path, err)
                    }
                })?);
                if envelope::names_envelope(&text) {
                    let sealed = envelope::parse_envelope(&text)?;
                    if unlock.route.is_some() {
                        return Err(route_beside_standing_store());
                    }
                    let key = unlock_key(&sealed, unlock)?;
                    let state = open_document(&sealed, &key)?;
                    match sealed.header.route {
                        Route::Keychain => {
                            if state.store_id != sealed.header.store {
                                return Err(transplant_refusal());
                            }
                        }
                        Route::Passphrase => {
                            if !state.store_id.is_empty() {
                                return Err(transplant_refusal());
                            }
                        }
                    }
                    Ok(Session {
                        state_path: state_path.to_path_buf(),
                        state,
                        exists: true,
                        sealing: Sealing::Sealed {
                            header: sealed.header,
                            key,
                        },
                        unlock,
                        _lock: lock,
                    })
                } else {
                    let mut state = parse_state(&text)?;
                    let route = unlock.route.ok_or_else(|| {
                        Error::Caller(
                            "the store stands in plaintext and its adoption must name a custody route"
                                .to_string(),
                        )
                    })?;
                    let (header, key) = establish_custody(route, unlock, &mut state)?;
                    state.record(
                        now,
                        "adopt",
                        None,
                        None,
                        None,
                        format!("adopted, {} route", route.name()),
                    );
                    // A handled failure after the key was stored
                    // removes it again, audit finding DK-A2. DK-23
                    // accepts the residue of an adoption that
                    // crashes before publishing; a failure this
                    // code survives with an error in hand is not
                    // that case. The removal is best effort,
                    // because the failure is the error the caller
                    // must see.
                    let proved = match prove_adoption(&state, &header, &key) {
                        Ok(rendered) => rendered,
                        Err(err) => {
                            if route == Route::Keychain {
                                let _ = unlock.custody.delete_key(&header.store);
                            }
                            return Err(err);
                        }
                    };
                    let session = Session {
                        state_path: state_path.to_path_buf(),
                        state,
                        exists: true,
                        sealing: Sealing::Sealed { header, key },
                        unlock,
                        _lock: lock,
                    };
                    if let Err(err) = session.publish_rendered(&proved) {
                        if route == Route::Keychain {
                            let _ = unlock.custody.delete_key(&session.state.store_id);
                        }
                        return Err(err);
                    }
                    Ok(session)
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Session {
                state_path: state_path.to_path_buf(),
                state: State::empty(),
                exists: false,
                sealing: Sealing::Uncreated {
                    route: unlock.route,
                },
                unlock,
                _lock: lock,
            }),
            Err(err) => Err(io_refusal(state_path, err)),
        }
    }

    /// Publish the whole document by atomic rename, DK-1 and DK-21.
    ///
    /// The document is sealed into its envelope under a fresh nonce
    /// on every publish. A session whose store does not stand yet
    /// establishes custody here, at the first publish that creates
    /// the store, because custody is established before the temp
    /// file is written and an act that never publishes creates
    /// nothing.
    fn publish(&mut self) -> Result<(), Error> {
        let mut established_store: Option<String> = None;
        if let Sealing::Uncreated { route } = &self.sealing {
            let route = route.ok_or_else(|| {
                Error::Caller(
                    "a store creating act must name its custody route, keychain or passphrase"
                        .to_string(),
                )
            })?;
            let unlock = self.unlock;
            let (header, key) = establish_custody(route, unlock, &mut self.state)?;
            if route == Route::Keychain {
                established_store = Some(header.store.clone());
            }
            self.sealing = Sealing::Sealed { header, key };
        }
        let result = self.publish_sealed();
        if result.is_err() {
            // A publish that fails after this call established
            // custody on the keychain route removes the key it
            // stored, audit finding DK-A2: the store was never
            // created, so no later act can ever reach the entry,
            // and leaving it would orphan a live unlock key under
            // an identifier nothing references. The removal is
            // best effort, because the publish error is the error
            // the caller must see.
            if let Some(store_id) = &established_store {
                let _ = self.unlock.custody.delete_key(store_id);
            }
        }
        result
    }

    /// Publish a document whose custody already stands by sealing it
    /// and renaming it over the state file.
    fn publish_sealed(&mut self) -> Result<(), Error> {
        let (header, key) = match &self.sealing {
            Sealing::Sealed { header, key } => (header, key),
            Sealing::Uncreated { .. } => {
                return Err(Error::Corrupt(
                    "the store stands unsealed at publish".to_string(),
                ))
            }
        };
        let sealed_text = seal_document(&self.state, header, key)?;
        self.publish_rendered(&sealed_text)
    }

    /// Atomically write an already rendered envelope string to a sibling
    /// temporary file and rename it over the state path.
    fn publish_rendered(&self, sealed_text: &str) -> Result<(), Error> {
        let directory = self
            .state_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let file_name = self
            .state_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut random = [0u8; 8];
        fill_random(&mut random)?;
        let temp_path = directory.join(format!(".{file_name}.tmp-{}", hex(&random)));
        let write = (|| -> Result<(), Error> {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                options.mode(0o600);
            }
            let mut file = options
                .open(&temp_path)
                .map_err(|err| io_refusal(&temp_path, err))?;
            file.write_all(sealed_text.as_bytes())
                .map_err(|err| io_refusal(&temp_path, err))?;
            file.write_all(b"\n")
                .map_err(|err| io_refusal(&temp_path, err))?;
            file.sync_all().map_err(|err| io_refusal(&temp_path, err))?;
            Ok(())
        })();
        if let Err(err) = write {
            let _ = std::fs::remove_file(&temp_path);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&temp_path, &self.state_path) {
            // A failed rename leaves the sealed temporary copy
            // standing beside the store, audit finding DK-A4.
            // The write-error path above already removes it, and
            // this path owes the same cleanup before the error
            // returns, so a failed publish leaves the directory
            // exactly as it stood.
            let _ = std::fs::remove_file(&temp_path);
            return Err(io_refusal(&self.state_path, err));
        }
        if let Ok(dir_file) = File::open(&directory) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }

    /// Record a refusal in the audit trail and publish it, DK-9.
    /// Every refusal against a loaded state goes through here, so
    /// the recording and the publication cannot drift apart between
    /// operations. An act against a state that does not stand
    /// records nothing, because there is no state to record it in.
    fn record_refusal(
        &mut self,
        at: i64,
        kind: &str,
        credential: Option<&str>,
        scope: Option<&Scope>,
        run_id: Option<&str>,
        outcome: String,
    ) -> Result<(), Error> {
        if self.exists {
            self.state
                .record(at, kind, credential, scope, run_id, outcome);
            self.publish()?;
        }
        Ok(())
    }

    fn sealed_route_store(&self) -> Result<(Route, String), Error> {
        match &self.sealing {
            Sealing::Sealed { header, .. } => Ok((header.route, header.store.clone())),
            Sealing::Uncreated { .. } => Err(Error::Corrupt(
                "the store stands unsealed after opening".to_string(),
            )),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const NIBBLES: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(NIBBLES[(byte >> 4) as usize] as char);
        out.push(NIBBLES[(byte & 0x0f) as usize] as char);
    }
    out
}

fn token_hash(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex(&hasher.finalize())
}

fn random_hex(bytes: usize) -> Result<String, Error> {
    let mut buffer = vec![0u8; bytes];
    fill_random(&mut buffer)?;
    Ok(hex(&buffer))
}

/// End every grant of one credential that stands live at the
/// instant, unended and strictly before its expiry, stamping the
/// instant and the reason retired, and return how many grants
/// ended, DK-4 and DK-7. Retire, rotate, and replace share this
/// one shape. Cutoff ends grants by run under its own reason and
/// stands apart. Audit finding DK-A16.
fn end_live_grants(grants: &mut [Grant], name: &str, now: i64) -> usize {
    let mut ended = 0;
    for grant in grants.iter_mut() {
        if grant.credential == name && grant.ended_at.is_none() && now < grant.expires_at {
            grant.ended_at = Some(now);
            grant.end_reason = Some("retired".to_string());
            ended += 1;
        }
    }
    ended
}

/// Enroll a credential with its value and allowed scopes, DK-3.
pub fn enroll(
    state_path: &Path,
    unlock: &Unlock,
    name: &str,
    value: &str,
    scopes: &[Scope],
    now: i64,
) -> Result<(), Error> {
    check_name("credential name", name)?;
    check_value(value)?;
    check_scopes("an enrollment", scopes)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    if session
        .state
        .credentials
        .iter()
        .any(|credential| credential.name == name)
    {
        session.record_refusal(
            now,
            "enroll",
            Some(name),
            None,
            None,
            "refused, name already stands".to_string(),
        )?;
        return Err(Error::Refusal(format!(
            "enroll refused, a credential named {name} already stands"
        )));
    }
    session.state.credentials.push(Credential {
        name: name.to_string(),
        value: value.to_string(),
        scopes: scopes.to_vec(),
        enrolled_at: now,
        incarnation: 1,
    });
    session.state.record(
        now,
        "enroll",
        Some(name),
        None,
        None,
        "enrolled".to_string(),
    );
    session.publish()?;
    Ok(())
}

/// Retire a credential and end every live grant it carries, DK-4.
/// Returns how many grants the act ended.
pub fn retire(state_path: &Path, unlock: &Unlock, name: &str, now: i64) -> Result<usize, Error> {
    check_name("credential name", name)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    if !session
        .state
        .credentials
        .iter()
        .any(|credential| credential.name == name)
    {
        session.record_refusal(
            now,
            "retire",
            Some(name),
            None,
            None,
            "refused, unknown credential".to_string(),
        )?;
        return Err(Error::Refusal(format!(
            "retire refused, no credential named {name} stands"
        )));
    }
    let ended = end_live_grants(&mut session.state.grants, name, now);
    session
        .state
        .credentials
        .retain(|credential| credential.name != name);
    session
        .state
        .record(now, "retire", Some(name), None, None, "retired".to_string());
    session.publish()?;
    Ok(ended)
}

/// Rotate a credential onto a successor in one act, DK-25.
///
/// The act enrolls the successor, ends every grant that stands
/// live against the predecessor with the stamp and the reason of
/// DK-4, and removes the predecessor, under the one lock with one
/// publish, so no state of the store shows either half of the
/// rotation without the other. Returns how many grants the act
/// ended, as retire returns its count. Rotation mints no grant
/// and no token, and authorisation after the act is by grant
/// alone.
pub fn rotate(
    state_path: &Path,
    unlock: &Unlock,
    predecessor: &str,
    successor: &str,
    value: &str,
    scopes: &[Scope],
    now: i64,
) -> Result<usize, Error> {
    check_name("credential name", predecessor)?;
    check_name("credential name", successor)?;
    check_value(value)?;
    check_scopes("a rotation", scopes)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    if !session
        .state
        .credentials
        .iter()
        .any(|credential| credential.name == predecessor)
    {
        session.record_refusal(
            now,
            "rotate",
            Some(predecessor),
            None,
            None,
            "refused, unknown credential".to_string(),
        )?;
        return Err(Error::Refusal(format!(
            "rotate refused, no credential named {predecessor} stands"
        )));
    }
    if session
        .state
        .credentials
        .iter()
        .any(|credential| credential.name == successor)
    {
        session.record_refusal(
            now,
            "rotate",
            Some(predecessor),
            None,
            None,
            "refused, name already stands".to_string(),
        )?;
        return Err(Error::Refusal(format!(
            "rotate refused, a credential named {successor} already stands"
        )));
    }
    let ended = end_live_grants(&mut session.state.grants, predecessor, now);
    session.state.credentials.push(Credential {
        name: successor.to_string(),
        value: value.to_string(),
        scopes: scopes.to_vec(),
        enrolled_at: now,
        incarnation: 1,
    });
    session
        .state
        .credentials
        .retain(|credential| credential.name != predecessor);
    session.state.record(
        now,
        "enroll",
        Some(successor),
        None,
        None,
        format!("enrolled, rotation of {predecessor}"),
    );
    session.state.record(
        now,
        "retire",
        Some(predecessor),
        None,
        None,
        format!("retired, rotation to {successor}"),
    );
    session.publish()?;
    Ok(ended)
}

/// Replace the value standing under a name in one act, DK-27.
///
/// The act ends every grant that stands live against the standing
/// incarnation with the stamp and the reason of DK-4, and rewrites
/// the credential record in place with the new value and the named
/// scopes and the act instant as its enrolled_at and its
/// incarnation standing one higher than it stood, under the one
/// lock with one publish. Returns how many grants the act ended
/// and the incarnation the act stood up. Replacement mints no
/// grant and no token, and authorisation after the act is by grant
/// alone, against the new incarnation.
pub fn replace(
    state_path: &Path,
    unlock: &Unlock,
    name: &str,
    value: &str,
    scopes: &[Scope],
    now: i64,
) -> Result<(usize, u64), Error> {
    check_name("credential name", name)?;
    check_value(value)?;
    check_scopes("a replacement", scopes)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    let position = session
        .state
        .credentials
        .iter()
        .position(|credential| credential.name == name);
    let position = match position {
        Some(position) => position,
        None => {
            session.record_refusal(
                now,
                "replace",
                Some(name),
                None,
                None,
                "refused, unknown credential".to_string(),
            )?;
            return Err(Error::Refusal(format!(
                "replace refused, no credential named {name} stands"
            )));
        }
    };
    let standing = session.state.credentials[position].incarnation;
    let next = match standing.checked_add(1) {
        Some(next) => next,
        None => {
            session.record_refusal(
                now,
                "replace",
                Some(name),
                None,
                None,
                "refused, incarnation exhausted".to_string(),
            )?;
            return Err(Error::Refusal(format!(
                "replace refused, the credential named {name} stands at the last incarnation"
            )));
        }
    };
    let ended = end_live_grants(&mut session.state.grants, name, now);
    let credential = &mut session.state.credentials[position];
    credential.value.zeroize();
    credential.value = value.to_string();
    credential.scopes = scopes.to_vec();
    credential.enrolled_at = now;
    credential.incarnation = next;
    session.state.record(
        now,
        "replace",
        Some(name),
        None,
        None,
        format!("replaced, incarnation {next}"),
    );
    session.publish()?;
    Ok((ended, next))
}

/// Grant one scope of one credential to a caller, DK-5 and DK-6.
pub fn grant(
    state_path: &Path,
    unlock: &Unlock,
    credential_name: &str,
    scope: &Scope,
    ttl: u64,
    run_id: Option<&str>,
    now: i64,
) -> Result<GrantReceipt, Error> {
    check_name("credential name", credential_name)?;
    check_scope(scope)?;
    if let Some(run) = run_id {
        check_name("run id", run)?;
    }
    if !(TTL_MIN..=TTL_MAX).contains(&ttl) {
        return Err(Error::Caller(format!(
            "the time to live must stand from {TTL_MIN} to {TTL_MAX} seconds"
        )));
    }
    check_instant(now)?;
    let expires_at = now.checked_add(ttl as i64).ok_or_else(|| {
        Error::Caller(
            "the grant expiry would pass the largest instant the broker keeps".to_string(),
        )
    })?;
    if expires_at > INSTANT_MAX {
        return Err(Error::Caller(
            "the grant expiry would pass the largest instant the broker keeps".to_string(),
        ));
    }
    let mut session = Session::open(state_path, unlock, now)?;
    let credential = session
        .state
        .credentials
        .iter()
        .find(|credential| credential.name == credential_name);
    let credential = match credential {
        Some(credential) => credential,
        None => {
            session.record_refusal(
                now,
                "grant",
                Some(credential_name),
                Some(scope),
                run_id,
                "refused, unknown credential".to_string(),
            )?;
            return Err(Error::Refusal(format!(
                "grant refused, no credential named {credential_name} stands"
            )));
        }
    };
    if !credential.scopes.contains(scope) {
        session.record_refusal(
            now,
            "grant",
            Some(credential_name),
            Some(scope),
            run_id,
            "refused, scope not enrolled".to_string(),
        )?;
        return Err(Error::Refusal(
            "grant refused, the credential does not carry the requested scope".to_string(),
        ));
    }
    let minted_incarnation = credential.incarnation;
    let token = random_hex(32)?;
    let mut grant_id = random_hex(16)?;
    while session
        .state
        .grants
        .iter()
        .any(|grant| grant.id == grant_id)
    {
        grant_id = random_hex(16)?;
    }
    session.state.grants.push(Grant {
        id: grant_id.clone(),
        credential: credential_name.to_string(),
        resource: scope.resource.clone(),
        action: scope.action.clone(),
        run_id: run_id.map(str::to_string),
        token_hash: token_hash(&token),
        granted_at: now,
        expires_at,
        ended_at: None,
        end_reason: None,
        incarnation: minted_incarnation,
    });
    session.state.record(
        now,
        "grant",
        Some(credential_name),
        Some(scope),
        run_id,
        "granted".to_string(),
    );
    session.publish()?;
    Ok(GrantReceipt {
        grant_id,
        token,
        expires_at,
    })
}

/// Redeem a token for the value it guards, DK-7. On success this
/// returns the credential value and nothing else.
pub fn redeem(
    state_path: &Path,
    unlock: &Unlock,
    token: &str,
    scope: &Scope,
    now: i64,
) -> Result<String, Error> {
    check_scope(scope)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    let hash = token_hash(token);
    let position = session
        .state
        .grants
        .iter()
        .position(|grant| grant.token_hash == hash);
    let position = match position {
        Some(position) => position,
        None => {
            session.record_refusal(
                now,
                "redeem",
                None,
                Some(scope),
                None,
                "refused, unknown token".to_string(),
            )?;
            return Err(Error::Redeem(RedeemRefusal::UnknownToken));
        }
    };
    let grant = &session.state.grants[position];
    let refusal = if grant.ended_at.is_some() {
        Some(RedeemRefusal::Revoked)
    } else if now >= grant.expires_at {
        Some(RedeemRefusal::Expired)
    } else if grant.resource != scope.resource || grant.action != scope.action {
        Some(RedeemRefusal::ScopeMismatch)
    } else {
        None
    };
    let credential_name = session.state.grants[position].credential.clone();
    let run_id = session.state.grants[position].run_id.clone();
    if let Some(reason) = refusal {
        session.record_refusal(
            now,
            "redeem",
            Some(&credential_name),
            Some(scope),
            run_id.as_deref(),
            format!("refused, {}", reason.word()),
        )?;
        return Err(Error::Redeem(reason));
    }
    // The lookup finds the value by the name and the incarnation
    // together, DK-27. It restates the reader invariant of
    // parse_state inside redeem as defence in depth, at no cost,
    // because every redeem opens through parse_state, which
    // refuses a live mismatch at open before this lookup runs, and
    // no act inside a session can create a mismatch between the
    // open and the lookup. The reader is the line.
    let grant_incarnation = session.state.grants[position].incarnation;
    let value = session
        .state
        .credentials
        .iter()
        .find(|credential| {
            credential.name == credential_name && credential.incarnation == grant_incarnation
        })
        .map(|credential| credential.value.clone())
        .ok_or_else(|| {
            Error::Corrupt("a live grant names a credential that does not stand".to_string())
        })?;
    session.state.record(
        now,
        "redeem",
        Some(&credential_name),
        Some(scope),
        run_id.as_deref(),
        "redeemed".to_string(),
    );
    session.publish()?;
    Ok(value)
}

/// End one grant by its id, DK-8.
pub fn revoke(state_path: &Path, unlock: &Unlock, grant_id: &str, now: i64) -> Result<(), Error> {
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    let position = session
        .state
        .grants
        .iter()
        .position(|grant| grant.id == grant_id);
    let position = match position {
        Some(position) => position,
        None => {
            session.record_refusal(
                now,
                "revoke",
                None,
                None,
                None,
                "refused, unknown grant".to_string(),
            )?;
            return Err(Error::Refusal(
                "revoke refused, no grant carries that id".to_string(),
            ));
        }
    };
    let (credential, scope, run_id, end_reason) = {
        let grant = &session.state.grants[position];
        (
            grant.credential.clone(),
            Scope {
                resource: grant.resource.clone(),
                action: grant.action.clone(),
            },
            grant.run_id.clone(),
            grant.end_reason.clone(),
        )
    };
    if let Some(reason) = end_reason {
        session.record_refusal(
            now,
            "revoke",
            Some(&credential),
            Some(&scope),
            run_id.as_deref(),
            "refused, grant already ended".to_string(),
        )?;
        return Err(Error::Refusal(format!(
            "revoke refused, the grant already ended by {reason}"
        )));
    }
    session.state.grants[position].ended_at = Some(now);
    session.state.grants[position].end_reason = Some("revoked".to_string());
    session.state.record(
        now,
        "revoke",
        Some(&credential),
        Some(&scope),
        run_id.as_deref(),
        "revoked".to_string(),
    );
    session.publish()?;
    Ok(())
}

/// End every live grant carrying one run id, DK-8. Returns how many
/// grants the act ended.
pub fn cutoff(state_path: &Path, unlock: &Unlock, run_id: &str, now: i64) -> Result<usize, Error> {
    check_name("run id", run_id)?;
    check_instant(now)?;
    let mut session = Session::open(state_path, unlock, now)?;
    if !session
        .state
        .grants
        .iter()
        .any(|grant| grant.run_id.as_deref() == Some(run_id))
    {
        session.record_refusal(
            now,
            "cutoff",
            None,
            None,
            Some(run_id),
            "refused, unknown run".to_string(),
        )?;
        return Err(Error::Refusal(
            "cutoff refused, no grant carries that run id".to_string(),
        ));
    }
    let mut ended = 0;
    for grant in session.state.grants.iter_mut() {
        if grant.run_id.as_deref() == Some(run_id)
            && grant.ended_at.is_none()
            && now < grant.expires_at
        {
            grant.ended_at = Some(now);
            grant.end_reason = Some("cutoff".to_string());
            ended += 1;
        }
    }
    session.state.record(
        now,
        "cutoff",
        None,
        None,
        Some(run_id),
        format!("cut off, {ended} ended"),
    );
    session.publish()?;
    Ok(ended)
}

/// Read the audit trail in sequence order, DK-9.
///
/// The instant stands in the signature because an audit that meets
/// a plaintext store adopts it under DK-23, and the adoption entry
/// names the instant of the act that adopted.
pub fn audit(state_path: &Path, unlock: &Unlock, now: i64) -> Result<Vec<AuditEntry>, Error> {
    check_instant(now)?;
    let session = Session::open(state_path, unlock, now)?;
    Ok(session.state.audit.clone())
}

/// Read the non-secret standing summary of a store, DK-28.
///
/// A missing store refuses without creating a state file, a standing
/// plaintext store is adopted when a custody route is supplied, and
/// an already sealed store is left byte for byte untouched on disk.
pub fn status(state_path: &Path, unlock: &Unlock, now: i64) -> Result<StoreStatus, Error> {
    check_instant(now)?;
    let session = Session::open(state_path, unlock, now)?;
    if !session.exists {
        return Err(Error::Refusal(
            "status refused, no store stands at that path".to_string(),
        ));
    }
    let (route, store) = session.sealed_route_store()?;
    let credentials = session
        .state
        .credentials
        .iter()
        .map(|credential| CredentialSummary {
            name: credential.name.clone(),
            scopes: credential.scopes.clone(),
            enrolled_at: credential.enrolled_at,
            incarnation: credential.incarnation,
        })
        .collect();
    let grants = session
        .state
        .grants
        .iter()
        .map(|grant| {
            let grant_status = if grant.ended_at.is_some() {
                GrantStatus::Revoked
            } else if now >= grant.expires_at {
                GrantStatus::Expired
            } else {
                GrantStatus::Live
            };
            GrantSummary {
                id: grant.id.clone(),
                credential: grant.credential.clone(),
                resource: grant.resource.clone(),
                action: grant.action.clone(),
                run_id: grant.run_id.clone(),
                granted_at: grant.granted_at,
                expires_at: grant.expires_at,
                ended_at: grant.ended_at,
                end_reason: grant.end_reason.clone(),
                incarnation: grant.incarnation,
                status: grant_status,
            }
        })
        .collect();
    Ok(StoreStatus {
        route,
        store,
        credentials,
        grants,
        audit_entries: session.state.audit.len(),
    })
}

/// Rekey a standing sealed store onto a fresh key or custody route, DK-28.
///
/// The act opens the sealed store under its current custody, establishes
/// fresh target custody, appends one rekey audit entry, proves the new
/// envelope in memory, and publishes atomically by rename, cleaning up
/// any newly stored keychain entry on failure and removing the prior
/// keychain entry on a best-effort basis after rename when leaving a
/// keychain store. Returns the route the store previously stood on.
pub fn rekey(
    state_path: &Path,
    current: &Unlock,
    to_route: Route,
    target_passphrase: &dyn PassphraseSource,
    now: i64,
) -> Result<Route, Error> {
    check_instant(now)?;
    if current.route.is_some() {
        return Err(route_beside_standing_store());
    }
    let mut session = Session::open(state_path, current, now)?;
    if !session.exists {
        return Err(Error::Refusal(
            "rekey refused, no store stands at that path".to_string(),
        ));
    }
    let state_is_symlink = std::fs::symlink_metadata(state_path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    let (old_route, old_store_id) = session.sealed_route_store()?;
    let target_unlock = Unlock {
        route: Some(to_route),
        custody: current.custody,
        passphrase: target_passphrase,
    };
    let (new_header, new_key) = establish_custody(to_route, &target_unlock, &mut session.state)?;
    session.state.record(
        now,
        "rekey",
        None,
        None,
        None,
        format!("rekeyed, {} to {}", old_route.name(), to_route.name()),
    );
    let proved = match prove_adoption(&session.state, &new_header, &new_key) {
        Ok(rendered) => rendered,
        Err(err) => {
            if to_route == Route::Keychain {
                let _ = current.custody.delete_key(&new_header.store);
            }
            return Err(err);
        }
    };
    session.sealing = Sealing::Sealed {
        header: new_header.clone(),
        key: new_key,
    };
    if let Err(err) = session.publish_rendered(&proved) {
        if to_route == Route::Keychain {
            let _ = current.custody.delete_key(&new_header.store);
        }
        return Err(err);
    }
    if old_route == Route::Keychain && !state_is_symlink {
        let _ = current.custody.delete_key(&old_store_id);
    }
    Ok(old_route)
}
