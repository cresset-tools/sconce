//! The mirror worker: turn a git source into catalog rows + CAS blobs.
//!
//! For each tag in the source repository it: derives a Composer version from the
//! tag, reads `composer.json` (for the package name + metadata), archives the
//! tree deterministically, stores the archive in the content-addressed store,
//! and upserts the blob, package, and version into the catalog. Tags without a
//! recognizable version or a `composer.json` are skipped and reported, not
//! failed on.
//!
//! Everything is idempotent: re-mirroring the same source re-derives the same
//! blob ids (so the CAS dedupes) and upserts the same catalog rows.

#![forbid(unsafe_code)]

mod subscription;
mod version;

pub use subscription::Subscription;

use std::collections::HashSet;
use std::path::Path;

use composer_auth::AuthCredentials;
use composer_wire::{PackageDocument, RootManifest};
use sconce_cas::BlobStore;
use sconce_catalog::secret::SecretKey;
use sconce_catalog::{Catalog, Visibility};
use uuid::Uuid;

pub use version::{ParsedVersion, normalize_tag};

/// Errors mirroring a source.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading git source")]
    Git(#[from] sconce_git::Error),
    #[error("content store i/o")]
    Cas(#[from] std::io::Error),
    #[error("catalog")]
    Catalog(Box<dyn std::error::Error + Send + Sync>),
    #[error("composer.json at {tag} is not valid JSON")]
    BadComposerJson { tag: String },
    #[error("composer.json at {tag} has no \"name\"")]
    NoName { tag: String },
    #[error("no such upstream")]
    UnknownUpstream,
    #[error("decrypting upstream credential")]
    Secret(#[from] sconce_catalog::secret::SecretError),
    #[error("git clone failed: {0}")]
    Clone(String),
    /// A transport-level HTTP failure (connect / DNS / timeout / read) — no
    /// status was received, so it's treated as transient.
    #[error("http error: {0}")]
    Http(String),
    /// A definite HTTP response status. Distinguished from [`Error::Http`] so the
    /// worker can tell a *permanent* `404`/`403` (the source is gone / access is
    /// refused) from a transient `5xx`/`429`.
    #[error("http {code} from {url}")]
    HttpStatus { code: u16, url: String },
    #[error("upstream metadata for {package} is malformed")]
    BadMetadata { package: String },
    #[error("dist sha1 mismatch for {package} {version} (corrupt download or tampered upstream)")]
    ShasumMismatch { package: String, version: String },
    #[error("invalid package-match regex: {0}")]
    BadPattern(String),
    #[error(
        "a composer upstream requires a non-empty package filter (refusing to mirror the entire registry)"
    )]
    FilterRequired,
}

impl Error {
    /// Whether this failure is **terminal** — retrying the same job will fail the
    /// same way, so the worker should stop (and the package can be flagged
    /// *broken*) rather than back off. Non-terminal failures (transport errors,
    /// our own DB/disk, transient corruption) should retry with backoff.
    ///
    /// **Ambiguity routes to non-terminal**: we never want a maybe-temporary
    /// failure to wrongly flag a package broken (the same rule the dependency
    /// classifier uses — a probe failure is not a fact).
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        match self {
            // Deterministically bad upstream content — re-fetching is identical.
            Error::BadComposerJson { .. } | Error::NoName { .. } | Error::BadMetadata { .. }
            // The upstream is gone, or its config can never succeed as-is.
            | Error::UnknownUpstream
            | Error::Secret(_)
            | Error::BadPattern(_)
            | Error::FilterRequired => true,
            // A definite status: gone / forbidden are terminal; 5xx/429 retry.
            Error::HttpStatus { code, .. } => matches!(code, 401 | 403 | 404 | 410),
            // git clone: classify from its (credential-redacted) stderr.
            Error::Clone(stderr) => clone_error_reason(stderr).is_some(),
            // Our infra, transport errors, transient corruption → retry.
            Error::Git(_)
            | Error::Cas(_)
            | Error::Catalog(_)
            | Error::Http(_)
            | Error::ShasumMismatch { .. } => false,
        }
    }

    /// A stable reason code for a *terminal* failure (drives the package's
    /// `broken_reason`): `bad_content` | `auth_failed` | `source_gone` |
    /// `credential_error` | `config_error`. `None` for non-terminal failures.
    #[must_use]
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Error::BadComposerJson { .. } | Error::NoName { .. } | Error::BadMetadata { .. } => {
                Some("bad_content")
            }
            Error::HttpStatus {
                code: 401 | 403, ..
            } => Some("auth_failed"),
            Error::UnknownUpstream
            | Error::HttpStatus {
                code: 404 | 410, ..
            } => Some("source_gone"),
            Error::Secret(_) => Some("credential_error"),
            Error::BadPattern(_) | Error::FilterRequired => Some("config_error"),
            Error::Clone(stderr) => clone_error_reason(stderr),
            _ => None,
        }
    }
}

/// Classify a `git clone` failure from its stderr. Returns the terminal reason
/// (`auth_failed` / `source_gone`) or `None` when the message looks transient
/// (host unresolved, connection refused/timed out, TLS) — those retry.
fn clone_error_reason(stderr: &str) -> Option<&'static str> {
    /// Access permanently refused — wrong/expired/missing credential.
    const AUTH: &[&str] = &[
        "authentication failed",
        "could not read username",
        "could not read password",
        "invalid username or password",
        "permission denied",
        "access denied",
        "401 unauthorized",
        "403 forbidden",
        "error: 401",
        "error: 403",
    ];
    /// The repository / ref is gone.
    const GONE: &[&str] = &[
        "not found",
        "does not exist",
        "could not be found",
        "error: 404",
    ];
    let s = stderr.to_ascii_lowercase();
    if AUTH.iter().any(|m| s.contains(m)) {
        Some("auth_failed")
    } else if GONE.iter().any(|m| s.contains(m)) {
        Some("source_gone")
    } else {
        None
    }
}

/// A version that was mirrored.
#[derive(Debug, Clone)]
pub struct Mirrored {
    pub tag: String,
    pub package: String,
    pub normalized: String,
    pub stability: String,
}

/// Outcome of mirroring a source.
#[derive(Debug, Default)]
pub struct Report {
    pub mirrored: Vec<Mirrored>,
    /// `(tag, reason)` for tags that were skipped.
    pub skipped: Vec<(String, String)>,
    /// Versions already stored and unchanged upstream (not downloaded again).
    pub unchanged: usize,
    /// `("vendor/name version", reason)` for versions the upstream now serves
    /// differently from what is stored. The stored version is kept: once a
    /// version is mirrored its bytes never change.
    pub conflicts: Vec<(String, String)>,
}

/// Mirror every tagged version of the git repository at `repo_path` into the
/// catalog **repository** `repo_id` + `store`. `git_url` is recorded as the
/// package source. Packages are marked private and bound to no upstream — this
/// is the local-checkout path; use [`mirror_upstream`] to mirror a registered
/// upstream by URL.
pub async fn mirror_git_source(
    repo_id: uuid::Uuid,
    repo_path: &Path,
    git_url: &str,
    store: &(impl BlobStore + Sync),
    catalog: &Catalog,
) -> Result<Report, Error> {
    mirror_checkout(
        repo_id,
        repo_path,
        git_url,
        Visibility::Private,
        None,
        &Subscription::compile(&[])?,
        &[],
        store,
        catalog,
    )
    .await
}

/// Sync a registered upstream — **the worker's entry point**. Dispatches on
/// kind: a `git` upstream is cloned and its tags mirrored (its require-list, if
/// any, applies a per-package version floor); a `composer` upstream mirrors the
/// packages its require-list selects (it must be non-empty — an unscoped registry
/// sync is refused). `key` is needed only for a credentialed (private) upstream.
pub async fn mirror_upstream(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    upstream_id: Uuid,
    key: Option<&SecretKey>,
) -> Result<Report, Error> {
    let up = catalog
        .get_upstream(upstream_id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?
        .ok_or(Error::UnknownUpstream)?;
    let sub = Subscription::compile(&up.requires)?;
    match up.kind.as_str() {
        "git" => mirror_git_clone(catalog, store, &up, key, &sub).await,
        "composer" => {
            let auth = RegistryAuth::for_upstream(&up, key)?;
            mirror_composer_registry(catalog, store, &up, &sub, &auth).await
        }
        other => Err(Error::Http(format!("unknown upstream kind: {other}"))),
    }
}

/// Clone a git upstream (with its decrypted credential, if any) and mirror its
/// tags, binding packages to the upstream and tagging them with its visibility.
async fn mirror_git_clone(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    up: &sconce_catalog::UpstreamRow,
    key: Option<&SecretKey>,
    sub: &Subscription,
) -> Result<Report, Error> {
    let (credential, credential_type) = git_credential(up, key)?;
    let checkout =
        blocking(|| TempCheckout::clone_repo(&up.base, credential.as_deref(), credential_type))?;
    let report = mirror_checkout(
        up.repo_id,
        checkout.path(),
        &up.base,
        up.visibility,
        Some(up.id),
        sub,
        &up.source_paths,
        store,
        catalog,
    )
    .await?;
    // Remember the tag set just mirrored, read from the clone itself so a tag
    // pushed after the clone still counts as a change at the next check.
    let digest = tags_digest(&checkout.path().to_string_lossy(), &[])?;
    catalog
        .set_upstream_synced_refs(up.id, &digest)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    Ok(report)
}

/// The upstream's decrypted credential, if it has one.
fn decrypt_credential(
    up: &sconce_catalog::UpstreamRow,
    key: Option<&SecretKey>,
) -> Result<Option<String>, Error> {
    let Some(ct) = up.credential.as_deref() else {
        return Ok(None);
    };
    let plain = key
        .ok_or(sconce_catalog::secret::SecretError::NoKey)?
        .decrypt(ct)?;
    Ok(Some(String::from_utf8_lossy(&plain).into_owned()))
}

/// The credential git uses for an upstream, with its type: the upstream's own,
/// else the operator's GitHub token (`SCONCE_GITHUB_TOKEN`) for an https
/// github.com upstream, so public repos count against the token's rate limit
/// instead of the server's address.
fn git_credential<'a>(
    up: &'a sconce_catalog::UpstreamRow,
    key: Option<&SecretKey>,
) -> Result<(Option<String>, &'a str), Error> {
    if let Some(own) = decrypt_credential(up, key)? {
        return Ok((Some(own), &up.credential_type));
    }
    Ok(match github_token() {
        Some(token) if is_github_git_url(&up.base) => (Some(token.to_owned()), "github"),
        _ => (None, &up.credential_type),
    })
}

/// The operator's GitHub token from `SCONCE_GITHUB_TOKEN`, if set. Read once.
fn github_token() -> Option<&'static str> {
    static TOKEN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    TOKEN
        .get_or_init(|| {
            std::env::var("SCONCE_GITHUB_TOKEN")
                .ok()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
        })
        .as_deref()
}

/// The host of an http(s) URL, lowercased, without userinfo or port.
fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?;
    Some(host.to_ascii_lowercase())
}

/// An https URL of a repository on github.com.
fn is_github_git_url(url: &str) -> bool {
    url.starts_with("https://") && url_host(url).as_deref() == Some("github.com")
}

/// The `Authorization` header for a download from `url`: only the GitHub API
/// (where Packagist's zipball dists live) gets the token. The API answers with
/// a redirect to codeload.github.com, and ureq drops the header on redirects,
/// so the token is sent to api.github.com alone.
fn github_api_auth(url: &str, token: Option<&str>) -> Option<String> {
    let token = token?;
    (url.starts_with("https://") && url_host(url).as_deref() == Some("api.github.com"))
        .then(|| format!("Bearer {token}"))
}

/// A GET for `url`, carrying the upstream's credential when `url` is on the
/// upstream's own origin, else the GitHub token when it is on the GitHub API.
fn http_request(url: &str, auth: &RegistryAuth) -> ureq::Request {
    let req = http_agent().get(url);
    if let Some((name, value)) = auth.header_for(url) {
        return req.set(name, &value);
    }
    match github_api_auth(url, github_token()) {
        Some(value) => req.set("Authorization", &value),
        None => req,
    }
}

/// The agent every upstream request goes through. ureq's default agent has no
/// timeouts, so an upstream that accepted a connection and then stopped
/// answering held its request, and the mirror job, forever.
fn http_agent() -> &'static ureq::Agent {
    use std::sync::OnceLock;
    use std::time::Duration;
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            // Per socket read/write, not for the whole body: a large dist
            // that keeps streaming is fine.
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(60))
            .build()
    })
}

/// Run blocking work (the ureq requests below) from async code without
/// stalling the runtime. The mirror functions are async but make blocking
/// HTTP calls; on a tokio worker thread such a call parks the whole thread,
/// and with two of them on a 2-CPU host, two slow requests left the server
/// answering nothing. Worse, a request to an upstream served by this same
/// sconce (a repository on the same host) could wait on a worker it was
/// itself occupying. `block_in_place` hands the thread's other tasks to a
/// fresh worker first. On a current-thread runtime (tests, one-shot CLI
/// commands) there is no other worker to hand them to, so the call just runs.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// The `scheme://host[:port]` of an http(s) URL, lowercased, without userinfo.
fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    Some(format!("{scheme}://{}", host_port.to_ascii_lowercase()))
}

/// How requests to a composer upstream authenticate: a credential sent only
/// to the upstream's own origin (scheme, host and port), so a dist hosted
/// elsewhere never sees it. ureq drops it on redirects.
#[derive(Debug, Default, Clone)]
struct RegistryAuth {
    origin: Option<String>,
    credentials: Option<AuthCredentials>,
}

impl RegistryAuth {
    /// From the upstream's stored credential, per its `credential_type`, as
    /// Composer sends it: `bearer` as `Authorization: Bearer`, `github` as
    /// `Authorization: token`, `gitlab` in a `PRIVATE-TOKEN` header, and
    /// `basic`, the default, as HTTP basic auth (`user:password`, e.g.
    /// Private Packagist's `token:<key>`).
    fn for_upstream(
        up: &sconce_catalog::UpstreamRow,
        key: Option<&SecretKey>,
    ) -> Result<Self, Error> {
        let Some(secret) = decrypt_credential(up, key)? else {
            return Ok(Self::default());
        };
        Ok(Self::new(&up.base, &up.credential_type, &secret))
    }

    fn new(base: &str, credential_type: &str, secret: &str) -> Self {
        let token = secret.to_owned();
        let credentials = match credential_type {
            "bearer" => AuthCredentials::Bearer { token },
            "github" => AuthCredentials::GitHubToken { token },
            "gitlab" => AuthCredentials::GitLabToken { token },
            _ => AuthCredentials::basic_from_userinfo(secret),
        };
        Self {
            origin: url_origin(base),
            credentials: Some(credentials),
        }
    }

    /// The header (name, value) for a request to `url`, if it goes to the
    /// upstream's origin.
    fn header_for(&self, url: &str) -> Option<(&'static str, String)> {
        let origin = self.origin.as_deref()?;
        if url_origin(url).as_deref() != Some(origin) {
            return None;
        }
        let credentials = self.credentials.as_ref()?;
        Some((credentials.header_name(), credentials.header_value()))
    }
}

/// Resolve a URL a registry gives (absolute, host-relative `/…`, or relative
/// to the repository) against the upstream's `base`.
fn resolve_registry_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_owned();
    }
    match (path.strip_prefix('/'), url_origin(base)) {
        (Some(_), Some(origin)) => format!("{origin}{path}"),
        _ => format!("{}/{path}", base.trim_end_matches('/')),
    }
}

/// Whether a git upstream's tags differ from the set its last mirror saw —
/// one `git ls-remote`, no clone. An upstream never mirrored has changed.
pub fn git_upstream_changed(
    up: &sconce_catalog::UpstreamRow,
    synced_refs: Option<&str>,
    key: Option<&SecretKey>,
) -> Result<bool, Error> {
    let (credential, credential_type) = git_credential(up, key)?;
    let (url, pre_args) = build_clone_invocation(&up.base, credential.as_deref(), credential_type);
    let digest = tags_digest(&url, &pre_args).map_err(|e| match (e, credential.as_deref()) {
        (Error::Clone(msg), Some(cred)) => Error::Clone(msg.replace(cred, "***")),
        (e, _) => e,
    })?;
    Ok(synced_refs != Some(digest.as_str()))
}

/// A digest of a repository's tags: each tag name with the commit it points
/// at (annotated tags peeled), sorted. Equal digests mean the same versions.
/// `target` is a URL or a local path; `pre_args` go before the subcommand.
fn tags_digest(target: &str, pre_args: &[String]) -> Result<String, Error> {
    let out = git_command()
        .args(pre_args)
        .args(["ls-remote", "--tags", target])
        .output()
        .map_err(|e| Error::Clone(format!("spawning git: {e}")))?;
    if !out.status.success() {
        return Err(Error::Clone(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    Ok(digest_ls_remote(&String::from_utf8_lossy(&out.stdout)))
}

/// Digest `git ls-remote --tags` output (see [`tags_digest`]).
fn digest_ls_remote(output: &str) -> String {
    use sha1::{Digest, Sha1};
    use std::fmt::Write as _;
    let mut tags = std::collections::BTreeMap::new();
    for line in output.lines() {
        let Some((oid, name)) = line.split_once('\t') else {
            continue;
        };
        let Some(name) = name.strip_prefix("refs/tags/") else {
            continue;
        };
        match name.strip_suffix("^{}") {
            // The peeled commit of an annotated tag wins over the tag object.
            Some(tag) => {
                tags.insert(tag.to_owned(), oid.to_owned());
            }
            None => {
                tags.entry(name.to_owned())
                    .or_insert_with(|| oid.to_owned());
            }
        }
    }
    let mut hasher = Sha1::new();
    for (name, oid) in &tags {
        hasher.update(format!("{name} {oid}\n"));
    }
    hasher
        .finalize()
        .iter()
        .fold(String::with_capacity(40), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `git` that never waits on a person or a dead connection: no credential
/// prompt (a missing or wrong credential fails at once), no interactive ssh,
/// and a transfer that stalls for 30 seconds is aborted.
fn git_command() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0").args([
        "-c",
        "http.lowSpeedLimit=1000",
        "-c",
        "http.lowSpeedTime=30",
    ]);
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        cmd.env(
            "GIT_SSH_COMMAND",
            "ssh -o BatchMode=yes -o ConnectTimeout=20",
        );
    }
    cmd
}

/// Largest dist we'll download from a Composer upstream (guards against a
/// hostile/oversized `dist.url`).
const MAX_DIST_BYTES: u64 = 256 * 1024 * 1024;

/// Mirror a single package from a registered **composer** upstream: read its p2
/// metadata, download each version's dist **verbatim** (preserving the upstream
/// `dist.shasum` — re-archiving would change the sha1 and break Composer's
/// integrity check), store it in the CAS, and upsert the catalog. Packages take
/// the upstream's visibility and are bound to it.
pub async fn mirror_composer_package(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    upstream_id: Uuid,
    package: &str,
    key: Option<&SecretKey>,
) -> Result<Report, Error> {
    let up = load_composer_upstream(catalog, upstream_id).await?;
    let auth = RegistryAuth::for_upstream(&up, key)?;
    // An explicit single-package sync still honors a floor if the upstream's
    // require-list opts this package in; a package matched by no entry mirrors
    // every version (the operator asked for it by name).
    let sub = Subscription::compile(&up.requires)?;
    mirror_one_composer_package(catalog, store, &up, package, &sub, &auth).await
}

/// Mirror **every** package a composer upstream's require-list selects from its
/// `available-packages`. A per-package failure is recorded in `skipped` rather
/// than aborting the run. (Pattern-only registries — `available-package-patterns`
/// with no concrete `available-packages` — can't be enumerated and yield nothing.)
pub async fn mirror_composer_upstream(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    upstream_id: Uuid,
    key: Option<&SecretKey>,
) -> Result<Report, Error> {
    let up = load_composer_upstream(catalog, upstream_id).await?;
    let auth = RegistryAuth::for_upstream(&up, key)?;
    let sub = Subscription::compile(&up.requires)?;
    mirror_composer_registry(catalog, store, &up, &sub, &auth).await
}

/// Registry-mirror core (shared by the CLI and the worker's `mirror_upstream`):
/// enumerate `available-packages`, filter by `filter`, mirror each match.
async fn mirror_composer_registry(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    up: &sconce_catalog::UpstreamRow,
    sub: &Subscription,
    auth: &RegistryAuth,
) -> Result<Report, Error> {
    if up.kind != "composer" {
        return Err(Error::Http("expected a 'composer' upstream".to_owned()));
    }
    // A subscription is mandatory — an empty require-list would mirror the whole
    // registry (catastrophic for e.g. Packagist). Require at least one entry (an
    // explicit `all` entry is how an operator opts into a require-all).
    if sub.is_empty() {
        return Err(Error::FilterRequired);
    }

    let base = up.base.trim_end_matches('/');
    let body = blocking(|| http_get_string(&format!("{base}/packages.json"), auth))?;
    let root = RootManifest::parse(body.as_bytes()).map_err(|_| Error::BadMetadata {
        package: "packages.json".to_owned(),
    })?;
    // What this upstream already mirrors. A listing keeps these too, so that
    // one that has vanished from the registry can be told apart from one the
    // subscription no longer selects. (Pattern-only registries publish
    // `available-package-patterns` and no listing at all.)
    let existing: HashSet<String> = catalog
        .upstream_package_names(up.id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?
        .into_iter()
        .collect();
    let available = match root.available_packages {
        Some(names) => Some(Listing {
            names: names.into_iter().collect(),
            covers: Coverage::All,
        }),
        // Packagist and Private Packagist list their packages at `list` instead.
        None => blocking(|| list_package_names(base, &body, sub, &existing, auth))?,
    };
    // Exact names a listing doesn't speak for are requested as they are; one the
    // registry lacks fails on its own p2 request.
    let mut names: Vec<String> = sub
        .exact_names()
        .into_iter()
        .filter(|n| available.as_ref().is_none_or(|l| !l.covers(n)))
        .collect();
    if let Some(listing) = &available {
        names.extend(
            listing
                .names
                .iter()
                .filter(|n| sub.matches_name(n))
                .cloned(),
        );
    }
    names.sort_unstable();
    names.dedup();

    // Archived packages are frozen — never re-mirror them (that would un-freeze
    // version discovery).
    let archived: std::collections::HashSet<String> = catalog
        .list_packages(up.repo_id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?
        .into_iter()
        .filter(|p| p.archived)
        .map(|p| p.name)
        .collect();

    let mut report = Report::default();
    for name in names {
        if archived.contains(&name) {
            report.skipped.push((name, "archived".to_owned()));
            continue;
        }
        match mirror_one_composer_package(catalog, store, up, &name, sub, auth).await {
            Ok(r) => {
                report.mirrored.extend(r.mirrored);
                report.skipped.extend(r.skipped);
                report.unchanged += r.unchanged;
                report.conflicts.extend(r.conflicts);
            }
            // Don't let one bad package abort a large registry mirror. (A terminal
            // failure already flagged that package broken inside the call.)
            Err(e) => report.skipped.push((name, e.to_string())),
        }
    }

    // Reconcile removals: a package we already mirror from this upstream that has
    // vanished from a listing that covers it was yanked upstream → flag it
    // broken (source_gone). Only where the registry actually enumerated (never
    // for pattern-only registries, where absence ≠ removal).
    if let Some(available) = &available {
        for existing in existing {
            if available.covers(&existing)
                && !available.names.contains(&existing)
                && catalog
                    .mark_package_broken(up.repo_id, &existing, "source_gone")
                    .await
                    .map_err(|e| Error::Catalog(Box::new(e)))?
            {
                report
                    .skipped
                    .push((existing, "removed upstream".to_owned()));
            }
        }
    }
    Ok(report)
}

/// Load an upstream and assert it is a `composer` one.
async fn load_composer_upstream(
    catalog: &Catalog,
    upstream_id: Uuid,
) -> Result<sconce_catalog::UpstreamRow, Error> {
    let up = catalog
        .get_upstream(upstream_id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?
        .ok_or(Error::UnknownUpstream)?;
    if up.kind != "composer" {
        return Err(Error::Http("expected a 'composer' upstream".to_owned()));
    }
    Ok(up)
}

/// Mirror one package and **record its lifecycle**: on success clear any broken
/// flag and stamp `last_success_at`; on a *terminal* failure flag the (existing)
/// package broken with the classified reason. Non-terminal failures leave the
/// flag untouched (the worker will back off and retry). Lifecycle bookkeeping is
/// best-effort — it never overrides the real mirror outcome.
async fn mirror_one_composer_package(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    up: &sconce_catalog::UpstreamRow,
    package: &str,
    sub: &Subscription,
    auth: &RegistryAuth,
) -> Result<Report, Error> {
    let result = mirror_one_composer_package_inner(catalog, store, up, package, sub, auth).await;
    match &result {
        Ok(_) => {
            let _ = catalog.mark_package_synced(up.repo_id, package).await;
        }
        // `reason()` is Some exactly for terminal failures.
        Err(e) => {
            if let Some(reason) = e.reason() {
                let _ = catalog
                    .mark_package_broken(up.repo_id, package, reason)
                    .await;
            }
        }
    }
    result
}

#[allow(clippy::too_many_lines)]
async fn mirror_one_composer_package_inner(
    catalog: &Catalog,
    store: &(impl BlobStore + Sync),
    up: &sconce_catalog::UpstreamRow,
    package: &str,
    sub: &Subscription,
    auth: &RegistryAuth,
) -> Result<Report, Error> {
    // p2 metadata: {base}/p2/{vendor}/{name}.json (the standard metadata-url).
    let base = up.base.trim_end_matches('/');
    let meta_url = format!("{base}/p2/{package}.json");
    // Ask only for what changed since the last complete sync of this package:
    // an unchanged document is a 304, and there is nothing to do.
    let previous = catalog
        .upstream_validator(up.id, &meta_url)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    let Some((body, validator)) =
        blocking(|| http_get_if_changed(&meta_url, previous.as_ref(), auth))?
    else {
        return Ok(Report::default());
    };
    // Parse + apply composer/2.0 minified-expansion. Packagist and many mirrors
    // serve minified p2 documents; the previous hand-rolled parse read the raw
    // sparse-diff entries verbatim and mis-read every entry after the first.
    // composer-wire expands them into full version objects first.
    let versions: Vec<serde_json::Value> = PackageDocument::parse(body.as_bytes())
        .map_err(|_| Error::BadMetadata {
            package: package.to_owned(),
        })?
        .expand()
        .remove(package)
        .ok_or_else(|| Error::BadMetadata {
            package: package.to_owned(),
        })?
        .into_iter()
        .map(serde_json::Value::Object)
        .collect();

    // Mirrored versions are immutable: compare against what is stored first, so
    // an unchanged version costs no download and a changed one is reported
    // instead of replacing bytes Composer clients have locked.
    let stored = catalog
        .stored_dists(up.repo_id, package)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    let conflicted = catalog
        .conflicted_versions(up.repo_id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;

    let mut report = Report::default();
    for obj in &versions {
        let version = obj.get("version").and_then(serde_json::Value::as_str);
        let normalized = obj
            .get("version_normalized")
            .and_then(serde_json::Value::as_str);
        let dist = obj.get("dist");
        let dist_url = dist
            .and_then(|d| d.get("url"))
            .and_then(serde_json::Value::as_str);
        // Packagist (and any registry serving VCS zipballs) publishes
        // `"shasum": ""` — the zip is generated on demand, so there is no checksum
        // to verify against. Treat empty the same as absent.
        let shasum = dist
            .and_then(|d| d.get("shasum"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty());
        let reference = dist
            .and_then(|d| d.get("reference"))
            .and_then(serde_json::Value::as_str)
            .filter(|r| !r.is_empty());
        let (Some(version), Some(normalized), Some(dist_url)) = (version, normalized, dist_url)
        else {
            // No dist (e.g. some metapackages) → nothing to store.
            let v = version.unwrap_or("?").to_owned();
            report.skipped.push((v, "no dist".to_owned()));
            continue;
        };

        // Apply the subscription's version floor for this package (if any entry
        // opts it in below a minimum).
        if !sub.version_allowed(package, normalized) {
            report
                .skipped
                .push((version.to_owned(), "below version floor".to_owned()));
            continue;
        }

        let upstream_dist_path = upstream_relative_path(base, dist_url);

        if let Some(existing) = stored.get(normalized) {
            match upstream_change(existing, shasum, reference) {
                None => {
                    report.unchanged += 1;
                    clear_conflict(catalog, &conflicted, up.repo_id, package, normalized).await?;
                    if let (None, Some(path)) =
                        (&existing.upstream_dist_path, upstream_dist_path.as_deref())
                    {
                        catalog
                            .backfill_upstream_dist_path(up.repo_id, package, normalized, path)
                            .await
                            .map_err(|e| Error::Catalog(Box::new(e)))?;
                    }
                }
                Some(reason) => {
                    record_conflict(
                        catalog,
                        &mut report,
                        up.repo_id,
                        Some(up.id),
                        package,
                        normalized,
                        format!("{package} {version}"),
                        reason,
                    )
                    .await?;
                }
            }
            continue;
        }

        // Download verbatim and verify the upstream's sha1 when it publishes one.
        // Without one, record the sha1 of the bytes we stored: that is what
        // Composer verifies against from here on.
        let bytes = blocking(|| http_get_bytes(dist_url, auth))?;
        let actual_shasum = sha1_hex(&bytes);
        if shasum.is_some_and(|expected| expected != actual_shasum) {
            return Err(Error::ShasumMismatch {
                package: package.to_owned(),
                version: version.to_owned(),
            });
        }
        let blob = store.put(&bytes)?;
        let size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
        let stability = composer_stability(version);

        catalog
            .upsert_blob(blob.as_bytes(), size)
            .await
            .map_err(|e| Error::Catalog(Box::new(e)))?;
        let package_id = catalog
            .upsert_package(
                up.repo_id,
                package,
                "composer",
                Some(&serde_json::json!({ "url": base })),
                up.visibility,
            )
            .await
            .map_err(|e| Error::Catalog(Box::new(e)))?;
        catalog
            .set_package_upstream(package_id, up.id)
            .await
            .map_err(|e| Error::Catalog(Box::new(e)))?;
        let outcome = catalog
            .insert_mirrored_version(
                package_id,
                version,
                normalized,
                &stability,
                obj, // the p2 object is the package metadata; serving injects dist
                blob.as_bytes(),
                &actual_shasum,
                reference,
                upstream_dist_path.as_deref(),
            )
            .await
            .map_err(|e| Error::Catalog(Box::new(e)))?;
        // A concurrent sync can insert the version between the lookup above and
        // this insert; the insert itself decides, so the race stays immutable.
        match outcome {
            sconce_catalog::PublishOutcome::Created => {}
            sconce_catalog::PublishOutcome::AlreadyPublished => {
                report.unchanged += 1;
                continue;
            }
            sconce_catalog::PublishOutcome::Conflict => {
                record_conflict(
                    catalog,
                    &mut report,
                    up.repo_id,
                    Some(up.id),
                    package,
                    normalized,
                    format!("{package} {version}"),
                    "dist bytes differ from the stored version",
                )
                .await?;
                continue;
            }
        }

        report.mirrored.push(Mirrored {
            tag: version.to_owned(),
            package: package.to_owned(),
            normalized: normalized.to_owned(),
            stability,
        });
    }
    // Every version is handled (a failed download returned early above), so
    // the next sync may skip this document until it changes.
    catalog
        .set_upstream_validator(up.id, &meta_url, &validator)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    Ok(report)
}

/// `dist_url`'s path relative to the upstream `base` (no trailing slash), or
/// `None` when the dist is hosted elsewhere — e.g. Packagist's GitHub zipballs.
/// The query string is dropped: lock files are matched on the request path.
fn upstream_relative_path(base: &str, dist_url: &str) -> Option<String> {
    let rest = dist_url.strip_prefix(base)?.strip_prefix('/')?;
    let path = rest.split(['?', '#']).next().unwrap_or_default();
    (!path.is_empty()).then(|| path.to_owned())
}

/// Why the upstream's current dist for a version no longer matches what is
/// stored, or `None` when it is unchanged. The shasum decides when the upstream
/// publishes one; otherwise the `dist.reference` (Packagist's commit sha). With
/// neither there is nothing to compare, and the stored version stands.
fn upstream_change(
    stored: &sconce_catalog::StoredDist,
    shasum: Option<&str>,
    reference: Option<&str>,
) -> Option<&'static str> {
    if let Some(shasum) = shasum {
        return (stored.shasum.as_deref() != Some(shasum))
            .then_some("upstream dist shasum changed since it was mirrored");
    }
    match (stored.reference.as_deref(), reference) {
        (Some(stored), Some(upstream)) if stored != upstream => {
            Some("upstream dist reference changed since it was mirrored")
        }
        _ => None,
    }
}

/// Cap on the dependency closure size (safety against a runaway graph).
const MAX_CLOSURE: usize = 2000;

/// Resolve a repo's full transitive dependency closure **read-only** — fetching
/// metadata to classify each dep but mirroring nothing. Each dep is resolved by
/// name against the repo's *composer* upstreams (private-first, so private wins
/// on ambiguity): `present` (already in the repo), `resolvable-private` /
/// `resolvable-public` (found in an upstream → recorded with its source), or
/// `missing` (nowhere). Returns the plan for the operator to review and pick from.
pub async fn resolve_closure(
    catalog: &Catalog,
    repo_id: Uuid,
    key: Option<&SecretKey>,
) -> Result<Vec<sconce_catalog::DependencyPlanEntry>, Error> {
    use std::collections::{HashSet, VecDeque};
    let boxed = |e: sconce_catalog::SqlxError| Error::Catalog(Box::new(e));

    let present: HashSet<String> = catalog
        .all_package_names(repo_id)
        .await
        .map_err(boxed)?
        .into_iter()
        .collect();
    // Composer upstreams, private-first (private classification wins ties).
    let mut upstreams: Vec<_> = catalog
        .list_upstreams(repo_id)
        .await
        .map_err(boxed)?
        .into_iter()
        .filter(|u| u.kind == "composer")
        .collect();
    upstreams.sort_by_key(|u| u8::from(u.visibility != "private"));
    // An upstream whose credential can't be read is probed without one.
    let mut auths: Vec<RegistryAuth> = Vec::with_capacity(upstreams.len());
    for u in &upstreams {
        let row = catalog.get_upstream(u.id).await.map_err(boxed)?;
        auths.push(
            row.and_then(|row| RegistryAuth::for_upstream(&row, key).ok())
                .unwrap_or_default(),
        );
    }

    let mut queue: VecDeque<(String, String)> = VecDeque::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (pkg, dep) in catalog.repo_direct_requires(repo_id).await.map_err(boxed)? {
        if is_package(&dep) {
            queue.push_back((dep, pkg));
        }
    }

    let mut plan = Vec::new();
    while let Some((dep, required_by)) = queue.pop_front() {
        if !is_package(&dep) || !seen.insert(dep.clone()) {
            continue;
        }
        if plan.len() >= MAX_CLOSURE {
            break;
        }
        if present.contains(&dep) {
            plan.push(plan_entry(&dep, "present", None, &required_by));
            continue;
        }
        // Probe each composer upstream by name; first hit resolves + classifies.
        let mut resolved = None;
        for (u, auth) in upstreams.iter().zip(&auths) {
            if let Ok(Some(versions)) = blocking(|| fetch_p2(&u.base, &dep, auth)) {
                resolved = Some((u, versions));
                break;
            }
        }
        match resolved {
            Some((u, versions)) => {
                let status = if u.visibility == "private" {
                    "resolvable-private"
                } else {
                    "resolvable-public"
                };
                plan.push(plan_entry(&dep, status, Some(u.id), &required_by));
                // Expand into the latest listed version's requires.
                for d in latest_requires(&versions) {
                    if is_package(&d) {
                        queue.push_back((d, dep.clone()));
                    }
                }
            }
            None => plan.push(plan_entry(&dep, "missing", None, &required_by)),
        }
    }
    Ok(plan)
}

/// A composer package name has a `vendor/name` slash; platform reqs (`php`,
/// `ext-*`, `lib-*`, `composer-*`) don't and are skipped.
fn is_package(name: &str) -> bool {
    name.contains('/')
}

fn plan_entry(
    name: &str,
    status: &str,
    upstream: Option<Uuid>,
    required_by: &str,
) -> sconce_catalog::DependencyPlanEntry {
    sconce_catalog::DependencyPlanEntry {
        name: name.to_owned(),
        status: status.to_owned(),
        resolver_upstream_id: upstream,
        required_by: Some(required_by.to_owned()),
    }
}

/// GET `{base}/p2/{package}.json`. `Ok(Some(versions))` if present, `Ok(None)`
/// on 404 (not in this registry), `Err` on any other failure (so the caller
/// tries the next upstream and only records `missing` if all fail/404).
fn fetch_p2(
    base: &str,
    package: &str,
    auth: &RegistryAuth,
) -> Result<Option<Vec<serde_json::Value>>, Error> {
    let url = format!("{}/p2/{package}.json", base.trim_end_matches('/'));
    match http_request(&url, auth).call() {
        Ok(resp) => {
            let body = resp.into_string().map_err(|e| Error::Http(e.to_string()))?;
            // Expand composer/2.0 minified p2 before reading versions (same
            // reasoning as mirror_one_composer_package_inner).
            let versions = PackageDocument::parse(body.as_bytes())
                .map_err(|_| Error::BadMetadata {
                    package: package.to_owned(),
                })?
                .expand()
                .remove(package)
                .unwrap_or_default()
                .into_iter()
                .map(serde_json::Value::Object)
                .collect();
            Ok(Some(versions))
        }
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(e) => Err(http_error(&url, e)),
    }
}

/// The `require` package names of the last (latest listed) version in a p2 array.
fn latest_requires(versions: &[serde_json::Value]) -> Vec<String> {
    versions
        .last()
        .and_then(|v| v.get("require"))
        .and_then(serde_json::Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

/// Composer stability of a version string (default `stable`).
fn composer_stability(version: &str) -> String {
    let v = version.to_ascii_lowercase();
    for (needle, label) in [
        ("dev", "dev"),
        ("alpha", "alpha"),
        ("beta", "beta"),
        ("rc", "RC"),
    ] {
        if v.contains(needle) {
            return label.to_owned();
        }
    }
    "stable".to_owned()
}

/// Map a `ureq` failure to our error, **preserving the HTTP status** (so a
/// permanent `404`/`403` is distinguishable from a transient transport error).
/// Package names a registry listed, and which names the listing speaks for.
struct Listing {
    names: HashSet<String>,
    covers: Coverage,
}

enum Coverage {
    /// Every package in the registry.
    All,
    /// Only these vendors' packages.
    Vendors(HashSet<String>),
}

impl Listing {
    /// Whether the listing would have named `package` if the registry had it.
    fn covers(&self, package: &str) -> bool {
        match &self.covers {
            Coverage::All => true,
            Coverage::Vendors(vendors) => package
                .split_once('/')
                .is_some_and(|(vendor, _)| vendors.contains(vendor)),
        }
    }
}

/// The packages a registry without `available-packages` lists at the `list`
/// URL of its `packages.json` (Packagist's `{"packageNames": [...]}`), as far
/// as the subscription needs them; `None` when it has no list or none is
/// needed.
///
/// Packagist's full list is several hundred thousand names, so it is fetched
/// only for a subscription that cannot say otherwise (`*`, a regex, a partial
/// prefix). Exact names need no listing at all, and whole vendors are listed
/// one by one with `?vendor=`. Whatever is fetched is read as a stream that
/// keeps only the names the subscription selects or `existing` holds.
fn list_package_names(
    base: &str,
    root_body: &str,
    sub: &Subscription,
    existing: &HashSet<String>,
    auth: &RegistryAuth,
) -> Result<Option<Listing>, Error> {
    let root: serde_json::Value =
        serde_json::from_str(root_body).map_err(|_| Error::BadMetadata {
            package: "packages.json".to_owned(),
        })?;
    let Some(list) = root.get("list").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    let url = resolve_registry_url(base, list);
    let keep = |name: &str| sub.matches_name(name) || existing.contains(name);
    match sub.vendors() {
        None => Ok(Some(Listing {
            names: fetch_package_names(&url, auth, keep)?,
            covers: Coverage::All,
        })),
        Some(vendors) if vendors.is_empty() => Ok(None),
        Some(vendors) => {
            let sep = if url.contains('?') { '&' } else { '?' };
            let mut names = HashSet::new();
            for vendor in &vendors {
                names.extend(fetch_package_names(
                    &format!("{url}{sep}vendor={vendor}"),
                    auth,
                    // A registry that ignores `vendor` still lists only this
                    // vendor's names as far as the caller can tell.
                    |name| name.split_once('/').is_some_and(|(v, _)| v == vendor) && keep(name),
                )?);
            }
            Ok(Some(Listing {
                names,
                covers: Coverage::Vendors(vendors.into_iter().collect()),
            }))
        }
    }
}

/// GET a `{"packageNames": [...]}` document and return the names `keep`
/// accepts, without holding the body or the rest of the names in memory.
fn fetch_package_names(
    url: &str,
    auth: &RegistryAuth,
    keep: impl Fn(&str) -> bool,
) -> Result<HashSet<String>, Error> {
    let resp = http_request(url, auth)
        .call()
        .map_err(|e| http_error(url, e))?;
    let reader = std::io::BufReader::new(resp.into_reader());
    read_package_names(reader, keep).map_err(|_| Error::BadMetadata {
        package: "list.json".to_owned(),
    })
}

fn read_package_names(
    reader: impl std::io::Read,
    keep: impl Fn(&str) -> bool,
) -> Result<HashSet<String>, serde_json::Error> {
    use serde::de::{
        DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
    };

    struct Doc<F>(F);
    struct Names<'a, F>(&'a F);

    impl<'de, F: Fn(&str) -> bool> Visitor<'de> for Doc<F> {
        type Value = HashSet<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object with packageNames")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut names = None;
            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                if key == "packageNames" {
                    names = Some(map.next_value_seed(Names(&self.0))?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            names.ok_or_else(|| A::Error::missing_field("packageNames"))
        }
    }

    impl<'de, F: Fn(&str) -> bool> DeserializeSeed<'de> for Names<'_, F> {
        type Value = HashSet<String>;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_seq(self)
        }
    }

    impl<'de, F: Fn(&str) -> bool> Visitor<'de> for Names<'_, F> {
        type Value = HashSet<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list of package names")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut names = HashSet::new();
            while let Some(name) = seq.next_element::<std::borrow::Cow<'de, str>>()? {
                if (self.0)(&name) {
                    names.insert(name.into_owned());
                }
            }
            Ok(names)
        }
    }

    serde_json::Deserializer::from_reader(reader).deserialize_map(Doc(keep))
}

fn http_error(url: &str, e: ureq::Error) -> Error {
    match e {
        ureq::Error::Status(code, _) => Error::HttpStatus {
            code,
            url: url.to_owned(),
        },
        ureq::Error::Transport(t) => Error::Http(format!("{url}: {t}")),
    }
}

fn http_get_string(url: &str, auth: &RegistryAuth) -> Result<String, Error> {
    http_request(url, auth)
        .call()
        .map_err(|e| http_error(url, e))?
        .into_string()
        .map_err(|e| Error::Http(format!("{url}: {e}")))
}

/// GET `url`, conditionally when `previous` holds validators. `None` means the
/// server answered 304 Not Modified; otherwise the body and its validators.
fn http_get_if_changed(
    url: &str,
    previous: Option<&sconce_catalog::HttpValidator>,
    auth: &RegistryAuth,
) -> Result<Option<(String, sconce_catalog::HttpValidator)>, Error> {
    let mut req = http_request(url, auth);
    if let Some(prev) = previous {
        if let Some(etag) = &prev.etag {
            req = req.set("If-None-Match", etag);
        }
        if let Some(last_modified) = &prev.last_modified {
            req = req.set("If-Modified-Since", last_modified);
        }
    }
    let resp = req.call().map_err(|e| http_error(url, e))?;
    if resp.status() == 304 {
        return Ok(None);
    }
    let validator = sconce_catalog::HttpValidator {
        etag: resp.header("ETag").map(str::to_owned),
        last_modified: resp.header("Last-Modified").map(str::to_owned),
    };
    let body = resp
        .into_string()
        .map_err(|e| Error::Http(format!("{url}: {e}")))?;
    Ok(Some((body, validator)))
}

fn http_get_bytes(url: &str, auth: &RegistryAuth) -> Result<Vec<u8>, Error> {
    use std::io::Read as _;
    let resp = http_request(url, auth)
        .call()
        .map_err(|e| http_error(url, e))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(MAX_DIST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::Http(format!("{url}: {e}")))?;
    if buf.len() as u64 > MAX_DIST_BYTES {
        return Err(Error::Http(format!(
            "dist exceeds {MAX_DIST_BYTES} bytes: {url}"
        )));
    }
    Ok(buf)
}

/// Shared worker: enumerate `repo_path`'s tags and upsert each version, tagging
/// packages with `visibility` and (optionally) binding them to `upstream_id`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn mirror_checkout(
    repo_id: Uuid,
    repo_path: &Path,
    source_url: &str,
    visibility: Visibility,
    upstream_id: Option<Uuid>,
    sub: &Subscription,
    source_paths: &[String],
    store: &(impl BlobStore + Sync),
    catalog: &Catalog,
) -> Result<Report, Error> {
    let git_url = source_url;
    let mut report = Report::default();
    // What each package already has, loaded on first sight of the package.
    let mut stored_by_pkg: std::collections::HashMap<
        String,
        std::collections::HashMap<String, sconce_catalog::StoredDist>,
    > = std::collections::HashMap::new();
    let conflicted = catalog
        .conflicted_versions(repo_id)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    // Packages this sync saw intact (mirrored or unchanged).
    let mut synced: std::collections::HashSet<String> = std::collections::HashSet::new();

    // A monorepo upstream lists each package's subdirectory; the common single-
    // package case (no explicit paths) mirrors the repo root (`""`).
    let owned_root = [String::new()];
    let paths: &[String] = if source_paths.is_empty() {
        &owned_root
    } else {
        source_paths
    };

    for tag in sconce_git::tags(repo_path)? {
        let Some(parsed) = normalize_tag(&tag) else {
            report
                .skipped
                .push((tag, "unrecognized version".to_owned()));
            continue;
        };

        // The tag's commit time is the version's release time (shared by every
        // package at this tag) — it drives cooldown, so old tags are instantly
        // past cooldown and only genuinely new releases wait.
        let released_at = sconce_git::commit_time(repo_path, &tag).ok();

        // One tag can yield many packages (a monorepo), each at its own subpath.
        for sp in paths {
            let label = |item: &str| {
                if sp.is_empty() {
                    item.to_owned()
                } else {
                    format!("{sp}: {item}")
                }
            };
            let cj_path = if sp.is_empty() {
                "composer.json".to_owned()
            } else {
                format!("{sp}/composer.json")
            };
            let Some(cj_bytes) = sconce_git::read_file(repo_path, &tag, &cj_path)? else {
                // A subpath without a composer.json at this tag is normal (the
                // package was added later) — skip it, don't fail the tag.
                report
                    .skipped
                    .push((tag.clone(), label("no composer.json")));
                continue;
            };
            let composer_json: serde_json::Value = serde_json::from_slice(&cj_bytes)
                .map_err(|_| Error::BadComposerJson { tag: tag.clone() })?;
            let name = composer_json
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Error::NoName { tag: tag.clone() })?
                .to_owned();

            // Apply the upstream's version floor (if its require-list opts this
            // package in below a minimum). An empty require-list mirrors every tag.
            if !sub.version_allowed(&name, &parsed.normalized) {
                report
                    .skipped
                    .push((tag.clone(), label("below version floor")));
                continue;
            }

            if !stored_by_pkg.contains_key(&name) {
                let stored = catalog
                    .stored_dists(repo_id, &name)
                    .await
                    .map_err(|e| Error::Catalog(Box::new(e)))?;
                stored_by_pkg.insert(name.clone(), stored);
            }
            let existing = stored_by_pkg[&name].get(&parsed.normalized).cloned();
            let commit = sconce_git::commit_id(repo_path, &tag)?;
            let item = format!("{name} {tag}");

            // A version keeps the commit it was first mirrored from: the same
            // commit is unchanged, another one means the tag moved.
            if let Some(stored_commit) = existing.as_ref().and_then(|e| e.reference.as_deref()) {
                if stored_commit == commit {
                    report.unchanged += 1;
                    clear_conflict(catalog, &conflicted, repo_id, &name, &parsed.normalized)
                        .await?;
                    synced.insert(name);
                } else {
                    record_conflict(
                        catalog,
                        &mut report,
                        repo_id,
                        upstream_id,
                        &name,
                        &parsed.normalized,
                        item,
                        TAG_MOVED,
                    )
                    .await?;
                }
                continue;
            }

            // Archive the package's subtree and store it; the blob is content-
            // addressed. The subtree archives with paths relative to it, so its
            // `dist.shasum` is stable and dedupes independently of siblings.
            let zip = sconce_git::archive_subtree(repo_path, &tag, sp)?.into_zip();
            let blob = store.put(&zip)?;
            // Composer verifies a dist by its sha1 (`dist.shasum`); compute it now
            // so serving never re-reads the blob.
            let dist_shasum = sha1_hex(&zip);
            // A blob can never exceed i64::MAX bytes; saturate rather than wrap.
            let size = i64::try_from(zip.len()).unwrap_or(i64::MAX);

            let source = serde_json::json!({ "url": git_url });
            catalog
                .upsert_blob(blob.as_bytes(), size)
                .await
                .map_err(|e| Error::Catalog(Box::new(e)))?;
            let package_id = catalog
                .upsert_package(repo_id, &name, "git", Some(&source), visibility)
                .await
                .map_err(|e| Error::Catalog(Box::new(e)))?;
            if let Some(uid) = upstream_id {
                catalog
                    .set_package_upstream(package_id, uid)
                    .await
                    .map_err(|e| Error::Catalog(Box::new(e)))?;
            }
            catalog
                .set_package_source_path(package_id, sp)
                .await
                .map_err(|e| Error::Catalog(Box::new(e)))?;
            // Stored before versions kept their commit: the same bytes mean the
            // same version, so record its commit; other bytes mean it changed.
            if let Some(existing) = &existing {
                if existing.shasum.as_deref() == Some(dist_shasum.as_str()) {
                    catalog
                        .backfill_source_reference(package_id, &parsed.normalized, &commit)
                        .await
                        .map_err(|e| Error::Catalog(Box::new(e)))?;
                    report.unchanged += 1;
                    clear_conflict(catalog, &conflicted, repo_id, &name, &parsed.normalized)
                        .await?;
                    synced.insert(name);
                } else {
                    record_conflict(
                        catalog,
                        &mut report,
                        repo_id,
                        upstream_id,
                        &name,
                        &parsed.normalized,
                        item,
                        TAG_CHANGED,
                    )
                    .await?;
                }
                continue;
            }
            let outcome = catalog
                .insert_git_version(
                    package_id,
                    &tag,
                    &parsed.normalized,
                    &parsed.stability,
                    &composer_json,
                    blob.as_bytes(),
                    &dist_shasum,
                    &commit,
                    released_at,
                )
                .await
                .map_err(|e| Error::Catalog(Box::new(e)))?;
            match outcome {
                sconce_catalog::PublishOutcome::Created => {}
                // A concurrent sync stored it between the lookup and the insert.
                sconce_catalog::PublishOutcome::AlreadyPublished => {
                    report.unchanged += 1;
                    synced.insert(name);
                    continue;
                }
                sconce_catalog::PublishOutcome::Conflict => {
                    record_conflict(
                        catalog,
                        &mut report,
                        repo_id,
                        upstream_id,
                        &name,
                        &parsed.normalized,
                        item,
                        TAG_CHANGED,
                    )
                    .await?;
                    continue;
                }
            }
            synced.insert(name.clone());

            report.mirrored.push(Mirrored {
                tag: tag.clone(),
                package: name,
                normalized: parsed.normalized.clone(),
                stability: parsed.stability.clone(),
            });
        }
    }

    // A successful clone+mirror clears any earlier broken flag on the packages it
    // saw (best-effort).
    for name in &synced {
        let _ = catalog.mark_package_synced(repo_id, name).await;
    }

    Ok(report)
}

const TAG_MOVED: &str = "tag moved to another commit since it was mirrored";
const TAG_CHANGED: &str = "tag content changed since it was mirrored";

/// Note that the upstream now serves something else for a stored version:
/// in the sync report, and in the catalog for the admin UI. The stored
/// version is left as it is.
#[allow(clippy::too_many_arguments)]
async fn record_conflict(
    catalog: &Catalog,
    report: &mut Report,
    repo_id: Uuid,
    upstream_id: Option<Uuid>,
    package: &str,
    normalized: &str,
    item: String,
    reason: &str,
) -> Result<(), Error> {
    catalog
        .record_version_conflict(repo_id, package, normalized, upstream_id, reason)
        .await
        .map_err(|e| Error::Catalog(Box::new(e)))?;
    report.conflicts.push((item, reason.to_owned()));
    Ok(())
}

/// Forget a recorded conflict once the upstream matches the stored version
/// again. `conflicted` is the repo's recorded set, so this is free otherwise.
async fn clear_conflict(
    catalog: &Catalog,
    conflicted: &std::collections::HashSet<(String, String)>,
    repo_id: Uuid,
    package: &str,
    normalized: &str,
) -> Result<(), Error> {
    if conflicted.contains(&(package.to_owned(), normalized.to_owned())) {
        catalog
            .clear_version_conflict(repo_id, package, normalized)
            .await
            .map_err(|e| Error::Catalog(Box::new(e)))?;
    }
    Ok(())
}

/// Lowercase sha1 hex of `bytes` — Composer's `dist.shasum` format.
fn sha1_hex(bytes: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    use std::fmt::Write as _;
    let digest = Sha1::digest(bytes);
    digest.iter().fold(String::with_capacity(40), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Build the clone URL + any extra `git -c …` args for a credential, per its
/// `credential_type`. Non-http(s) bases (e.g. `file://`, local paths, ssh) take
/// no injected credential. Returns `(url, pre_subcommand_args)`.
fn build_clone_invocation(
    base: &str,
    credential: Option<&str>,
    credential_type: &str,
) -> (String, Vec<String>) {
    let with_userinfo = |userinfo: &str| {
        let (scheme, rest) = base.split_once("://").expect("http(s) checked by caller");
        format!("{scheme}://{userinfo}@{rest}")
    };
    let is_http = base.starts_with("http://") || base.starts_with("https://");
    match credential {
        Some(cred) if is_http => match credential_type {
            // Token as an Authorization header rather than in the URL.
            "bearer" => (
                base.to_owned(),
                vec![
                    "-c".to_owned(),
                    format!("http.extraHeader=Authorization: Bearer {cred}"),
                ],
            ),
            "github" => (with_userinfo(&format!("x-access-token:{cred}")), vec![]),
            "gitlab" => (with_userinfo(&format!("oauth2:{cred}")), vec![]),
            // 'basic' (default): the secret is the full userinfo (user:token).
            _ => (with_userinfo(cred), vec![]),
        },
        _ => (base.to_owned(), vec![]),
    }
}

/// A `git clone` into a temp directory, removed on drop. Cloning runs a blocking
/// subprocess — fine for the CLI/operator path; the background worker (planned)
/// will own concurrency.
struct TempCheckout {
    dir: std::path::PathBuf,
}

impl TempCheckout {
    fn clone_repo(
        base: &str,
        credential: Option<&str>,
        credential_type: &str,
    ) -> Result<Self, Error> {
        let mut dir = std::env::temp_dir();
        dir.push(format!("sconce-clone-{}", Uuid::new_v4()));
        let (url, pre_args) = build_clone_invocation(base, credential, credential_type);
        let out = git_command()
            .args(&pre_args)
            .args(["clone", "--quiet", &url])
            .arg(&dir)
            .output()
            .map_err(|e| Error::Clone(format!("spawning git: {e}")))?;
        if !out.status.success() {
            // Never leak the credential: redact the secret from git's stderr
            // (covers both the URL-embedded and header forms).
            let mut msg = String::from_utf8_lossy(&out.stderr).into_owned();
            if let Some(cred) = credential {
                msg = msg.replace(cred, "***");
            }
            return Err(Error::Clone(msg.trim().to_owned()));
        }
        Ok(Self { dir })
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempCheckout {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sconce_cas::FsBlobStore;
    use std::process::Command;

    /// The bougierepo hang: a blocking call on the only free worker thread
    /// waits for a task queued on that same worker. Without `block_in_place`
    /// the task never runs and the wait times out.
    #[test]
    fn blocking_call_does_not_starve_tasks_on_its_worker() {
        use std::time::Duration;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let got = rt.block_on(async {
            tokio::spawn(async {
                let (tx, rx) = std::sync::mpsc::channel();
                // Queued on this worker, behind the blocking call below.
                tokio::spawn(async move { tx.send(()).unwrap() });
                blocking(|| rx.recv_timeout(Duration::from_secs(5)))
            })
            .await
            .unwrap()
        });
        assert!(got.is_ok(), "the queued task never ran: {got:?}");
    }

    #[test]
    fn blocking_runs_inline_outside_a_multi_thread_runtime() {
        assert_eq!(blocking(|| 7), 7);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert_eq!(rt.block_on(async { blocking(|| 8) }), 8);
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@e")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@e")
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }

    fn unique_temp(stem: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static C: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sconce-mirror-{stem}-{}-{}",
            std::process::id(),
            C.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// Build a tiny package repo with two tagged versions + a non-version tag.
    fn fixture_repo(name: &str) -> std::path::PathBuf {
        let dir = unique_temp("repo");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/Lib.php"), b"<?php\n").unwrap();
        let write_composer = |ver: &str| {
            std::fs::write(
                dir.join("composer.json"),
                serde_json::to_vec(&serde_json::json!({"name": name, "version": ver})).unwrap(),
            )
            .unwrap();
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        write_composer("1.0.0");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "v1"]);
        git(&dir, &["tag", "v1.0.0"]);
        write_composer("1.1.0");
        git(&dir, &["commit", "-qam", "v1.1"]);
        git(&dir, &["tag", "v1.1.0"]);
        git(&dir, &["tag", "nightly"]); // not a version → skipped
        dir
    }

    /// A monorepo: one tag, two packages each at a subpath (plus a root
    /// composer.json that is NOT one of the configured paths).
    fn fixture_monorepo() -> std::path::PathBuf {
        let dir = unique_temp("mono");
        std::fs::create_dir_all(&dir).unwrap();
        let write = |rel: &str, name: &str| {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(
                &p,
                serde_json::to_vec(&serde_json::json!({"name": name})).unwrap(),
            )
            .unwrap();
        };
        git(&dir, &["init", "-q", "-b", "main"]);
        write("composer.json", "acme/mono"); // root meta — not mirrored
        write("packages/console/composer.json", "acme/console");
        std::fs::write(dir.join("packages/console/Console.php"), b"<?php\n").unwrap();
        write("packages/http/composer.json", "acme/http");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-qm", "v1"]);
        git(&dir, &["tag", "v1.0.0"]);
        dir
    }

    #[tokio::test]
    async fn monorepo_upstream_mirrors_each_subpath_as_a_package() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("mono{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let repo = fixture_monorepo();

        // A git upstream cloning the local fixture, with two monorepo subpaths.
        let up = catalog
            .create_upstream(
                repo_id,
                "git",
                repo.to_str().unwrap(),
                Visibility::Private,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        catalog
            .set_upstream_source_paths(
                repo_id,
                up,
                &["packages/console".to_owned(), "packages/http".to_owned()],
            )
            .await
            .unwrap();

        let report = mirror_upstream(&catalog, &store, up, None).await.unwrap();

        // Both subpath packages mirrored at the one tag; the root meta package is
        // NOT (it isn't a configured path).
        let mut names: Vec<&str> = report.mirrored.iter().map(|m| m.package.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["acme/console", "acme/http"]);
        let catalog_names = catalog.all_package_names(repo_id).await.unwrap();
        assert!(!catalog_names.iter().any(|n| n == "acme/mono"));

        std::fs::remove_dir_all(&cas).ok();
        std::fs::remove_dir_all(&repo).ok();
    }

    #[tokio::test]
    async fn mirrors_tagged_versions_into_catalog_and_cas() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("m{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();

        let name = format!("acme/lib-{}", std::process::id());
        let repo = fixture_repo(&name);
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let report = mirror_git_source(
            repo_id,
            &repo,
            "https://example.test/acme/lib.git",
            &store,
            &catalog,
        )
        .await
        .unwrap();

        assert_eq!(report.mirrored.len(), 2, "two tagged versions mirrored");
        assert_eq!(report.skipped.len(), 1, "the 'nightly' tag was skipped");
        assert_eq!(report.skipped[0].0, "nightly");

        // Catalog has both versions, each pointing at a stored blob.
        let mut versions = catalog.package_versions(repo_id, &name).await.unwrap();
        versions.sort_by(|a, b| a.normalized_version.cmp(&b.normalized_version));
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].normalized_version, "1.0.0.0");
        assert_eq!(versions[1].normalized_version, "1.1.0.0");
        // Each recorded dist sha resolves to a blob actually present in the CAS,
        // and that blob is a valid (PK-signed) zip.
        for v in &versions {
            let id =
                sconce_cas::BlobId::from_bytes(v.dist_blob_sha256.expect("dist blob recorded"));
            assert!(store.exists(&id).unwrap(), "dist blob present in CAS");
            let bytes = store.get(&id).unwrap().expect("readable");
            assert_eq!(
                &bytes[0..4],
                &[b'P', b'K', 0x03, 0x04],
                "stored blob is a zip"
            );
        }

        std::fs::remove_dir_all(&repo).ok();
        std::fs::remove_dir_all(&cas).ok();
    }

    #[tokio::test]
    async fn mirrors_a_public_upstream_by_cloning_and_tags_visibility() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("up{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();

        let name = format!("acme/up-{}", std::process::id());
        let repo = fixture_repo(&name);
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        // Register the local fixture as a PUBLIC git upstream; mirror clones it.
        let up = catalog
            .create_upstream(
                repo_id,
                "git",
                repo.to_str().unwrap(),
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        let report = mirror_upstream(&catalog, &store, up, None).await.unwrap();
        assert_eq!(report.mirrored.len(), 2, "two tagged versions mirrored");

        // The package is present and was tagged public — it survives flipping the
        // repo to public-only (a private package would be hidden).
        assert!(
            catalog
                .all_package_names(repo_id)
                .await
                .unwrap()
                .contains(&name)
        );
        let mut s = catalog.repo_settings(repo_id).await.unwrap();
        s.allow_private_packages = false;
        catalog.set_repo_settings(repo_id, s).await.unwrap();
        assert!(
            catalog
                .all_package_names(repo_id)
                .await
                .unwrap()
                .contains(&name),
            "public upstream's package stays visible in a public-only repo"
        );

        std::fs::remove_dir_all(&repo).ok();
        std::fs::remove_dir_all(&cas).ok();
    }

    /// Mirror a real package from the official Mage-OS Composer repo. Network +
    /// DB; `#[ignore]` by default — run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "network: mirrors from repo.mage-os.org"]
    async fn mirrors_mageos_package_from_official_repo() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("mageos{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        // The official Mage-OS Composer repository, as a PUBLIC upstream.
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                Some("mage-os"),
                None,
                "basic",
            )
            .await
            .unwrap();

        let pkg = "mage-os/composer";
        let report = mirror_composer_package(&catalog, &store, up, pkg, None)
            .await
            .unwrap();
        assert!(
            report.mirrored.len() >= 5,
            "mirrored several versions, got {}",
            report.mirrored.len()
        );

        // Every version landed in the catalog, and every stored dist hashes back
        // to the upstream's sha1 — verbatim storage preserved Composer's integrity
        // check (the whole reason we don't re-archive composer dists).
        let versions = catalog.package_versions(repo_id, pkg).await.unwrap();
        assert_eq!(versions.len(), report.mirrored.len());
        for v in &versions {
            let id = sconce_cas::BlobId::from_bytes(v.dist_blob_sha256.expect("dist blob"));
            let bytes = store.get(&id).unwrap().expect("blob present in CAS");
            assert_eq!(
                sha1_hex(&bytes),
                v.dist_shasum.clone().expect("recorded shasum"),
                "stored bytes hash to the upstream's dist.shasum"
            );
            assert_eq!(&bytes[0..2], b"PK", "stored dist is a zip");
        }

        // It's a public package → still visible if the repo goes public-only.
        let mut s = catalog.repo_settings(repo_id).await.unwrap();
        s.allow_private_packages = false;
        catalog.set_repo_settings(repo_id, s).await.unwrap();
        assert!(
            catalog
                .all_package_names(repo_id)
                .await
                .unwrap()
                .iter()
                .any(|n| n == pkg)
        );

        std::fs::remove_dir_all(&cas).ok();
    }

    /// A second real package (the `magento/*` alias namespace Mage-OS also
    /// serves), to show the composer path isn't specific to one package.
    #[tokio::test]
    #[ignore = "network: mirrors from repo.mage-os.org"]
    async fn mirrors_mageos_magento_namespace_package() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("mageos2{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();

        let pkg = "magento/composer";
        let report = mirror_composer_package(&catalog, &store, up, pkg, None)
            .await
            .unwrap();
        assert!(!report.mirrored.is_empty(), "mirrored at least one version");
        // A specific known version is present.
        let versions = catalog.package_versions(repo_id, pkg).await.unwrap();
        assert!(versions.iter().any(|v| v.version == "1.10.0"));

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Whole-registry mirror of the official Mage-OS repo, scoped by a regex to
    /// the handful of `mage-os/composer*` packages. Network + DB; `#[ignore]`.
    #[tokio::test]
    #[ignore = "network: mirrors from repo.mage-os.org"]
    async fn mirrors_mageos_registry_by_subscription() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("mageosre{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();

        // Matches mage-os/composer, -dependency-version-audit-plugin,
        // -root-update-plugin (a few packages, not the whole registry).
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("mage-os/composer*").unwrap()],
            )
            .await
            .unwrap();
        let report = mirror_composer_upstream(&catalog, &store, up, None)
            .await
            .unwrap();

        // The subscription selected several distinct packages, all in the catalog.
        let names = catalog.all_package_names(repo_id).await.unwrap();
        assert!(
            names.len() >= 2,
            "subscription matched multiple packages, got {names:?}"
        );
        assert!(names.iter().all(|n| n.starts_with("mage-os/composer")));
        assert!(!report.mirrored.is_empty());

        std::fs::remove_dir_all(&cas).ok();
    }

    #[test]
    fn package_names_are_read_as_a_filtered_stream() {
        let body = br#"{"meta": {"x": [1, {"y": "z"}]}, "packageNames": ["a/one", "b/two", "a/three"], "tail": true}"#;
        let mut got: Vec<_> = read_package_names(&body[..], |n| n.starts_with("a/"))
            .unwrap()
            .into_iter()
            .collect();
        got.sort_unstable();
        assert_eq!(got, ["a/one", "a/three"]);
        // Escaped names arrive decoded.
        let escaped = br#"{"packageNames": ["a\/esc"]}"#;
        assert!(
            read_package_names(&escaped[..], |_| true)
                .unwrap()
                .contains("a/esc")
        );
        assert!(read_package_names(&br#"{"other": []}"#[..], |_| true).is_err());
        assert!(read_package_names(&br#"{"packageNames": [1]}"#[..], |_| true).is_err());
    }

    #[test]
    fn error_classification_terminal_vs_transient() {
        // Bad upstream content — deterministic, won't fix on retry.
        let bad = Error::BadComposerJson { tag: "v1".into() };
        assert!(bad.is_terminal());
        assert_eq!(bad.reason(), Some("bad_content"));
        assert_eq!(
            Error::BadMetadata {
                package: "a/b".into()
            }
            .reason(),
            Some("bad_content")
        );

        // HTTP status: 404/410 gone, 401/403 auth → terminal; 5xx/429 → retry.
        let url = "https://repo.test/p2/a/b.json".to_owned();
        assert_eq!(
            Error::HttpStatus {
                code: 404,
                url: url.clone()
            }
            .reason(),
            Some("source_gone")
        );
        assert!(
            Error::HttpStatus {
                code: 410,
                url: url.clone()
            }
            .is_terminal()
        );
        assert_eq!(
            Error::HttpStatus {
                code: 403,
                url: url.clone()
            }
            .reason(),
            Some("auth_failed")
        );
        for transient in [500u16, 502, 503, 429] {
            let e = Error::HttpStatus {
                code: transient,
                url: url.clone(),
            };
            assert!(!e.is_terminal(), "{transient} should retry");
            assert_eq!(e.reason(), None);
        }

        // Transport error (no status) → transient.
        assert!(!Error::Http("connect timed out".into()).is_terminal());
        // Our own infra / transient corruption → transient.
        assert!(
            !Error::ShasumMismatch {
                package: "a/b".into(),
                version: "1.0".into()
            }
            .is_terminal()
        );

        // Upstream gone / config errors → terminal.
        assert_eq!(Error::UnknownUpstream.reason(), Some("source_gone"));
        assert_eq!(Error::FilterRequired.reason(), Some("config_error"));
    }

    #[test]
    fn clone_stderr_classification() {
        // Auth failures → terminal/auth_failed.
        for s in [
            "fatal: Authentication failed for 'https://github.com/x/y.git'",
            "remote: Permission denied (publickey).",
            "The requested URL returned error: 403",
        ] {
            let e = Error::Clone(s.to_owned());
            assert!(e.is_terminal(), "{s:?} should be terminal");
            assert_eq!(e.reason(), Some("auth_failed"), "{s:?}");
        }
        // Missing repo → terminal/source_gone.
        for s in [
            "remote: Repository not found.",
            "fatal: repository 'https://github.com/x/gone.git' not found",
            "The requested URL returned error: 404",
        ] {
            assert_eq!(
                Error::Clone(s.to_owned()).reason(),
                Some("source_gone"),
                "{s:?}"
            );
        }
        // Transient network → NOT terminal (must back off, never flag broken).
        for s in [
            "fatal: unable to access '...': Could not resolve host: github.com",
            "fatal: unable to access '...': Failed to connect to github.com port 443: Connection timed out",
            "fatal: unable to access '...': The requested URL returned error: 503",
        ] {
            let e = Error::Clone(s.to_owned());
            assert!(!e.is_terminal(), "{s:?} should retry");
            assert_eq!(e.reason(), None, "{s:?}");
        }
    }

    #[test]
    fn registry_credential_goes_to_the_upstream_origin_only() {
        let auth = RegistryAuth::new(
            "https://hyva-themes.repo.packagist.com/acme",
            "basic",
            "token:s3cret",
        );
        let basic = Some(("authorization", "Basic dG9rZW46czNjcmV0".to_owned()));
        for own in [
            "https://hyva-themes.repo.packagist.com/acme/p2/a/b.json",
            "https://HYVA-THEMES.repo.packagist.com/acme/dists/a/b/1.0.0/rabc.zip",
            "https://hyva-themes.repo.packagist.com/other/list.json",
        ] {
            assert_eq!(auth.header_for(own), basic, "{own}");
        }
        for elsewhere in [
            "http://hyva-themes.repo.packagist.com/acme/p2/a/b.json",
            "https://hyva-themes.repo.packagist.com:8443/acme/x",
            "https://repo.packagist.com/acme/x",
            "https://hyva-themes.repo.packagist.com.evil.example/acme",
            "https://codeload.github.com/a/b/legacy.zip/abc",
        ] {
            assert_eq!(auth.header_for(elsewhere), None, "{elsewhere}");
        }
        assert_eq!(
            RegistryAuth::new("https://r.example", "bearer", "tok")
                .header_for("https://r.example/x"),
            Some(("authorization", "Bearer tok".to_owned()))
        );
        assert_eq!(
            RegistryAuth::new("https://gitlab.example", "gitlab", "glpat").header_for(
                "https://gitlab.example/api/v4/group/1/-/packages/composer/packages.json"
            ),
            Some(("private-token", "glpat".to_owned()))
        );
        assert_eq!(
            RegistryAuth::new("https://r.example", "github", "ghp")
                .header_for("https://r.example/x"),
            Some(("authorization", "token ghp".to_owned()))
        );
        assert_eq!(
            RegistryAuth::default().header_for("https://r.example/x"),
            None
        );

        let base = "https://hyva-themes.repo.packagist.com/acme";
        assert_eq!(
            resolve_registry_url(base, "/acme/list.json"),
            "https://hyva-themes.repo.packagist.com/acme/list.json"
        );
        assert_eq!(
            resolve_registry_url(base, "list.json"),
            "https://hyva-themes.repo.packagist.com/acme/list.json"
        );
        assert_eq!(
            resolve_registry_url(base, "https://elsewhere.example/list.json"),
            "https://elsewhere.example/list.json"
        );
    }

    #[test]
    fn github_token_goes_to_github_only() {
        assert!(is_github_git_url(
            "https://github.com/hyva-themes/magento2-theme-module.git"
        ));
        assert!(is_github_git_url("https://GitHub.com:443/a/b"));
        assert!(!is_github_git_url("http://github.com/a/b"));
        assert!(!is_github_git_url("git@github.com:a/b.git"));
        assert!(!is_github_git_url("https://github.com.evil.example/a/b"));
        assert!(!is_github_git_url("https://github.com@evil.example/a/b"));
        assert!(!is_github_git_url("https://gitlab.com/a/b"));

        let zipball = "https://api.github.com/repos/a/b/zipball/0123abc";
        assert_eq!(
            github_api_auth(zipball, Some("ghp_x")).as_deref(),
            Some("Bearer ghp_x")
        );
        assert_eq!(github_api_auth(zipball, None), None);
        for elsewhere in [
            "https://codeload.github.com/a/b/legacy.zip/0123abc",
            "https://repo.packagist.org/p2/a/b.json",
            "https://api.github.com.evil.example/x",
            "http://api.github.com/repos/a/b/zipball/0123abc",
        ] {
            assert_eq!(
                github_api_auth(elsewhere, Some("ghp_x")),
                None,
                "{elsewhere}"
            );
        }
    }

    #[test]
    fn credential_types_format_the_clone_invocation() {
        let b = "https://git.example.com/acme/app.git";
        // basic: secret is full userinfo, embedded in the URL.
        assert_eq!(
            build_clone_invocation(b, Some("user:tok"), "basic"),
            (
                "https://user:tok@git.example.com/acme/app.git".to_owned(),
                vec![]
            )
        );
        // github/gitlab: secret is a bare token, prefixed appropriately.
        assert_eq!(
            build_clone_invocation(b, Some("ghp_x"), "github").0,
            "https://x-access-token:ghp_x@git.example.com/acme/app.git"
        );
        assert_eq!(
            build_clone_invocation(b, Some("glpat_x"), "gitlab").0,
            "https://oauth2:glpat_x@git.example.com/acme/app.git"
        );
        // bearer: URL stays clean; token goes in an extraHeader arg.
        let (url, args) = build_clone_invocation(b, Some("tok"), "bearer");
        assert_eq!(url, b);
        assert_eq!(
            args,
            vec![
                "-c".to_owned(),
                "http.extraHeader=Authorization: Bearer tok".to_owned()
            ]
        );
        // No credential, or a non-http base, injects nothing.
        assert_eq!(
            build_clone_invocation(b, None, "basic"),
            (b.to_owned(), vec![])
        );
        assert_eq!(
            build_clone_invocation("/local/path", Some("tok"), "github"),
            ("/local/path".to_owned(), vec![])
        );
    }

    /// The worker's entry point (`mirror_upstream`) now dispatches composer
    /// upstreams to the registry mirror, scoped by the upstream's stored filter.
    /// Network + DB; `#[ignore]`.
    #[tokio::test]
    #[ignore = "network: mirrors from repo.mage-os.org"]
    async fn mirror_upstream_dispatches_composer_with_stored_filter() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("disp{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        // Store the filter, then sync via the same entry point the worker uses.
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("mage-os/composer*").unwrap()],
            )
            .await
            .unwrap();

        let report = mirror_upstream(&catalog, &store, up, None).await.unwrap();
        assert!(!report.mirrored.is_empty());
        let names = catalog.all_package_names(repo_id).await.unwrap();
        assert!(
            names.len() >= 2,
            "filter selected several packages: {names:?}"
        );
        assert!(names.iter().all(|n| n.starts_with("mage-os/composer")));

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Lifecycle end-to-end against the real Mage-OS registry: a package we
    /// mirror that vanishes from `available-packages` is flagged broken on the
    /// next sync; archiving it stops it being re-flagged. Network + DB; `#[ignore]`.
    #[tokio::test]
    #[ignore = "network: mirrors from repo.mage-os.org"]
    async fn registry_reconcile_flags_removed_then_archive_silences() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("recon{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("mage-os/composer*").unwrap()],
            )
            .await
            .unwrap();

        // Real sync: a few mage-os/composer* packages land healthy.
        mirror_upstream(&catalog, &store, up, None).await.unwrap();

        // Simulate a package we mirrored that no longer exists upstream: bind a
        // ghost name (never in available-packages) to this upstream.
        let ghost = "mage-os/ghost-removed";
        let pid = catalog
            .upsert_package(repo_id, ghost, "composer", None, Visibility::Public)
            .await
            .unwrap();
        catalog.set_package_upstream(pid, up).await.unwrap();

        // Next sync reconciles: the ghost is flagged broken/source_gone; the real
        // packages stay healthy.
        mirror_upstream(&catalog, &store, up, None).await.unwrap();
        let pkgs = catalog.list_packages(repo_id).await.unwrap();
        let g = pkgs.iter().find(|p| p.name == ghost).unwrap();
        assert_eq!(g.sync_health, "broken");
        assert_eq!(g.broken_reason.as_deref(), Some("source_gone"));
        assert!(
            pkgs.iter()
                .filter(|p| p.name != ghost)
                .all(|p| p.sync_health == "ok"),
            "real packages stay healthy"
        );

        // Archive the ghost → it's no longer reconciled (archived masks it).
        catalog.archive_package(repo_id, ghost).await.unwrap();
        mirror_upstream(&catalog, &store, up, None).await.unwrap();
        let g = catalog
            .list_packages(repo_id)
            .await
            .unwrap()
            .into_iter()
            .find(|p| p.name == ghost)
            .unwrap();
        assert!(g.archived, "ghost stays archived (frozen), not churned");

        std::fs::remove_dir_all(&cas).ok();
    }

    #[tokio::test]
    async fn composer_sync_without_a_subscription_is_refused() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("nf{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                "https://repo.mage-os.org",
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();

        // Empty require-list → both the worker entry point and the explicit
        // registry path refuse, BEFORE any network call (so this needs no network).
        assert!(matches!(
            mirror_upstream(&catalog, &store, up, None).await,
            Err(Error::FilterRequired)
        ));
        assert!(matches!(
            mirror_composer_upstream(&catalog, &store, up, None).await,
            Err(Error::FilterRequired)
        ));

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Hold a Postgres advisory lock (same key as the catalog queue tests) to
    /// serialize global job-queue tests across processes, with a clean slate.
    async fn queue_guard(url: &str) -> sqlx::PgConnection {
        use sqlx::Connection as _;
        let mut conn = sqlx::PgConnection::connect(url).await.unwrap();
        sqlx::query("select pg_advisory_lock(778899)")
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query("delete from mirror_jobs")
            .execute(&mut conn)
            .await
            .unwrap();
        conn
    }

    #[tokio::test]
    async fn worker_inner_loop_claims_mirrors_and_completes() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let _guard = queue_guard(&url).await;
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("wk{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();

        let name = format!("acme/wk-{}", std::process::id());
        let repo = fixture_repo(&name);
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "git",
                repo.to_str().unwrap(),
                Visibility::Private,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();

        // Drive one iteration of the worker's loop by hand.
        catalog.enqueue_mirror_job(up).await.unwrap();
        let job = catalog.claim_mirror_job().await.unwrap().expect("claim");
        assert_eq!(job.kind, "mirror_upstream");
        let report = mirror_upstream(&catalog, &store, job.upstream_id.unwrap(), None)
            .await
            .unwrap();
        catalog.complete_mirror_job(job.id).await.unwrap();
        assert_eq!(report.mirrored.len(), 2);

        let listed = catalog.list_upstreams(repo_id).await.unwrap();
        let u = listed.iter().find(|u| u.id == up).unwrap();
        assert_eq!(u.job_status.as_deref(), Some("ready"));

        std::fs::remove_dir_all(&repo).ok();
        std::fs::remove_dir_all(&cas).ok();
    }

    /// A minimal HTTP/1.1 server over a mutable `path → body` map, so the
    /// composer-upstream path can be tested without the network. Counts requests
    /// per path, so a test can assert whether a dist was downloaded.
    struct FixtureServer {
        base: String,
        routes: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
        hits: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
        /// When on, responses carry an `ETag` and a matching `If-None-Match`
        /// gets a 304 (off by default, like a static registry without one).
        etags: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// When set, a request without exactly this `Authorization` is a 401.
        auth: std::sync::Arc<std::sync::Mutex<Option<String>>>,
        /// The `Authorization` each path was last requested with.
        seen_auth:
            std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Option<String>>>>,
    }

    impl FixtureServer {
        fn start() -> Self {
            use std::io::{BufRead as _, BufReader, Write as _};

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let routes = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
                String,
                Vec<u8>,
            >::new()));
            let hits = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
                String,
                usize,
            >::new()));
            let etags = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let auth = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
            let seen_auth =
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
                    String,
                    Option<String>,
                >::new()));
            let (r, h, e) = (routes.clone(), hits.clone(), etags.clone());
            let (wanted_auth, auth_log) = (auth.clone(), seen_auth.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        continue;
                    }
                    // Read the headers (keeping If-None-Match); fixture requests
                    // never carry a body.
                    let mut if_none_match = None;
                    let mut authorization = None;
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("if-none-match") {
                                if_none_match = Some(v.trim().to_owned());
                            } else if k.eq_ignore_ascii_case("authorization") {
                                authorization = Some(v.trim().to_owned());
                            }
                        }
                        line.clear();
                    }
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_owned();
                    *h.lock().unwrap().entry(path.clone()).or_default() += 1;
                    auth_log
                        .lock()
                        .unwrap()
                        .insert(path.clone(), authorization.clone());
                    let required = wanted_auth.lock().unwrap().clone();
                    if required.is_some() && required != authorization {
                        let _ = stream.write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    }
                    let mut body = r.lock().unwrap().get(&path).cloned();
                    let etag = body
                        .as_ref()
                        .filter(|_| e.load(std::sync::atomic::Ordering::SeqCst))
                        .map(|b| format!("\"{}\"", sha1_hex(b)));
                    let head = match &body {
                        Some(_) if etag.is_some() && etag == if_none_match => {
                            body = None;
                            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_owned()
                        }
                        Some(b) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                            b.len(),
                            etag.map(|t| format!("ETag: {t}\r\n")).unwrap_or_default()
                        ),
                        None => {
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        }
                    };
                    let _ = stream.write_all(head.as_bytes());
                    if let Some(b) = body {
                        let _ = stream.write_all(&b);
                    }
                }
            });
            Self {
                base,
                routes,
                hits,
                etags,
                auth,
                seen_auth,
            }
        }

        fn require_auth(&self, value: &str) {
            *self.auth.lock().unwrap() = Some(value.to_owned());
        }

        fn seen_auth(&self, path: &str) -> Option<String> {
            self.seen_auth.lock().unwrap().get(path).cloned().flatten()
        }

        fn enable_etags(&self) {
            self.etags.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn set(&self, path: &str, body: impl Into<Vec<u8>>) {
            self.routes
                .lock()
                .unwrap()
                .insert(path.to_owned(), body.into());
        }

        fn hits(&self, path: &str) -> usize {
            self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
        }
    }

    /// A p2 version entry whose dist lives on the fixture server at `dist_path`.
    fn p2_version(
        server: &FixtureServer,
        name: &str,
        version: &str,
        dist_path: &str,
        shasum: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "name": name,
            "version": version,
            "version_normalized": format!("{version}.0"),
            "type": "library",
            "dist": {
                "type": "zip",
                "url": format!("{}{dist_path}", server.base),
                "shasum": shasum,
            },
        })
    }

    fn p2_document(name: &str, versions: &[serde_json::Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "packages": { name: versions } })).unwrap()
    }

    /// A fresh org + repo + public composer upstream pointing at `server`.
    async fn composer_fixture_repo(
        catalog: &Catalog,
        server: &FixtureServer,
        stem: &str,
    ) -> (Uuid, Uuid) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static C: AtomicU64 = AtomicU64::new(0);
        let slug = format!(
            "{stem}{}x{}",
            std::process::id(),
            C.fetch_add(1, Ordering::Relaxed)
        );
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                &server.base,
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        (repo_id, up)
    }

    /// Packagist publishes `"shasum": ""` for every VCS zipball. There is nothing
    /// to verify, so the version mirrors and records the sha1 of the stored bytes
    /// (which is what Composer then checks against our metadata).
    #[tokio::test]
    async fn composer_dist_with_empty_shasum_records_computed_sha1() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (repo_id, up) = composer_fixture_repo(&catalog, &server, "nosha").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/zipball";
        let zip = b"PK\x03\x04zipball-1.0.0".to_vec();
        server.set("/dist/acme/zipball-1.0.0.zip", zip.clone());
        server.set(
            "/p2/acme/zipball.json",
            p2_document(
                name,
                &[p2_version(
                    &server,
                    name,
                    "1.0.0",
                    "/dist/acme/zipball-1.0.0.zip",
                    "",
                )],
            ),
        );

        let report = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(report.mirrored.len(), 1, "skipped: {:?}", report.skipped);
        assert_eq!(server.hits("/dist/acme/zipball-1.0.0.zip"), 1);

        let versions = catalog.package_versions(repo_id, name).await.unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(
            versions[0].dist_shasum.as_deref(),
            Some(sha1_hex(&zip).as_str())
        );

        std::fs::remove_dir_all(&cas).ok();
    }

    /// A published shasum is still enforced: bytes that don't match it are refused.
    #[tokio::test]
    async fn composer_dist_with_wrong_shasum_is_refused() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (repo_id, up) = composer_fixture_repo(&catalog, &server, "badsha").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/tampered";
        server.set(
            "/dist/acme/tampered-1.0.0.zip",
            b"PK\x03\x04tampered".to_vec(),
        );
        server.set(
            "/p2/acme/tampered.json",
            p2_document(
                name,
                &[p2_version(
                    &server,
                    name,
                    "1.0.0",
                    "/dist/acme/tampered-1.0.0.zip",
                    &sha1_hex(b"something else"),
                )],
            ),
        );

        let err = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ShasumMismatch { .. }), "{err:?}");
        assert!(
            catalog
                .package_versions(repo_id, name)
                .await
                .unwrap()
                .is_empty()
        );

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Re-syncing an unchanged upstream downloads nothing: stored versions are
    /// compared by shasum and counted as unchanged.
    #[tokio::test]
    async fn composer_resync_skips_unchanged_versions_without_downloading() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (_repo_id, up) = composer_fixture_repo(&catalog, &server, "resync").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/stable";
        let zip = b"PK\x03\x04stable-1.0.0".to_vec();
        server.set("/dist/acme/stable-1.0.0.zip", zip.clone());
        server.set(
            "/p2/acme/stable.json",
            p2_document(
                name,
                &[p2_version(
                    &server,
                    name,
                    "1.0.0",
                    "/dist/acme/stable-1.0.0.zip",
                    &sha1_hex(&zip),
                )],
            ),
        );

        let first = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(first.mirrored.len(), 1);
        let second = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert!(second.mirrored.is_empty());
        assert_eq!(second.unchanged, 1);
        assert!(second.conflicts.is_empty());
        assert_eq!(
            server.hits("/dist/acme/stable-1.0.0.zip"),
            1,
            "the unchanged dist is not downloaded again"
        );

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Once mirrored, a version's bytes never change: an upstream that later
    /// serves different bytes for it is reported as a conflict and the stored
    /// version is kept, while genuinely new versions still mirror.
    #[tokio::test]
    async fn composer_upstream_changing_a_version_is_a_conflict() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (repo_id, up) = composer_fixture_repo(&catalog, &server, "frozen").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/frozen";
        let original = b"PK\x03\x04frozen-1.0.0".to_vec();
        server.set("/dist/acme/frozen-1.0.0.zip", original.clone());
        server.set(
            "/p2/acme/frozen.json",
            p2_document(
                name,
                &[p2_version(
                    &server,
                    name,
                    "1.0.0",
                    "/dist/acme/frozen-1.0.0.zip",
                    &sha1_hex(&original),
                )],
            ),
        );
        mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();

        // Upstream rebuilds 1.0.0 with different bytes, and releases 1.1.0.
        let rebuilt = b"PK\x03\x04frozen-1.0.0-rebuilt".to_vec();
        let newer = b"PK\x03\x04frozen-1.1.0".to_vec();
        server.set("/dist/acme/frozen-1.0.0.zip", rebuilt.clone());
        server.set("/dist/acme/frozen-1.1.0.zip", newer.clone());
        server.set(
            "/p2/acme/frozen.json",
            p2_document(
                name,
                &[
                    p2_version(
                        &server,
                        name,
                        "1.0.0",
                        "/dist/acme/frozen-1.0.0.zip",
                        &sha1_hex(&rebuilt),
                    ),
                    p2_version(
                        &server,
                        name,
                        "1.1.0",
                        "/dist/acme/frozen-1.1.0.zip",
                        &sha1_hex(&newer),
                    ),
                ],
            ),
        );
        let report = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(report.conflicts.len(), 1, "{report:?}");
        assert_eq!(report.conflicts[0].0, "acme/frozen 1.0.0");
        assert_eq!(report.mirrored.len(), 1);
        assert_eq!(report.mirrored[0].tag, "1.1.0");
        assert_eq!(
            server.hits("/dist/acme/frozen-1.0.0.zip"),
            1,
            "a changed version is detected from metadata, without downloading it"
        );

        let versions = catalog.package_versions(repo_id, name).await.unwrap();
        let v1 = versions.iter().find(|v| v.version == "1.0.0").unwrap();
        assert_eq!(
            v1.dist_shasum.as_deref(),
            Some(sha1_hex(&original).as_str())
        );
        let id = sconce_cas::BlobId::from_bytes(v1.dist_blob_sha256.unwrap());
        assert_eq!(
            store.get(&id).unwrap().unwrap(),
            original,
            "stored bytes kept"
        );

        std::fs::remove_dir_all(&cas).ok();
    }

    /// Without a published shasum (Packagist), the `dist.reference` decides: the
    /// same commit is unchanged, a moved tag is a conflict.
    #[tokio::test]
    async fn composer_without_shasum_compares_dist_reference() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (_repo_id, up) = composer_fixture_repo(&catalog, &server, "ref").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/zipref";
        let path = "/dist/acme/zipref-1.0.0.zip";
        server.set(path, b"PK\x03\x04zipref".to_vec());
        let document = |reference: &str| {
            let mut v = p2_version(&server, name, "1.0.0", path, "");
            v["dist"]["reference"] = serde_json::json!(reference);
            p2_document(name, &[v])
        };

        server.set("/p2/acme/zipref.json", document("aaaa"));
        let first = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(first.mirrored.len(), 1);

        let same = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(same.unchanged, 1);
        assert!(same.conflicts.is_empty());

        server.set("/p2/acme/zipref.json", document("bbbb"));
        let moved = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(moved.conflicts.len(), 1, "{moved:?}");
        assert_eq!(server.hits(path), 1);

        std::fs::remove_dir_all(&cas).ok();
    }

    /// A mirrored version records its dist path on the upstream, so it can be
    /// served there for existing lock files — including versions stored before
    /// the path was tracked, which a re-sync backfills without downloading.
    #[tokio::test]
    async fn composer_mirror_records_and_backfills_upstream_dist_path() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let (repo_id, up) = composer_fixture_repo(&catalog, &server, "path").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/paths";
        let new_zip = b"PK\x03\x04paths-1.1.0".to_vec();
        let old_zip = b"PK\x03\x04paths-1.0.0".to_vec();
        server.set("/packages/acme/paths-1.1.0.zip", new_zip.clone());
        server.set(
            "/p2/acme/paths.json",
            p2_document(
                name,
                &[
                    p2_version(
                        &server,
                        name,
                        "1.0.0",
                        "/packages/acme/paths-1.0.0.zip",
                        &sha1_hex(&old_zip),
                    ),
                    p2_version(
                        &server,
                        name,
                        "1.1.0",
                        "/packages/acme/paths-1.1.0.zip",
                        &sha1_hex(&new_zip),
                    ),
                ],
            ),
        );

        // 1.0.0 was mirrored before paths were tracked: stored, but no path.
        let blob = store.put(&old_zip).unwrap();
        catalog.upsert_blob(blob.as_bytes(), 1).await.unwrap();
        let pid = catalog
            .upsert_package(repo_id, name, "composer", None, Visibility::Public)
            .await
            .unwrap();
        catalog
            .upsert_package_version(
                pid,
                "1.0.0",
                "1.0.0.0",
                "stable",
                &serde_json::json!({ "name": name }),
                Some(blob.as_bytes()),
                Some(&sha1_hex(&old_zip)),
                None,
                None,
            )
            .await
            .unwrap();

        let report = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(report.unchanged, 1);
        assert_eq!(report.mirrored.len(), 1);
        assert_eq!(server.hits("/packages/acme/paths-1.0.0.zip"), 0);

        for (path, zip) in [
            ("packages/acme/paths-1.0.0.zip", &old_zip),
            ("packages/acme/paths-1.1.0.zip", &new_zip),
        ] {
            let (found, sha) = catalog
                .dist_by_upstream_path(repo_id, path)
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("{path} recorded"));
            assert_eq!(found, name);
            assert_eq!(sha, *sconce_cas::BlobId::of(zip).as_bytes());
        }

        std::fs::remove_dir_all(&cas).ok();
    }

    #[test]
    fn upstream_relative_path_only_for_dists_on_the_upstream() {
        let base = "https://repo.mage-os.org";
        assert_eq!(
            upstream_relative_path(
                base,
                "https://repo.mage-os.org/packages/mage-os/module-catalog-1.0.0.zip"
            )
            .as_deref(),
            Some("packages/mage-os/module-catalog-1.0.0.zip")
        );
        assert_eq!(
            upstream_relative_path(base, "https://repo.mage-os.org/dist/a/b.zip?token=x")
                .as_deref(),
            Some("dist/a/b.zip")
        );
        // Another host, or a host that merely starts with the base, is not ours.
        assert_eq!(
            upstream_relative_path(base, "https://api.github.com/repos/a/b/zipball/c"),
            None
        );
        assert_eq!(
            upstream_relative_path(base, "https://repo.mage-os.org.evil/x.zip"),
            None
        );
        assert_eq!(
            upstream_relative_path(base, "https://repo.mage-os.org/"),
            None
        );
    }

    #[test]
    fn tag_digest_peels_annotated_tags_and_ignores_order() {
        let a = "1111\trefs/tags/v1.0.0\n2222\trefs/tags/v1.1.0\n3333\trefs/tags/v1.1.0^{}\n";
        let b = "3333\trefs/tags/v1.1.0^{}\n2222\trefs/tags/v1.1.0\n1111\trefs/tags/v1.0.0\n";
        assert_eq!(
            digest_ls_remote(a),
            digest_ls_remote(b),
            "order does not matter"
        );
        // A lightweight tag on the same commit is the same version.
        let light = "1111\trefs/tags/v1.0.0\n3333\trefs/tags/v1.1.0\n";
        assert_eq!(digest_ls_remote(a), digest_ls_remote(light));
        let moved = "1111\trefs/tags/v1.0.0\n4444\trefs/tags/v1.1.0\n";
        assert_ne!(
            digest_ls_remote(a),
            digest_ls_remote(moved),
            "a moved tag is a change"
        );
        assert_ne!(
            digest_ls_remote(a),
            digest_ls_remote("1111\trefs/tags/v1.0.0\n")
        );
    }

    /// A git-mirrored version keeps the commit it was first built from: a moved
    /// tag is recorded as a conflict and serves the original, and the conflict
    /// clears once the tag points back. A version stored before commits were
    /// kept gets its commit filled in when its bytes still match.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn git_mirrored_versions_stay_put_when_a_tag_moves() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("gfrz{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let name = format!("acme/frz-{}", std::process::id());
        let dir = fixture_repo(&name);
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up_id = catalog
            .create_upstream(
                repo_id,
                "git",
                &dir.to_string_lossy(),
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        let stored = |v: &'static str| {
            let catalog = catalog.clone();
            let name = name.clone();
            async move { catalog.stored_dists(repo_id, &name).await.unwrap()[v].clone() }
        };
        let rev = |r: &str| {
            let out = Command::new("git")
                .args(["rev-parse", &format!("{r}^{{commit}}")])
                .current_dir(&dir)
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };

        let report = mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        assert_eq!(report.mirrored.len(), 2, "{report:?}");
        let original = stored("1.0.0.0").await;
        assert_eq!(original.reference.as_deref(), Some(rev("v1.0.0").as_str()));
        let original_commit = rev("v1.0.0");

        // Unchanged tags are recognised by commit, without re-archiving.
        let report = mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        assert!(
            report.mirrored.is_empty() && report.conflicts.is_empty(),
            "{report:?}"
        );
        assert_eq!(report.unchanged, 2);

        // Move v1.0.0 onto a commit with other content.
        std::fs::write(dir.join("src/Lib.php"), b"<?php // changed\n").unwrap();
        git(&dir, &["commit", "-qam", "rewrite"]);
        git(&dir, &["tag", "-f", "v1.0.0"]);
        let report = mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        assert_eq!(
            report.conflicts,
            vec![(format!("{name} v1.0.0"), TAG_MOVED.to_owned())]
        );
        assert_eq!(
            stored("1.0.0.0").await,
            original,
            "the stored version stands"
        );
        let conflicts = catalog.version_conflicts(repo_id).await.unwrap();
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert_eq!(conflicts[0].package, name);
        assert_eq!(conflicts[0].version, "v1.0.0");
        assert_eq!(conflicts[0].reason, TAG_MOVED);
        assert_eq!(
            conflicts[0].upstream.as_deref(),
            Some(&*dir.to_string_lossy())
        );

        // Point it back: the conflict clears.
        git(&dir, &["tag", "-f", "v1.0.0", &original_commit]);
        let report = mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        assert!(report.conflicts.is_empty(), "{report:?}");
        assert!(catalog.version_conflicts(repo_id).await.unwrap().is_empty());

        // A version from before commits were kept: same bytes → commit recorded.
        let before = stored("1.1.0.0").await;
        let package_id = catalog
            .upsert_package(repo_id, &name, "git", None, Visibility::Public)
            .await
            .unwrap();
        catalog
            .upsert_package_version(
                package_id,
                "v1.1.0",
                "1.1.0.0",
                "stable",
                &serde_json::json!({"name": name}),
                None,
                before.shasum.as_deref(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(stored("1.1.0.0").await.reference, None);
        let report = mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        assert!(report.conflicts.is_empty(), "{report:?}");
        assert_eq!(stored("1.1.0.0").await.reference, before.reference);

        std::fs::remove_dir_all(&cas).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The scheduler's git check: an upstream never mirrored has changed; after
    /// a mirror it hasn't, until a tag is added or moved.
    #[tokio::test]
    async fn git_upstream_changes_until_mirrored_then_on_a_new_or_moved_tag() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let slug = format!("gchk{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let name = format!("acme/chk-{}", std::process::id());
        let dir = fixture_repo(&name);
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();
        let up_id = catalog
            .create_upstream(
                repo_id,
                "git",
                &dir.to_string_lossy(),
                Visibility::Public,
                None,
                None,
                "basic",
            )
            .await
            .unwrap();
        let changed = |refs: Option<String>| {
            let catalog = catalog.clone();
            async move {
                let up = catalog.get_upstream(up_id).await.unwrap().unwrap();
                git_upstream_changed(&up, refs.as_deref(), None).unwrap()
            }
        };

        assert!(changed(None).await, "never mirrored");
        mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        let refs = catalog.upstream_synced_refs(up_id).await.unwrap();
        assert!(refs.is_some(), "the mirror records what it saw");
        assert!(!changed(refs.clone()).await, "nothing changed since");

        // An annotated tag for a new version.
        std::fs::write(
            dir.join("composer.json"),
            serde_json::to_vec(&serde_json::json!({"name": name, "version": "1.2.0"})).unwrap(),
        )
        .unwrap();
        git(&dir, &["commit", "-qam", "v1.2"]);
        git(&dir, &["tag", "-a", "-m", "1.2.0", "v1.2.0"]);
        assert!(changed(refs).await, "a new tag is a change");
        mirror_upstream(&catalog, &store, up_id, None)
            .await
            .unwrap();
        let refs = catalog.upstream_synced_refs(up_id).await.unwrap();
        assert!(
            !changed(refs.clone()).await,
            "the clone's digest matches ls-remote's"
        );

        // Moving an existing tag is a change too.
        git(&dir, &["commit", "-q", "--allow-empty", "-m", "later"]);
        git(&dir, &["tag", "-f", "v1.0.0"]);
        assert!(changed(refs).await, "a moved tag is a change");

        // A new require-list forgets the sync state, so everything is mirrored again.
        catalog
            .set_upstream_requires(
                repo_id,
                up_id,
                &[sconce_catalog::UpstreamRequire::parse("*@1.1").unwrap()],
            )
            .await
            .unwrap();
        assert_eq!(catalog.upstream_synced_refs(up_id).await.unwrap(), None);

        std::fs::remove_dir_all(&cas).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// With an `ETag`, re-syncing an unchanged package is one 304: no parsing,
    /// no download. A changed document is fetched and mirrored again.
    /// A registry that needs a login and lists its packages at `list` (Private
    /// Packagist): the stored credential is sent to the registry, the dists on
    /// it are downloaded, and a dist on another host gets no credential.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn credentialed_registry_with_a_package_list_mirrors() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        let elsewhere = FixtureServer::start();
        let basic = "Basic dG9rZW46czNjcmV0"; // token:s3cret
        server.require_auth(basic);

        let slug = format!("cauth{}", std::process::id());
        catalog.create_org(&slug, None).await.unwrap();
        let repo_id = catalog.create_repo(&slug, "r").await.unwrap();
        let key = SecretKey::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let base = format!("{}/acme", server.base);
        let up = catalog
            .create_upstream(
                repo_id,
                "composer",
                &base,
                Visibility::Public,
                None,
                Some(&key.encrypt(b"token:s3cret")),
                "basic",
            )
            .await
            .unwrap();
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("acme/").unwrap()],
            )
            .await
            .unwrap();

        // packages.json names no packages; list.json does (host-relative URL).
        server.set(
            "/acme/packages.json",
            serde_json::to_vec(&serde_json::json!({
                "packages": [],
                "metadata-url": "/acme/p2/%package%.json",
                "list": "/acme/list.json",
            }))
            .unwrap(),
        );
        // An `acme/` subscription lists only that vendor. This registry
        // ignores `vendor` and lists everything, which must not leak through.
        server.set(
            "/acme/list.json?vendor=acme",
            serde_json::to_vec(&serde_json::json!({
                "packageNames": ["acme/own", "acme/far", "other/skip"]
            }))
            .unwrap(),
        );
        let own_zip = b"PK\x03\x04own-1.0.0".to_vec();
        let far_zip = b"PK\x03\x04far-1.0.0".to_vec();
        server.set("/acme/dists/own-1.0.0.zip", own_zip.clone());
        elsewhere.set("/far-1.0.0.zip", far_zip.clone());
        for (name, dist, zip) in [
            ("acme/own", format!("{base}/dists/own-1.0.0.zip"), &own_zip),
            (
                "acme/far",
                format!("{}/far-1.0.0.zip", elsewhere.base),
                &far_zip,
            ),
        ] {
            let version = serde_json::json!({
                "name": name, "version": "1.0.0", "version_normalized": "1.0.0.0",
                "dist": {"type": "zip", "url": dist, "shasum": sha1_hex(zip)},
            });
            server.set(
                &format!("/acme/p2/{name}.json"),
                p2_document(name, std::slice::from_ref(&version)),
            );
        }
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        // Without the key the credential can't be read.
        assert!(
            mirror_composer_upstream(&catalog, &store, up, None)
                .await
                .is_err()
        );

        let report = mirror_composer_upstream(&catalog, &store, up, Some(&key))
            .await
            .unwrap();
        let mut got: Vec<_> = report.mirrored.iter().map(|m| m.package.as_str()).collect();
        got.sort_unstable();
        assert_eq!(got, ["acme/far", "acme/own"], "{report:?}");
        assert_eq!(
            server.seen_auth("/acme/list.json?vendor=acme").as_deref(),
            Some(basic)
        );
        assert_eq!(server.hits("/acme/list.json"), 0, "never the full list");
        assert_eq!(
            server.seen_auth("/acme/dists/own-1.0.0.zip").as_deref(),
            Some(basic)
        );
        assert_eq!(elsewhere.hits("/far-1.0.0.zip"), 1);
        assert_eq!(
            elsewhere.seen_auth("/far-1.0.0.zip"),
            None,
            "no credential off-origin"
        );

        // A subscription of exact names needs no listing at all.
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("acme/own").unwrap()],
            )
            .await
            .unwrap();
        mirror_composer_upstream(&catalog, &store, up, Some(&key))
            .await
            .unwrap();
        assert_eq!(server.hits("/acme/list.json?vendor=acme"), 1);
        assert_eq!(server.hits("/acme/list.json"), 0);
        assert_eq!(server.hits("/acme/p2/acme/own.json"), 2);

        std::fs::remove_dir_all(&cas).ok();
    }

    #[tokio::test]
    async fn composer_resync_of_an_unchanged_package_is_one_conditional_request() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let catalog = Catalog::connect(&url).await.unwrap();
        catalog.migrate().await.unwrap();
        let server = FixtureServer::start();
        server.enable_etags();
        let (repo_id, up) = composer_fixture_repo(&catalog, &server, "etag").await;
        let cas = unique_temp("cas");
        let store = FsBlobStore::open(&cas).unwrap();

        let name = "acme/etag";
        let zip1 = b"PK\x03\x04etag-1.0.0".to_vec();
        let zip2 = b"PK\x03\x04etag-1.1.0".to_vec();
        server.set("/dist/acme/etag-1.0.0.zip", zip1.clone());
        server.set("/dist/acme/etag-1.1.0.zip", zip2.clone());
        let v1 = p2_version(
            &server,
            name,
            "1.0.0",
            "/dist/acme/etag-1.0.0.zip",
            &sha1_hex(&zip1),
        );
        server.set(
            "/p2/acme/etag.json",
            p2_document(name, std::slice::from_ref(&v1)),
        );

        let first = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(first.mirrored.len(), 1);
        let meta_url = format!("{}/p2/acme/etag.json", server.base);
        assert!(
            catalog
                .upstream_validator(up, &meta_url)
                .await
                .unwrap()
                .is_some(),
            "the ETag is remembered after a complete sync"
        );

        let second = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert!(
            second.mirrored.is_empty() && second.unchanged == 0,
            "304: nothing looked at"
        );
        assert_eq!(server.hits("/p2/acme/etag.json"), 2);
        assert_eq!(server.hits("/dist/acme/etag-1.0.0.zip"), 1);

        let v2 = p2_version(
            &server,
            name,
            "1.1.0",
            "/dist/acme/etag-1.1.0.zip",
            &sha1_hex(&zip2),
        );
        server.set("/p2/acme/etag.json", p2_document(name, &[v1, v2]));
        let third = mirror_composer_package(&catalog, &store, up, name, None)
            .await
            .unwrap();
        assert_eq!(third.mirrored.len(), 1, "the new version is mirrored");
        assert_eq!(third.unchanged, 1);

        // A new require-list forgets the validators.
        catalog
            .set_upstream_requires(
                repo_id,
                up,
                &[sconce_catalog::UpstreamRequire::parse("acme/*").unwrap()],
            )
            .await
            .unwrap();
        assert!(
            catalog
                .upstream_validator(up, &meta_url)
                .await
                .unwrap()
                .is_none()
        );

        std::fs::remove_dir_all(&cas).ok();
    }
}
