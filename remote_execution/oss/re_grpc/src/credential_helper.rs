/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! Credentials from an external program that speaks the
//! [credential helper protocol](https://github.com/EngFlow/credential-helper-spec).

use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::SystemTime;

use anyhow::Context as _;
use buck2_re_configuration::Buck2OssReConfiguration;
use dupe::Dupe;
use futures::future::BoxFuture;
use futures::future::FutureExt;
use futures::future::Shared;
use http::HeaderMap;
use http::HeaderName;
use http::HeaderValue;
use serde::Deserialize;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tonic::codegen::StdError;
use tower::Service;

use crate::pool::endpoint_uri;
use crate::pool::substitute_env_vars;

/// Used without a `credential_helper_timeout_secs` in the configuration.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Used without a `credential_helper_cache_duration_secs` in the configuration.
const DEFAULT_CACHE_DURATION: Duration = Duration::from_secs(30 * 60);

/// Upper bound on how long before their expiration credentials are replaced, so that they do not
/// expire on the way to the server.
const MAX_EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// How much of what a failed helper wrote to stderr is reported.
const MAX_STDERR: usize = 4096;

/// Which helper gives the credentials for a host.
#[derive(Debug, Default)]
struct HelperPaths {
    default: Option<PathBuf>,
    hosts: HashMap<String, PathBuf>,
    /// By the domain that they are for, which includes its subdomains.
    domains: HashMap<String, PathBuf>,
}

impl HelperPaths {
    fn new(helpers: &[String], project_root: &Path) -> anyhow::Result<Self> {
        let mut paths = Self::default();
        for helper in helpers {
            paths
                .add(helper, project_root)
                .with_context(|| format!("Invalid `credential_helper`: `{helper}`"))?;
        }
        Ok(paths)
    }

    fn add(&mut self, helper: &str, project_root: &Path) -> anyhow::Result<()> {
        let (scope, path) = match helper.split_once('=') {
            Some((scope, path)) => (Some(scope.trim()), path.trim()),
            None => (None, helper.trim()),
        };
        let path = resolve_path(path, project_root)?;
        let Some(scope) = scope else {
            self.default = Some(path);
            return Ok(());
        };
        let (paths, domain) = match scope.strip_prefix("*.") {
            Some(domain) => (&mut self.domains, domain),
            None => (&mut self.hosts, scope),
        };
        let is_label = |label: &str| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        };
        if !domain.split('.').all(is_label) {
            return Err(anyhow::anyhow!(
                "The scope must be a domain name with an optional leading `*.`"
            ));
        }
        paths.insert(domain.to_ascii_lowercase(), path);
        Ok(())
    }

    /// The helper with the most specific scope that `host` is in.
    fn find(&self, host: &str) -> Option<&Path> {
        let host = host.to_ascii_lowercase();
        let domains = std::iter::successors(Some(host.as_str()), |domain| {
            domain.split_once('.').map(|(_, parent)| parent)
        });
        self.hosts
            .get(&host)
            .or_else(|| {
                domains
                    .into_iter()
                    .find_map(|domain| self.domains.get(domain))
            })
            .or(self.default.as_ref())
            .map(PathBuf::as_path)
    }
}

fn resolve_path(path: &str, project_root: &Path) -> anyhow::Result<PathBuf> {
    let path = substitute_env_vars(path)?;
    if let Some(relative) = path.strip_prefix("%workspace%") {
        return Ok(project_root.join(relative.trim_start_matches(['/', '\\'])));
    }
    let path = PathBuf::from(path);
    if path.as_os_str().is_empty() {
        return Err(anyhow::anyhow!("The path is empty"));
    }
    if !path.is_absolute() && path.components().count() > 1 {
        return Err(anyhow::anyhow!(
            "The path must be absolute, start with `%workspace%`, or be a name to look up in `PATH`"
        ));
    }
    Ok(path)
}

#[derive(Deserialize)]
struct GetCredentialsResponse {
    headers: Option<HashMap<String, Vec<String>>>,
    expires: Option<String>,
}

struct Credentials {
    headers: HeaderMap,
    /// When to get new ones.
    renew_at: SystemTime,
    /// Whether the server took them, which makes a later rejection mean that they expired.
    accepted: AtomicBool,
    /// Whether the server rejected them. They are not used again.
    rejected: AtomicBool,
    /// Whether they were made because the server rejected the ones before them.
    is_replacement: bool,
}

impl Credentials {
    fn parse(stdout: &[u8], now: SystemTime, cache_duration: Duration) -> anyhow::Result<Self> {
        // The output has secrets in it, which `serde_json` errors and the errors of invalid
        // header values must not reveal.
        let response: GetCredentialsResponse = serde_json::from_slice(stdout).map_err(|e| {
            anyhow::anyhow!(
                "Its output is not a valid response (line {}, column {})",
                e.line(),
                e.column()
            )
        })?;

        let mut headers = HeaderMap::new();
        for (name, values) in response.headers.unwrap_or_default() {
            let header = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("Invalid header name `{name}`"))?;
            for value in values {
                let mut value = HeaderValue::from_str(&value)
                    .with_context(|| format!("Invalid value of header `{name}`"))?;
                value.set_sensitive(true);
                headers.append(header.clone(), value);
            }
        }

        let renew_at = match response.expires.as_deref() {
            None | Some("") => now + cache_duration,
            Some(expires) => {
                let timestamp: prost_types::Timestamp =
                    expires.parse().ok().with_context(|| {
                        format!("`expires` is not an RFC 3339 timestamp: `{expires}`")
                    })?;
                let expires = SystemTime::try_from(timestamp)
                    .ok()
                    .context("`expires` is out of range")?;
                let lifetime = expires.duration_since(now).unwrap_or_default();
                now + (lifetime - (lifetime / 10).min(MAX_EXPIRY_MARGIN))
            }
        };

        Ok(Self {
            headers,
            renew_at,
            accepted: AtomicBool::new(false),
            rejected: AtomicBool::new(false),
            is_replacement: false,
        })
    }

    fn is_usable(&self) -> bool {
        !self.rejected.load(Ordering::Relaxed) && SystemTime::now() < self.renew_at
    }

    /// Whether to try a request again that the server rejected with these credentials. New ones
    /// that the server never took get one replacement, as a helper can give a token that is no
    /// longer valid. If the server rejects that too, the helper has the wrong credentials.
    fn should_replace(&self) -> bool {
        self.accepted.load(Ordering::Relaxed) || !self.is_replacement
    }
}

/// Runs `helper` for the credentials of requests to `uri`.
async fn run_helper(
    helper: &Path,
    project_root: &Path,
    uri: &str,
    timeout: Duration,
    cache_duration: Duration,
) -> anyhow::Result<Credentials> {
    let run = async {
        let mut child = tokio::process::Command::new(helper)
            .arg("get")
            .current_dir(project_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("Could not start it")?;
        let stdin = child.stdin.take();
        let request = serde_json::json!({ "uri": uri }).to_string();
        let write = async move {
            if let Some(mut stdin) = stdin {
                // A helper does not have to read its input.
                let _ignored = stdin.write_all(request.as_bytes()).await;
            }
        };
        let ((), output) = tokio::join!(write, child.wait_with_output());
        output.context("Could not read its output")
    };
    let output = tokio::time::timeout(timeout, run)
        .await
        .with_context(|| format!("It did not finish in {timeout:?}"))??;
    if !output.status.success() {
        let stderr = &output.stderr[..output.stderr.len().min(MAX_STDERR)];
        return Err(anyhow::anyhow!(
            "It failed with {}. stderr: {}",
            output.status,
            String::from_utf8_lossy(stderr).trim()
        ));
    }
    Credentials::parse(&output.stdout, SystemTime::now(), cache_duration)
}

/// There are no credentials for a request, which was not sent: the configuration of the helper or
/// the helper itself has to change.
#[derive(Error, Debug, Clone)]
#[error("{0}")]
pub struct CredentialHelperError(String);

/// A server rejected credentials that should be replaced. They are not used again, so another
/// attempt at the request gets new ones.
#[derive(Error, Debug)]
#[error("The server did not accept the credentials")]
pub(crate) struct RejectedCredentials {
    // The code and the message of this are those of the `tonic::Status` that tonic makes of the
    // whole error.
    source: tonic::Status,
}

type Lookup = Shared<BoxFuture<'static, Result<Arc<Credentials>, CredentialHelperError>>>;

/// The configured credential helpers and the credentials that they gave.
pub(crate) struct CredentialHelpers {
    paths: HelperPaths,
    project_root: PathBuf,
    timeout: Duration,
    cache_duration: Duration,
    /// By the URI that they are for.
    cache: Mutex<HashMap<String, Lookup>>,
}

impl CredentialHelpers {
    /// `None` if there are no helpers in the configuration.
    pub(crate) fn new(
        opts: &Buck2OssReConfiguration,
        project_root: &Path,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        if opts.credential_helper.is_empty() {
            return Ok(None);
        }
        let seconds = |secs: Option<u64>, default| secs.map_or(default, Duration::from_secs);
        Ok(Some(Arc::new(Self {
            paths: HelperPaths::new(&opts.credential_helper, project_root)
                .map_err(|e| CredentialHelperError(format!("{e:#}")))?,
            project_root: project_root.to_owned(),
            timeout: seconds(opts.credential_helper_timeout_secs, DEFAULT_TIMEOUT),
            cache_duration: seconds(
                opts.credential_helper_cache_duration_secs,
                DEFAULT_CACHE_DURATION,
            ),
            cache: Mutex::default(),
        })))
    }

    /// The credentials for requests to `uri`. All that ask at the same time share one run of the
    /// helper, and its failure.
    async fn get(
        &self,
        helper: &Path,
        uri: &str,
    ) -> Result<Arc<Credentials>, CredentialHelperError> {
        let lookup = {
            let mut cache = self.cache.lock().unwrap();
            let cached = cache.get(uri);
            let usable = cached.filter(|lookup| match lookup.peek() {
                None => true,
                Some(Ok(credentials)) => credentials.is_usable(),
                Some(Err(_)) => false,
            });
            match usable {
                Some(lookup) => lookup.clone(),
                None => {
                    let is_replacement = cached
                        .and_then(|lookup| lookup.peek()?.as_ref().ok())
                        .is_some_and(|credentials| credentials.rejected.load(Ordering::Relaxed));
                    let lookup = self.start(helper.to_owned(), uri.to_owned(), is_replacement);
                    cache.insert(uri.to_owned(), lookup.clone());
                    lookup
                }
            }
        };
        lookup.await
    }

    fn start(&self, helper: PathBuf, uri: String, is_replacement: bool) -> Lookup {
        let (timeout, cache_duration) = (self.timeout, self.cache_duration);
        // A task, so that it goes on when the request that started it is cancelled.
        let task = tokio::spawn({
            let (helper, uri) = (helper.clone(), uri.clone());
            let project_root = self.project_root.clone();
            async move { run_helper(&helper, &project_root, &uri, timeout, cache_duration).await }
        });
        async move {
            let result = task.await.map_err(anyhow::Error::from).flatten();
            match result {
                Ok(credentials) => Ok(Arc::new(Credentials {
                    is_replacement,
                    ..credentials
                })),
                Err(e) => {
                    let helper = helper.display();
                    Err(CredentialHelperError(format!(
                        "Failed to get credentials for `{uri}` from helper `{helper}`: {e:#}"
                    )))
                }
            }
        }
        .boxed()
        .shared()
    }
}

/// The helper for one server.
struct ServerHelper {
    helpers: Arc<CredentialHelpers>,
    path: PathBuf,
    /// `https://`, the host, and the port unless it is that of HTTPS.
    origin: String,
}

impl ServerHelper {
    /// The URI that a helper is given for a request. Existing helpers expect it in this form:
    /// the service without the method, and `https` with or without TLS.
    fn uri_of<B>(&self, request: &http::Request<B>) -> String {
        let path = request.uri().path();
        let service = path.rsplit_once('/').map_or(path, |(service, _)| service);
        format!("{}{service}", self.origin)
    }
}

/// Gives requests to one server the credentials for it.
#[derive(Clone, Dupe)]
pub(crate) struct ServerCredentials(Option<Arc<ServerHelper>>);

impl ServerCredentials {
    pub(crate) fn new(
        helpers: Option<&Arc<CredentialHelpers>>,
        address: &str,
    ) -> anyhow::Result<Self> {
        let Some(helpers) = helpers else {
            return Ok(Self(None));
        };
        let uri = endpoint_uri(address, true)?;
        let host = uri.host().context("The address has no host")?;
        let Some(path) = helpers.paths.find(host) else {
            return Ok(Self(None));
        };
        let origin = match uri.port_u16() {
            None | Some(443) => format!("https://{host}"),
            Some(port) => format!("https://{host}:{port}"),
        };
        Ok(Self(Some(Arc::new(ServerHelper {
            helpers: helpers.dupe(),
            path: path.to_owned(),
            origin,
        }))))
    }

    pub(crate) fn wrap<S>(&self, inner: S) -> WithCredentials<S> {
        WithCredentials {
            inner,
            credentials: self.dupe(),
        }
    }
}

/// A gRPC channel whose requests have the credentials for the server.
#[derive(Clone)]
pub(crate) struct WithCredentials<S> {
    inner: S,
    credentials: ServerCredentials,
}

impl<S, B, R> Service<http::Request<B>> for WithCredentials<S>
where
    S: Service<http::Request<B>, Response = http::Response<R>> + Clone + Send + 'static,
    S::Error: Into<StdError>,
    S::Future: Send,
    B: Send + 'static,
{
    type Response = S::Response;
    type Error = StdError;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        let Some(server) = self.credentials.0.dupe() else {
            return self
                .inner
                .call(request)
                .map(|r| r.map_err(Into::into))
                .boxed();
        };
        // The service that is ready is the one to call, and not its clone.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        async move {
            let uri = server.uri_of(&request);
            let credentials = server.helpers.get(&server.path, &uri).await?;
            for name in credentials.headers.keys() {
                request.headers_mut().remove(name);
            }
            for (name, value) in &credentials.headers {
                request.headers_mut().append(name, value.clone());
            }

            let response = inner.call(request).await.map_err(Into::into)?;
            let Some(status) = rejection(&response) else {
                credentials.accepted.store(true, Ordering::Relaxed);
                return Ok(response);
            };
            credentials.rejected.store(true, Ordering::Relaxed);
            if credentials.should_replace() {
                Err(RejectedCredentials { source: status }.into())
            } else {
                Err(status.into())
            }
        }
        .boxed()
    }
}

/// The status of a response from a server, or a proxy in front of it, that did not accept the
/// credentials.
fn rejection<R>(response: &http::Response<R>) -> Option<tonic::Status> {
    if response.status() == http::StatusCode::UNAUTHORIZED {
        return Some(tonic::Status::unauthenticated(
            "The server answered with HTTP status 401",
        ));
    }
    tonic::Status::from_header_map(response.headers())
        .filter(|status| status.code() == tonic::Code::Unauthenticated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(helpers: &[&str]) -> anyhow::Result<HelperPaths> {
        let helpers: Vec<String> = helpers.iter().map(|&helper| helper.to_owned()).collect();
        HelperPaths::new(&helpers, Path::new("/project"))
    }

    fn parse(json: &str) -> anyhow::Result<Credentials> {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        Credentials::parse(json.as_bytes(), now, Duration::from_secs(7))
    }

    /// For how long the credentials are used, which [`parse`] gets at 2001-09-09T01:46:40Z.
    fn used_for(json: &str) -> Duration {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        parse(json).unwrap().renew_at.duration_since(now).unwrap()
    }

    #[test]
    fn test_the_most_specific_scope_wins() {
        let paths = paths(&[
            "fallback",
            "*.example.com=domain",
            "*.eu.example.com=subdomain",
            "RE.eu.example.com=replaced",
            "re.eu.example.com=host",
        ])
        .unwrap();
        for (host, helper) in [
            ("re.eu.example.com", "host"),
            ("RE.EU.example.com", "host"),
            ("a.b.eu.example.com", "subdomain"),
            ("eu.example.com", "subdomain"),
            ("example.com", "domain"),
            ("notexample.com", "fallback"),
            ("localhost", "fallback"),
        ] {
            assert_eq!(paths.find(host), Some(Path::new(helper)), "{host}");
        }
    }

    #[test]
    fn test_a_host_outside_every_scope_has_no_helper() {
        let paths = paths(&["*.example.com=helper"]).unwrap();
        assert_eq!(paths.find("example.org"), None);
    }

    #[test]
    fn test_helper_paths() {
        let path = |helper| anyhow::Ok(paths(&[helper])?.default.unwrap());
        assert_eq!(path("helper").unwrap(), Path::new("helper"));
        assert_eq!(
            path("%workspace%/tools/helper").unwrap(),
            Path::new("/project/tools/helper")
        );
        assert!(path("tools/helper").is_err());
        assert!(path("").is_err());
        assert!(paths(&["=helper"]).is_err());
        assert!(paths(&["*.=helper"]).is_err());
        assert!(paths(&["a.*.com=helper"]).is_err());
        assert!(paths(&["https://example.com=helper"]).is_err());
    }

    #[test]
    fn test_headers_of_a_response() {
        let credentials = parse(
            r#"{"headers": {"Authorization": ["Bearer a"], "x": ["1", "2"], "y": []}, "z": 1}"#,
        )
        .unwrap();
        assert_eq!(credentials.headers["authorization"], "Bearer a");
        let x: Vec<_> = credentials.headers.get_all("x").iter().collect();
        assert_eq!(x, ["1", "2"]);
        assert_eq!(credentials.headers.len(), 3);
        assert!(parse("{}").unwrap().headers.is_empty());
    }

    #[test]
    fn test_credentials_are_renewed_before_they_expire() {
        assert_eq!(used_for("{}"), Duration::from_secs(7));
        assert_eq!(used_for(r#"{"expires": ""}"#), Duration::from_secs(7));
        assert_eq!(
            used_for(r#"{"expires": "2001-09-09T02:46:40Z"}"#),
            Duration::from_secs(3600 - 60)
        );
        assert_eq!(
            used_for(r#"{"expires": "2001-09-09T03:46:50+02:00"}"#),
            Duration::from_secs(9)
        );
        assert_eq!(
            used_for(r#"{"expires": "2001-09-09T01:00:00Z"}"#),
            Duration::ZERO
        );
        assert!(parse(r#"{"expires": "tomorrow"}"#).is_err());
    }

    #[test]
    fn test_errors_do_not_reveal_secrets() {
        for json in [
            r#"{"headers": "hunter2"}"#,
            r#"{"headers": {"authorization": "hunter2"}}"#,
            r#"{"headers": {"authorization": ["hunter2\n"]}}"#,
            r#"hunter2"#,
        ] {
            let error = format!("{:?}", parse(json).err().unwrap());
            assert!(!error.contains("hunter2"), "{error}");
        }
    }
}
