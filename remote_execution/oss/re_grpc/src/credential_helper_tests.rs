/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is dual-licensed under either the MIT license found in the
 * LICENSE-MIT file in the root directory of this source tree or the Apache
 * License, Version 2.0 found in the LICENSE-APACHE file in the root directory
 * of this source tree. You may select, at your option, one of the
 * above-listed licenses.
 */

//! Tests of the client with credential helpers, which are shell scripts here.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use buck2_re_configuration::Buck2OssReConfiguration;
use buck2_re_configuration::HttpHeader;
use futures::TryStreamExt;

use crate::client::REClient;
use crate::client::REClientBuilder;
use crate::credential_helper::CredentialHelperError;
use crate::digest::DigestFunction;
use crate::digest::DigestFunctions;
use crate::error::REClientError;
use crate::error::TCode;
use crate::metadata::RemoteExecutionMetadata;
use crate::request::ExecuteRequest;
use crate::testing::FakeServer;
use crate::testing::digest_of;
use crate::tests::BATCH;
use crate::tests::download;
use crate::tests::missing;
use crate::tests::options;
use crate::tests::upload;

/// Makes an executable script. Another process writes it: a test that starts a process at
/// the time that this one has the file open for writing would make it fail to run.
fn script(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("helper");
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod +x "$0""#,
        ])
        .args([path.as_os_str(), body.as_ref()])
        .status()
        .unwrap();
    assert!(status.success());
    path
}

/// A helper that gives what is in the file `token`, and adds its input to `requests`, both in
/// the project root.
struct Helper {
    dir: tempfile::TempDir,
}

impl Helper {
    fn new(token: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        script(
            dir.path(),
            r#"[ "$1" = get ] || exit 1
echo "$(cat)" >> requests
printf '{"headers": {"Authorization": ["%s"]}}' "$(cat token)""#,
        );
        let helper = Self { dir };
        helper.set_token(token);
        helper
    }

    fn set_token(&self, token: &str) {
        std::fs::write(self.dir.path().join("token"), token).unwrap();
    }

    fn requests(&self) -> Vec<String> {
        let requests = std::fs::read_to_string(self.dir.path().join("requests"));
        requests
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// `helper` is in the project root.
async fn connect_with(address: &str, helper: &Path) -> anyhow::Result<REClient> {
    let project_root = helper.parent().unwrap();
    let name = helper.file_name().unwrap().display();
    let opts = Buck2OssReConfiguration {
        credential_helper: vec![format!("%workspace%/{name}")],
        credential_helper_timeout_secs: Some(5),
        http_headers: vec![HttpHeader {
            key: "authorization".to_owned(),
            value: "configured".to_owned(),
        }],
        ..options(address, address, address)
    };
    let functions = DigestFunctions::new([DigestFunction::Sha256]);
    REClientBuilder::build_and_connect(&opts, functions, project_root).await
}

async fn is_missing(client: &REClient, data: &[u8]) -> anyhow::Result<bool> {
    let digest = digest_of(DigestFunction::Sha256, data);
    Ok(!missing(client, &[&digest]).await?.is_empty())
}

#[tokio::test]
async fn test_requests_share_the_credentials_of_a_service() -> anyhow::Result<()> {
    let server = FakeServer::new(&[DigestFunction::Sha256]);
    server.require_authorization("first");
    let address = server.serve().await;
    let helper = Helper::new("first");
    let client = connect_with(&address, &helper.dir.path().join("helper")).await?;

    let blobs: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i]).collect();
    let results = blobs.iter().map(|blob| is_missing(&client, blob));
    assert_eq!(futures::future::try_join_all(results).await?, [true; 20]);

    let origin = address.replace("grpc://", "https://");
    let uri =
        |service| format!(r#"{{"uri":"{origin}/build.bazel.remote.execution.v2.{service}"}}"#);
    assert_eq!(
        helper.requests(),
        [uri("Capabilities"), uri("ContentAddressableStorage")]
    );
    Ok(())
}

#[tokio::test]
async fn test_credentials_that_expire_are_replaced() -> anyhow::Result<()> {
    for http_401 in [false, true] {
        check_credentials_that_expire(http_401).await?;
    }
    Ok(())
}

async fn check_credentials_that_expire(http_401: bool) -> anyhow::Result<()> {
    let server = FakeServer::new(&[DigestFunction::Sha256]);
    if http_401 {
        server.reject_with_http_401();
    }
    server.require_authorization("first");
    let address = server.serve().await;
    let helper = Helper::new("first");
    let client = connect_with(&address, &helper.dir.path().join("helper")).await?;
    let blob = vec![1; 2 * BATCH];
    let digest = digest_of(DigestFunction::Sha256, &blob);
    let action = digest_of(DigestFunction::Sha256, b"action");
    upload(&client, &[(b"action", &action), (&blob, &digest)]).await?;
    let execute = async || {
        let request = ExecuteRequest {
            action_digest: action.clone(),
            ..Default::default()
        };
        let metadata = RemoteExecutionMetadata::default();
        let events = client.execute_with_progress(&metadata, request).await?;
        events.try_collect::<Vec<_>>().await
    };
    execute().await?;

    helper.set_token("second");
    server.require_authorization("second");

    assert!(is_missing(&client, b"other").await?);
    assert_eq!(download(&client, &[&digest]).await?, [blob]);
    execute().await?;
    Ok(())
}

#[tokio::test]
async fn test_new_credentials_that_do_not_work_are_replaced_once() -> anyhow::Result<()> {
    for http_401 in [false, true] {
        let server = FakeServer::new(&[DigestFunction::Sha256]);
        server.require_authorization("good");
        if http_401 {
            server.reject_with_http_401();
        }
        let address = server.serve().await;
        let helper = Helper::new("good");
        // The first token for every service is stale.
        let path = script(
            helper.dir.path(),
            r#"uri=$(cat)
grep -qF "$uri" requests 2>/dev/null && token=good || token=stale
echo "$uri" >> requests
printf '{"headers": {"Authorization": ["%s"]}}' "$token""#,
        );
        let client = connect_with(&address, &path).await?;
        assert_eq!(helper.requests().len(), 2);
        let blobs: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i]).collect();
        let results = blobs.iter().map(|blob| is_missing(&client, blob));
        assert_eq!(futures::future::try_join_all(results).await?, [true; 20]);
        assert_eq!(helper.requests().len(), 4);
    }
    Ok(())
}

#[tokio::test]
async fn test_credentials_that_never_work_are_an_error() -> anyhow::Result<()> {
    for (http_401, expected) in [
        (false, "Not the right token"),
        (true, "The server answered with HTTP status 401"),
    ] {
        let server = FakeServer::new(&[DigestFunction::Sha256]);
        server.require_authorization("first");
        if http_401 {
            server.reject_with_http_401();
        }
        let address = server.serve().await;
        let helper = Helper::new("wrong");
        let path = helper.dir.path().join("helper");
        let error = connect_with(&address, &path).await.err().unwrap();
        let re_error = error.downcast_ref::<REClientError>().unwrap();
        assert_eq!(re_error.code, TCode::UNAUTHENTICATED);
        let error = format!("{error:#}");
        assert!(error.contains(expected), "{error}");
        assert_eq!(helper.requests().len(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn test_errors_say_what_is_wrong_with_the_helper() -> anyhow::Result<()> {
    let address = FakeServer::new(&[DigestFunction::Sha256]).serve().await;
    let dir = tempfile::tempdir()?;
    for (body, expected) in [
        ("echo 'log in first' >&2; exit 3", "log in first"),
        ("exec sleep 60", "did not finish in 5s"),
        ("echo hello", "not a valid response"),
    ] {
        let helper = script(dir.path(), body);
        let error = connect_with(&address, &helper).await.err().unwrap();
        assert!(error.chain().any(|e| e.is::<CredentialHelperError>()));
        let error = format!("{error:#}");
        assert!(error.contains(expected), "{error}");
        assert!(error.contains(&helper.display().to_string()), "{error}");
    }
    let error = connect_with(&address, Path::new("/no/such/helper")).await;
    let error = format!("{:#}", error.err().unwrap());
    assert!(error.contains("Could not start it"), "{error}");
    Ok(())
}

#[tokio::test]
async fn test_a_helper_does_not_have_to_read_its_input() -> anyhow::Result<()> {
    let server = FakeServer::new(&[DigestFunction::Sha256]);
    server.require_authorization("fixed");
    let address = server.serve().await;
    let dir = tempfile::tempdir()?;
    let helper = script(
        dir.path(),
        r#"echo '{"headers": {"authorization": ["fixed"]}}'"#,
    );
    connect_with(&address, &helper).await?;
    Ok(())
}
