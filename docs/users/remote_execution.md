---
id: remote_execution
title: Remote Execution
---

Buck2 can use services that expose
[Bazel's remote execution API](https://github.com/bazelbuild/remote-apis) in
order to run actions remotely.

Buck2 projects have been successfully tested for remote execution against
[EngFlow](https://www.engflow.com/),
[BuildBarn](https://github.com/buildbarn/bb-remote-execution) and
[BuildBuddy](https://www.buildbuddy.io). Sample project configurations for those
providers are available under
[examples/remote_execution](https://github.com/facebook/buck2/tree/main/examples/remote_execution).

## RE configuration in `.buckconfig`

Configuration for remote execution can be found under `[buck2_re_client]` in
`.buckconfig`.

Keys supported include:

- `engine_address` - address to your RE's engine.
- `action_cache_address` - address to your action cache endpoint.
- `cas_address` - address to your content-addressable storage (CAS) endpoint.
- `tls_ca_certs` - path to a CA certificates bundle. This must be PEM-encoded.
  If none is set, a default bundle will be used. This path contains environment
  variables using shell interpolation syntax (i.e. $VAR). They will be
  substituted before reading the file.
- `tls_client_cert` - path to a client certificate (and intermediate chain), as
  well as its associated private key. This must be PEM-encoded. This path can
  contain environment variables using shell interpolation syntax (i.e. $VAR).
  They will be substituted before reading the file.
- `http_headers` - HTTP headers to inject in all requests to RE. This is a
  comma-separated list of `Header: Value` pairs. Minimal validation of those
  headers is done here. This can contain environment variables using shell
  interpolation syntax ($VAR). They will be substituted before reading the file.
- `credential_helper` - programs that provide credentials for requests to RE.
  See [Credential helpers](#credential-helpers).
- `instance_name` - an instance name to pass on execution, action cache, and CAS
  requests.

### Credential helpers

Headers in `http_headers` are fixed when the Buck2 daemon starts. If your RE
service uses tokens that expire, configure a credential helper instead. Buck2
runs it to get a token, and again when it needs a new one, including in the
middle of a build. Buck2 uses the same
[protocol](https://github.com/EngFlow/credential-helper-spec) as Bazel's
`--credential_helper`, so a helper written for Bazel works with Buck2.

```ini
[buck2_re_client]
credential_helper = *.example.com=%workspace%/tools/credential-helper
```

- `credential_helper` - a comma-separated list of `path` or `scope=path`.
  - The path is absolute, starts with `%workspace%` (the project root), or is a
    name to look up in `PATH`. It can contain environment variables using shell
    interpolation syntax ($VAR).
  - The scope is a domain name. With a leading `*.`, it includes the domain and
    all its subdomains. The helper with the most specific scope is used, and one
    without a scope is used for hosts that no other scope covers.
- `credential_helper_timeout_secs` - how long the helper has to answer. The
  default is 10.
- `credential_helper_cache_duration_secs` - how long to use credentials for if
  the helper does not say when they expire. The default is 1800 (30 minutes).
  Set this to less than the lifetime of your tokens.

Buck2 runs the helper with the argument `get` and writes a request to its stdin:

```json
{ "uri": "https://re.example.com/build.bazel.remote.execution.v2.Execution" }
```

The helper prints the headers to send and, optionally, when they expire:

```json
{
  "headers": { "Authorization": ["Bearer <token>"] },
  "expires": "2030-01-01T00:00:00Z"
}
```

These headers replace those of the same name in `http_headers`. If the server
rejects the credentials, with the gRPC status `UNAUTHENTICATED` or the HTTP
status 401, Buck2 runs the helper again and retries. If it rejects new
credentials twice in a row, the request fails. If the helper exits with an
error, requests to RE fail with what it wrote to stderr.

The helper runs in the project root with the environment of the Buck2 daemon,
which is that of the command that started the daemon. After changing an
environment variable that the helper reads, run `buck2 kill`.

Buck2 uses `SHA256` for all its hashing by default. If your RE engine requires
something else, this can be configured in `.buckconfig` as follows:

```ini
[buck2]
# Accepts BLAKE3, SHA1, or SHA256
digest_algorithms = BLAKE3
```

The RE engine and its cache have to support the digest function that Buck2
uses. Buck2 asks them which digest functions they support, and an action fails
when it needs a server that does not list the function.

## RE platform configuration

Next, your build will need an
[execution platform](../concepts/glossary.md#execution-platform)
that specifies how and where actions should be executed. For a sample platform
definition that sets up an execution platform to utilize RE, take a look at the
[EngFlow example](https://github.com/facebook/buck2/blob/main/examples/remote_execution/engflow/platforms/defs.bzl),
[BuildBarn example](https://github.com/facebook/buck2/blob/main/examples/remote_execution/buildbarn/platforms/defs.bzl),
or the
[BuildBuddy example](https://github.com/facebook/buck2/blob/main/examples/remote_execution/buildbuddy/platforms/defs.bzl).

To enable remote execution, configure the following fields in
[CommandExecutorConfig](../api/build/CommandExecutorConfig.md)
as follows:

- `remote_enabled` - set to `True`.
- `local_enabled` - set to `True` if you also want to run actions locally.
- `use_limited_hybrid` - set to `False` unless you want to exclusively run
  remotely when possible.
- `remote_execution_properties` - other additional properties.
  - If the RE engine requires a container image, this can be done by setting
    `container-image` to an image URL, as is done in the example above.
