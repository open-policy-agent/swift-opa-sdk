# Change Log

All notable changes to this project will be documented in this file. This
project adheres to [Semantic Versioning](http://semver.org/).

## 0.0.7

This release fixes a Swift compiler crash that was breaking Swift 6.3 builds on some platforms. The project's CI workflows now target all of the same platforms and Swift versions that Swift OPA does.


## 0.0.6

This release updates the library to use `swift-opa`'s 0.0.12 `PreparedPolicySet` type, greatly simplifying how bundles are activated and how decisions are created (#71).
It also adds decision logging, following OPA's `decision_logs` configuration (#73, #74), and a number of HTTP client improvements (#72).

### Bundle Activation

 - **Breaking:** Bundles only become active once the full bundle set prepares. A bundle that fails to prepare (an invalid plan, a root conflict with another bundle, a missing builtin) leaves the previously active bundles in place. Its bundle status will report an error (using the new `RuntimeError.Code.bundleActivationError` code) until a new version arrives, or for a bundle roots conflict, until the conflict is cleared.
 - **Breaking:** A bundle set with no IR plans (no policy bundles, or only data bundles) is not active. Data bundles wait for a bundle with IR plans before activating. An update that would leave the active bundle set with no IR plans (for example, a policy bundle built without plans) is rejected, and the previous bundles stay active.
 - **Breaking:** `decision()` throws `RuntimeError(code: .bundleUnpreparedError)` when no bundle set is active yet. It used to throw upstream's `RegoError(code: .noPlansFoundError)`.
 - Decisions evaluate against one prepared policy set, instead of compiling the full bundle set whenever a new query was registered.
 - A bundle update that only changes data reuses the compiled policies.

### Decision Logging

The Swift OPA SDK now supports OPA's [Decision Logging API](https://www.openpolicyagent.org/docs/management-decision-logs)!

This support includes all the features one would expect, including masking and drop policies, and console logging.
Support is also included for "custom decision logger plugins", although with somewhat different plumbing than OPA's architecture.

Notable differences from OPA's decision logger include:
 - `labels.version` reports `swift-opa-sdk-<version>` instead of just a raw version string like OPA uses.
 - The `size` buffering scheme uses an exponential weighted moving average (EWMA) estimator for buffer packing, which performs radically better on many common workloads.

### HTTP Timeouts and Polling

 - **Breaking:** `response_header_timeout_seconds` is now a per-request deadline for response headers (10 seconds by default, 0 or less disables it), and no longer sets the `client_tls` client's read timeout. Long polls get their long polling timeout on top. Unlike Go's `ResponseHeaderTimeout`, the deadline also covers waiting for a pooled connection, connecting, and redirects.
 - **Breaking:** Long polls longer than AsyncHTTPClient's read timeout (90 seconds by default) now get their full wait time. With no `httpClientConfig` or a `.tls` source, we raise the read timeout to cover it. With a `.fixed` or `.configuration` source, set the `read` timeout above the long polling timeout yourself.
 - `response_header_timeout_seconds` also bounds each wait for the next response body chunk, so a bundle server that stalls mid-body fails the fetch with the new `ResponseBodyIdleTimeoutError`. The OAuth2 token request uses a fixed 10 second bound for both.
 - Long-polling bundle and discovery loaders wait out the polling delay after a failed poll, like OPA, instead of retrying at once.

### HTTP Clients

 - **Breaking:** The `OPA.HTTPClientConfigSource` provider closures now take the service the client is intended for, as a new `OPA.ServiceInfo` (its `name` and `config`). A provider that doesn't vary by service can ignore it: `.tls { _ in ... }`.
 - `OPA.HTTPClientConfigSource.resolve(_:clientTLS:service:)` is public, so custom `OPA.HTTPBundleLoader` types resolve client configurations, and share pooled clients, like the built-in loaders. Request bounds, and the longer `read` timeout a long poll needs, stay with the caller.
 - The HTTP client cache also compares `dnsResolver` and `networkFrameworkWaitForConnectivity` when deciding whether a cached client matches a resolved configuration.
 - HTTP clients now pool correctly for TLS configurations with unset PSK providers, instead of being rebuilt on every request.
 - With several concurrent `run()` calls, only the last one to return shuts down the Runtime's cached HTTP clients (`HTTPClientCache.shutdownAll()`), after the final decision log upload.

### Discovery

 - **Breaking:** Discovery always evaluates `data.<decision>` now, just like OPA. `data/x` now queries `data.data.x`.
 - Discovery compiles its bundle once per download, and re-evaluates it without recompiling on a 304 Not Modified.

### Deprecations

The query registration API is deprecated, and the following methods are now no-ops: `addQuery`, `addQueries`, `removeQuery`, `removeQueries`, `queries`, and the `queries:` argument of the `Runtime` initializers.
Queries no longer need registering, since every entrypoint is prepared once when a Runtime's bundles activate. These will be removed in a future release.

### Miscellaneous

 - `decision()` logs each decision at debug level, instead of logging the full result at info level. Decisions are logged after masking has been applied.


## 0.0.5

This release fixes a number of bugs around bundle state management (#68, #69), and introduces a breaking change to the `BundleLoader` protocol.

### Breaking Changes

The `BundleLoader` protocol's `load()` method signature has changed, from `mutating func load() async -> Result<OPA.Bundle, any Swift.Error>` to `mutating func load() async -> OPA.BundleUpdate` (#69).
The `OPA.BundleUpdate` type is an enum with three states:
 - `.downloaded`
 - `.notModified`
 - `.failed`

This change allowed simplifying the state management around bundles in several places, and should be a mostly mechanical refactoring for existing library users.
It also has the benefit of allowing `BundleLoader` implementing types to no longer need to locally cache the last-known good bundle, which was an issue for the HTTP-based bundle loaders.

### Miscellaneous

 - Runtime: Improve logging around ConfigProvider initialization failures (#67) authored by @philipaconrad


## 0.0.4

This release introduces our new [DocC documentation generation](https://www.swift.org/documentation/docc/) setup, and includes some minor improvements to the `Runtime`'s error types.

### Miscellaneous

 - README: Add SPI badges for Swift version and platform support. (#64) authored by @philipaconrad
 - builtins: Drop SDK impl of YAML builtins, use upstream's impl. (#62) authored by @philipaconrad
 - ci: Add Github Actions caching + CI makefile targets. (#60) authored by @philipaconrad
 - Runtime: Improve error types and codes for handling. (#59) authored by @philipaconrad


## 0.0.3

This release fixes several bugs around bundle loading and error handling, and adds HTTP client caching to the `Runtime` for better connection reuse during bundle loading.

### HTTP connection reuse across bundle polls

HTTP-based bundle loaders now share a per-service cache of long-lived `HTTPClient`s (`OPA.HTTPClientCache`), so that TCP/TLS connections stay warm across polls and are reused when fetching bundles from the same service. Previously every `load()` call built a fresh `HTTPClient` and tore it down immediately after the call, paying a new TCP + TLS handshake on every poll.

Cached clients are keyed by service and validated on each load against the resolved `HTTPClient.Configuration`. A changed configuration (for example, a rotated certificate) transparently evicts and rebuilds the client. Closure-based config sources (`.tls` / `.configuration`) are pooled too, as long as the configuration they return is unchanged between loads.

New manual controls on `OPA.Runtime` let you force a rebuild after an out-of-band change to the HTTP config:

- `evictCachedHTTPClient(forService:)`
- `evictAllCachedHTTPClients()`

Note: the OAuth2 token request is not yet pooled (it still uses a one-off `HTTPClient`).

### Breaking API changes

The `OPA.HTTPBundleLoader` protocol initializers gained a required `httpClientCache: OPA.HTTPClientCache?` parameter (on both the bundle and the discovery initializer). Types conforming to `OPA.HTTPBundleLoader` must add this parameter to their initializers.

The more basic `OPA.BundleLoader` protocol is unchanged, so custom non-HTTP bundle loaders are unaffected.

### Miscellaneous

 - Runtime: Fix bundle loading / config provider error comparison logic. (#55) authored by @philipaconrad
 - Runtime+ConfigProvider: Expose `pollingConfig` in the protocol. (#54) authored by @philipaconrad
 - Runtime: Add `HTTPClient` caching for connection pooling. (#53) authored by @philipaconrad
 - SwiftOPASDK: Export symbols in main library product + fix README examples (#52) authored by @philipaconrad
 - fix(README): Update the supported bundle loader authentication options. (#51) authored by @philipaconrad
 - fix(bundles): Prevent path traversal attacks. (#50) authored by @philipaconrad


## 0.0.2

This release includes bugfixes, as well as some powerful new functionality for configuring bundle loaders.

### Breaking API changes

The `httpClientConfig:` parameter on `OPA.Runtime.init`, `OPA.DiscoveryConfigProvider.init`, `OPA.RESTClientBundleLoader.init`, and the `OPA.HTTPBundleLoader` protocol requirements changed type from `HTTPClient.Configuration?` to the new `OPA.HTTPClientConfigSource?` type.

If you were using that parameter previously with a config value, you can wrap it with the `.fixed` enum case constructor: `httpClientConfig: .fixed(myConfiguration)`.

### Bundle loading: closure-based HTTP client / TLS configuration

`OPA.HTTPClientConfigSource` supports two ways to use closures to control your TLS or HTTPClient configuration:

- `.tls(OPA.TLSConfigurationProvider)`: `@Sendable () async throws -> TLSConfiguration`.
  The result becomes the `tlsConfiguration` value of the global default HTTP client config that the loader will use.
- `.configuration(OPA.HTTPClientConfigurationProvider)`: `@Sendable () async throws -> HTTPClient.Configuration`.
  Supplies the whole configuration the loader should use.

This makes rotating mTLS identities much easier: before this change, TLS material could only be supplied as a fixed value at construction, or read from cert/key file paths on disk via `credentials.client_tls`.

Other notes:

- TLS/Config results are used verbatim.
- If the TLS/Config provider closure throws, that `load()` call will fail, and be retried later.
- If using closure config sources, that closure owns all TLS configuration for the Runtime.
- The OAuth2 token request still builds its own `HTTPClient` from the global default http client config, so it cannot be configured this way yet.

### Miscellaneous

 - fix(runtime): Plumb custom headers through to spawned bundle loaders. (#47) by @philipaconrad
 - feat(bundles): Add `Accept` header for IR-format bundles. (#46) by @philipaconrad
deps: Update to Swift Crypto 5.0.0 (#45) by @philipaconrad


## 0.0.1
### Swift OPA SDK Runtime

The `SwiftOPASDK` library provides a high-level OPA policy runtime built on top of the [swift-opa](https://github.com/open-policy-agent/swift-opa) [Rego IR](https://www.openpolicyagent.org/docs/ir) evaluator.
The `Runtime` type manages the full lifecycle of an OPA agent: loading bundles, refreshing them on schedule, applying configuration updates through the [Discovery API](https://www.openpolicyagent.org/docs/management-discovery), and exposing a simple evaluation interface to callers.

### Config management

The SDK provides types for parsing and validating OPA's `config.yaml` format.
The config types enforce required fields, fill in the same defaults as OPA, and provides descriptive errors for invalid configurations.

### Bundle loading: HTTP sources

The `Runtime` type supports loading bundles from HTTP/HTTPS bundle sources declared
in OPA configs.

It supports parallel bundle fetching from multiple configured sources, as well as the `ETag` and `If-None-Match` header system to avoid redundant downloads.
Long-polling is also supported.

The only supported authentication methods at this time are:
 - [Bearer auth](https://www.openpolicyagent.org/docs/configuration#bearer-token)
 - [Basic OAuth2 auth](https://www.openpolicyagent.org/docs/configuration#oauth2-client-credentials)
 - [ClientTLS auth](https://www.openpolicyagent.org/docs/configuration#client-tls-certificate)

### Discovery

The Swift OPA SDK implements OPA's [Discovery API](https://www.openpolicyagent.org/docs/management-discovery) as a `ConfigProvider` type.
This allows a Runtime instance to start with a minimal bootstrap configuration, and then fetch down the full configuration from a remote server at runtime.

### RegoExtensions: custom builtin support

The `RegoExtensions` library target allows callers to extend the OPA evaluator
with custom builtin functions implemented in Swift. The SDK ships YAML
encoding/decoding builtins (`yaml.marshal`, `yaml.unmarshal`, `yaml.is_valid`)
by default, using the [Yams](https://github.com/jpsim/Yams) library.
