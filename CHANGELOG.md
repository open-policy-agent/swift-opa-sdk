# Change Log

All notable changes to this project will be documented in this file. This
project adheres to [Semantic Versioning](http://semver.org/).

## Unreleased

This release updates the library to use `swift-opa`'s 0.0.12 `PreparedPolicySet` type, greatly simplifying how bundles are activated and how decisions are created.
Bundles now follow OPA's "keep the last good bundles" behavior: a downloaded bundle only becomes active once it prepares successfully alongside the other active bundles.
It also adds decision logging, following OPA's `decision_logs` configuration.

### Decision Logging

 - Each decision, including a failed one, is logged after the bundles' drop and mask policies (`drop_decision`, `mask_decision`) run. Events go to the console (`console`), an upload service (`service`), and a plugin `DecisionLogger` sink (`plugin`), independently, like OPA.
 - Plugin sinks implement the new `OPA.DecisionLogger` protocol, and are passed by name with the new `decisionLogPlugins:` argument of every `Runtime` initializer. A `decision_logs.plugin` needs both an injected sink and a `plugins.<name>` config entry.
 - Uploads support the `size` and `event` buffer types and the `reporting` limits. Events are buffered from init on, and uploaded while `run()` is active.
 - The new `shutdownGracePeriod:` argument of every `Runtime` initializer (`OPA.Runtime.defaultShutdownGracePeriod`, 10 seconds) bounds the decision log uploads when the last `run()` ends. The upload in flight finishes, then the final upload retries until the buffer is empty, and when the period ends, the Runtime cancels what's left. `.zero` cancels the upload in flight and skips the final upload.
 - Uploads size each gzip chunk from a running estimate of the compression ratio, so a chunk is usually compressed about once.
 - In `periodic` trigger mode (the default), uploads run on a timer between `min_delay_seconds` and `max_delay_seconds`. In `immediate` mode, each decision also starts one.
 - The upload service's `response_header_timeout_seconds` bounds each decision log upload like a bundle fetch: it caps the wait for response headers, and then each wait for the next response body chunk. Uploads share the service's pooled HTTP client with its bundle and discovery fetches.
 - The new `triggerDecisionLogUpload()` method uploads the buffered events at once, with or without an active `run()`, and throws `RuntimeError(code: .decisionLogUploadError)` when the upload fails. In `manual` trigger mode, the only other upload is the one final upload of a buffer that a config change replaces (a new upload service or buffer policy), like OPA. When the last `run()` ends, manual mode has no final upload, though the trigger and config change uploads already queued still finish within the grace period. So call it after the last decision until it succeeds before stopping the Runtime.
 - A boot config with an invalid `decision_logs` section makes the `Runtime` initializer throw. A discovered config with one is rejected whole, and the active config stays in place.
 - Events carry the labels `id` (the Runtime's `instanceID`) and `version` (`swift-opa-sdk-<version>`). Generated decision IDs and instance IDs are lowercase UUIDs, like OPA's.
 - With `console` set, each event is logged at info level with the message `Decision Log`, and with `type: openpolicyagent.org/decision_logs` and the event's JSON (`event`) as metadata.

### Breaking Changes

 - Bundles only become active once the full bundle set prepares. A bundle that fails to prepare (an invalid plan, a root conflict with another bundle, a missing builtin) leaves the previously active bundles in place. Its bundle status will report an error (using the new `RuntimeError.Code.bundleActivationError` code) until a new version arrives, or for a bundle roots conflict, until the conflict is cleared.
 - A bundle set with no IR plans (no policy bundles, or only data bundles) is not active. Data bundles wait for a bundle with IR plans before activating. An update that would leave the active bundle set with no IR plans (for example, a policy bundle built without plans) is rejected, and the previous bundles stay active.
 - `decision()` throws `RuntimeError(code: .bundleUnpreparedError)` when no bundle set is active yet. It used to throw upstream's `RegoError(code: .noPlansFoundError)`.
 - Discovery always evaluates `data.<decision>`, like OPA. A `discovery.decision` that starts with `data` is no longer special, so `data/x` now queries `data.data.x`.
 - `response_header_timeout_seconds` is now a per-request deadline for response headers (10 seconds by default, 0 or less disables it), and no longer sets the `client_tls` client's read timeout. Long polls get their long polling timeout on top. Unlike Go's `ResponseHeaderTimeout`, the deadline also covers waiting for a pooled connection, connecting, and redirects.
 - Long polls longer than AsyncHTTPClient's read timeout (90 seconds by default) now get their full wait time. With no `httpClientConfig` or a `.tls` source, we raise the read timeout to cover it. With a `.fixed` or `.configuration` source, set the `read` timeout above the long polling timeout yourself.
 - The `OPA.HTTPClientConfigSource` provider closures now take the service they configure a client for, as a new `OPA.ServiceInfo` (its `name` and `config`). A provider that doesn't vary by service can ignore it: `.tls { _ in ... }`.
 - Package: The minimum AsyncHTTPClient version is now 1.34.0, the first release with a comparable `dnsResolver`. To match its requirements, the package needs swift-nio 2.100.0 and swift-log 1.7.1. The package now needs Swift 6.2.3 or later (`swift-tools-version: 6.2.3`), since swift-log 1.17 and later don't build with Swift 6.2.0.

### Deprecations

The query registration API is deprecated, and the following methods are now no-ops: `addQuery`, `addQueries`, `removeQuery`, `removeQueries`, `queries`, and the `queries:` argument of the `Runtime` initializers.
Queries no longer need registering, since every entrypoint is prepared once when a Runtime's bundles activate. These will be removed in a future release.

### Additions

 - Runtime: `response_header_timeout_seconds` also bounds each wait for the next response body chunk, so a bundle server that stalls mid-body fails the fetch with the new `ResponseBodyIdleTimeoutError`. The OAuth2 token request uses a fixed 10 second bound for both.
 - Runtime: `OPA.HTTPClientConfigSource.resolve(_:clientTLS:service:)` is public, so custom `OPA.HTTPBundleLoader` types resolve client configurations, and share pooled clients, like the built-in loaders. Request bounds, and the longer `read` timeout a long poll needs, stay with the caller.
 - Runtime: The HTTP client cache also compares `dnsResolver` and `networkFrameworkWaitForConnectivity` when deciding whether a cached client matches a resolved configuration.

### Miscellaneous

 - Runtime: Decisions evaluate against one prepared policy set, instead of compiling the full bundle set once per registered query.
 - Runtime: A bundle update that only changes data reuses the compiled policies.
 - Runtime: Discovery compiles its bundle once per download, and re-evaluates it without recompiling on a 304 Not Modified.
 - Runtime: HTTP clients now pool correctly for TLS configurations with unset PSK providers, instead of being rebuilt on every request.
 - Runtime: Long-polling bundle and discovery loaders wait out the polling delay after a failed poll, like OPA, instead of retrying at once.
 - Runtime: `decision()` logs each decision at debug level, instead of logging the full result at info level. An error is described the way its decision log event does, and with decision logging on, the result is masked like the event's.
 - Runtime: With several concurrent `run()` calls, only the last one to return shuts down the Runtime's cached HTTP clients (`HTTPClientCache.shutdownAll()`), after the final decision log upload. An earlier return leaves the clients of the runs still going alone, instead of interrupting their bundle polls and uploads. A `run()` that starts during that shutdown waits for it to finish.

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
