import AsyncHTTPClient
import Config
import Foundation
import Logging
import NIOConcurrencyHelpers
import NIOCore
import Rego
import SWCompression

extension OPA {
    /// Serializes, compresses, and uploads decision log events to a remote service.
    ///
    /// - Events are chunked so each gzip-compressed payload stays within
    ///   `upload_size_limit_bytes`, then POSTed as `Content-Encoding: gzip` JSON.
    /// - Requests authenticate with the service's credentials, like bundle downloads.
    /// - Requests use the service's pooled `HTTPClient` from the shared
    ///   ``OPA/HTTPClientCache``, or a one-off client when there's no cache.
    struct DecisionLogUploader: Sendable {
        private let service: OPA.ServiceConfig
        let serviceName: String
        private let uploadURL: URL
        private let uploadSizeLimitBytes: Int
        private let httpClientConfigSource: OPA.HTTPClientConfigSource?
        private var httpClientCache: OPA.HTTPClientCache?
        private let logger: Logger
        private let credentialLoader: CredentialLoader
        /// Shared by copies, so every upload through this uploader refines one estimate.
        let chunkSizeEstimator = NIOLockedValueBox(ChunkSizeEstimator())

        /// Credential-type dispatch, built once and reused so per-loader caches
        /// (OAuth2 token, client-TLS cert) persist.
        private enum CredentialLoader: Sendable {
            case defaultNoAuth
            case bearer(BearerAuthPluginLoader)
            case clientTLS(ClientTLSAuthPluginLoader)
            case oauth2(OAuth2ClientCredentialsPluginLoader)
        }

        private var clientTLSLoader: ClientTLSAuthPluginLoader? {
            guard case .clientTLS(let loader) = self.credentialLoader else { return nil }
            return loader
        }

        init(
            service: OPA.ServiceConfig,
            serviceName: String,
            resource: String,
            uploadSizeLimitBytes: Int64,
            httpClientConfig: OPA.HTTPClientConfigSource?,
            httpClientCache: OPA.HTTPClientCache?,
            logger: Logger
        ) throws {
            self.service = service
            self.serviceName = serviceName
            self.uploadURL = try service.url.appending(resource: resource)
            self.uploadSizeLimitBytes = Int(uploadSizeLimitBytes)
            self.httpClientConfigSource = httpClientConfig
            self.httpClientCache = httpClientCache
            self.logger = logger
            self.credentialLoader = try Self.buildCredentialLoader(credentials: service.credentials)
            OPA.HTTPClientConfigSource.warnIfClientTLSIgnored(
                httpClientConfig,
                clientTLS: self.clientTLSLoader,
                serviceName: serviceName,
                consumer: "decision log uploads",
                logger: logger)
        }

        /// A copy that draws its HTTP clients from `cache`, sharing this
        /// uploader's credential loaders.
        func drawingClients(from cache: OPA.HTTPClientCache?) -> Self {
            var copy = self
            copy.httpClientCache = cache
            return copy
        }

        /// Uploads `events` in gzip chunks within the size limit, dropping events
        /// that fail to encode. Throws if compression, HTTP client config
        /// resolution, or a POST fails (chunks before a failed POST were
        /// accepted, so re-buffering every event resends them).
        ///
        /// The pump uses ``uploadReportingUnsent(_:)``, and this exists for tests.
        func upload(_ events: [OPA.DecisionLogEvent]) async throws {
            do {
                try await uploadReportingUnsent(events)
            } catch {
                throw error.underlying
            }
        }

        /// A failed upload, naming the events the server didn't accept.
        struct UploadFailure: Error {
            let underlying: any Error
            /// Indices into the uploaded events, in order.
            let unsent: [Int]
        }

        /// Like ``upload(_:)``, but a failure reports the unsent events: the
        /// failed chunk's and every later chunk's (like OPA's size buffer).
        /// Events dropped while encoding aren't reported, unless encoding
        /// itself throws, which reports every input event.
        func uploadReportingUnsent(_ events: [OPA.DecisionLogEvent]) async throws(UploadFailure) {
            guard !events.isEmpty else { return }
            // Encode first, so a batch of only oversized events is dropped
            // without consulting (and possibly failing on) the provider.
            let chunks: [Chunk]
            do {
                chunks = try encodeChunks(events)
            } catch {
                throw UploadFailure(underlying: error, unsent: Array(events.indices))
            }
            guard !chunks.isEmpty else { return }
            var posted = 0
            do {
                // Resolved per upload, so rotating providers and client-TLS certs are
                // picked up.
                let httpClientConfig = try await resolveHTTPClientConfig()
                for chunk in chunks {
                    try Task.checkCancellation()
                    try await post(chunk.body, httpClientConfig: httpClientConfig)
                    posted += 1
                }
            } catch {
                throw UploadFailure(underlying: error, unsent: chunks[posted...].flatMap(\.eventIndices))
            }
        }

        // MARK: - Encoding / chunking

        /// One gzip-compressed upload payload.
        struct Chunk {
            let body: Data
            /// Indices into encodeChunks' input.
            let eventIndices: [Int]
            /// How many compressions we ran to settle this chunk.
            let compressions: Int
        }

        /// Encodes `events` into one or more gzip-compressed JSON arrays, each
        /// within `uploadSizeLimitBytes`. Individual events that fail to encode,
        /// or that exceed the limit on their own, are dropped with a warning
        /// (matching OPA). Each event is encoded once and spliced into the array.
        ///
        /// We size each chunk from ``ChunkSizeEstimator``'s running ratio, so we
        /// compress most chunks only once or twice.
        func encodeChunks(_ events: [OPA.DecisionLogEvent]) throws -> [Chunk] {
            var encoded: [(index: Int, encoded: Data)] = []
            encoded.reserveCapacity(events.count)
            for (index, event) in events.enumerated() {
                // A cancelled caller shouldn't wait out encoding a large batch. The upload
                // reports everything not sent.
                try Task.checkCancellation()
                do {
                    encoded.append((index, try OPA.DecisionLogEvent.jsonEncoder.encode(event)))
                } catch {
                    logger.warning("dropping decision log event \(event.decisionID) that failed to encode: \(error)")
                }
            }
            let packer = ChunkPacker(
                limit: uploadSizeLimitBytes, estimator: chunkSizeEstimator,
                compress: { try GzipArchive.archive(data: $0) })
            return try packer.pack(encoded) { size in
                logger.warning(
                    "dropping decision log event exceeding upload_size_limit_bytes (\(size) > \(uploadSizeLimitBytes))")
            }
        }

        // MARK: - HTTP

        /// The client configuration for one upload. It resolves like a regular
        /// bundle fetch, so both share the service's pooled client.
        func resolveHTTPClientConfig() async throws -> HTTPClient.Configuration {
            try await OPA.HTTPClientConfigSource.resolve(
                self.httpClientConfigSource, clientTLS: self.clientTLSLoader,
                service: OPA.ServiceInfo(name: self.serviceName, config: self.service))
        }

        private func post(_ body: Data, httpClientConfig: HTTPClient.Configuration) async throws {
            var request = HTTPClientRequest(url: self.uploadURL.absoluteString)
            request.method = .POST

            // Service-level custom headers first, then the ones we require.
            for (k, v) in service.headers ?? [:] {
                request.headers.replaceOrAdd(name: k, value: v)
            }
            request.headers.replaceOrAdd(name: "content-type", value: "application/json")
            request.headers.replaceOrAdd(name: "content-encoding", value: "gzip")

            switch self.credentialLoader {
            case .defaultNoAuth:
                break
            case .bearer(let loader):
                try loader.prepare(req: &request)
            case .clientTLS(let loader):
                try loader.prepare(req: &request)
            case .oauth2(let loader):
                try await loader.prepare(req: &request, service: self.service, logger: self.logger)
            }

            request.body = .bytes(ByteBuffer(bytes: body))

            // Reuse a warm, in-pool HTTPClient from the cache when one is
            // present, otherwise fall back to a one-off client for this request.
            try await OPA.HTTPClientCache.withClient(
                cache: self.httpClientCache,
                service: self.serviceName,
                configuration: httpClientConfig,
                backgroundActivityLogger: nil
            ) { httpClient in
                self.logger.debug("Uploading decision logs to \(self.uploadURL)")
                // We bound the wait for response headers, and then each wait for
                // a body chunk, by the header timeout. A failed body read throws
                // its own error, so the chunk stays unsent.
                let (response, responseBody) = try await httpClient.execute(
                    request, boundedBy: OPA.ResponseTimeout(service: self.service),
                    maxBodyBytes: 1 * 1024 * 1024  // 1 MB is plenty for an error body.
                ) { error, _ in error }
                guard (200..<300).contains(response.status.code) else {
                    throw RuntimeError(
                        code: .internalError,
                        message:
                            "Decision log upload to \(self.uploadURL) failed with response code "
                            + "\(response.status.code), body: \(String(buffer: responseBody))"
                    )
                }
            }
        }

        // MARK: - Helpers

        private static func buildCredentialLoader(
            credentials: ServiceConfig.Credentials?
        ) throws -> CredentialLoader {
            switch credentials {
            case .none, .defaultNoAuth:
                return .defaultNoAuth
            case .bearer(let cfg):
                return .bearer(BearerAuthPluginLoader(config: cfg))
            case .clientTLS(let cfg):
                return .clientTLS(ClientTLSAuthPluginLoader(config: cfg))
            case .oauth2(let cfg):
                return .oauth2(OAuth2ClientCredentialsPluginLoader(config: cfg))
            default:
                throw RuntimeError(
                    code: .internalError,
                    message: "Unsupported service credential type for decision log uploads."
                )
            }
        }
    }
}
