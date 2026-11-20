import AST
import Foundation
import Rego
import Testing

@testable import Runtime

@Suite("MiniPlannerTests")
struct MiniPlannerTests {

    /// Supported queries and their slash-form entrypoints.
    static let acceptedQueries: [(String, String)] = [
        ("data", "data"),
        ("data.a", "a"),
        ("data.a.b", "a/b"),
        ("data/a/b", "a/b"),
        ("data.database", "database"),
        ("data.data", "data"),
        ("data.", ""),
        ("data/", ""),
    ]

    /// Prepares a policy set whose only plan is the MiniPlanner plan for `query`.
    static func preparePolicySet(query: String, data: AST.RegoValue = .object([:])) async throws
        -> OPA.PreparedPolicySet
    {
        let planData = try JSONEncoder().encode(try MiniPlanner.generate(query: query))
        let bundle = try OPA.Bundle(
            manifest: OPA.Manifest(roots: [""]),
            planFiles: [Rego.BundleFile(url: URL(string: "/plan.json")!, data: planData)],
            data: data
        )
        return try await OPA.Engine(bundles: ["mini": bundle], capabilities: nil).preparePolicySet()
    }

    // MARK: - queryToEntryPoint

    @Test("queryToEntryPoint maps supported queries to slash-form entrypoints", arguments: acceptedQueries)
    func queryToEntryPointSupported(query: String, expected: String) throws {
        #expect(try queryToEntryPoint(query) == expected)
    }

    @Test(
        "queryToEntryPoint rejects queries outside the data tree",
        arguments: [
            "database",
            "database.x",
            "dataX.y",
            "datafoo/bar",
            "input.a",
            "x.data.a",
            "",
        ])
    func queryToEntryPointUnsupported(query: String) {
        #expect {
            try queryToEntryPoint(query)
        } throws: { error in
            (error as? RuntimeError)?.code == .internalError
        }
    }

    // MARK: - generate

    /// Guards against drift from upstream's internal entrypoint mapping, which
    /// `PreparedPolicySet` uses to find the generated plan.
    @Test("upstream finds the generated plan for every accepted query", arguments: acceptedQueries.map(\.0))
    func generatedPlanMatchesUpstreamLookup(query: String) async throws {
        let policySet = try await Self.preparePolicySet(query: query)
        #expect(policySet.contains(query: query), "entrypoints: \(policySet.entrypoints)")
    }

    @Test("data.data looks up the data key instead of returning the whole tree")
    func dataDataLooksUpDataKey() async throws {
        let policySet = try await Self.preparePolicySet(
            query: "data.data",
            data: .object([.string("data"): .string("inner"), .string("other"): .string("x")])
        )
        let result = try await policySet.query("data.data").evaluate(input: .object([:]))
        #expect(result == [.object([.string("result"): .string("inner")])])
    }
}
