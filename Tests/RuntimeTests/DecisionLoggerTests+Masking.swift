import AST
import Foundation
import Rego
import Testing

@testable import Runtime

@Suite("DecisionLogPolicy masking helpers")
struct DecisionLogMaskingTests {
    // MARK: - Path conversion

    @Test("configPathToQuery converts OPA config paths to engine queries")
    func testConfigPathToQuery() {
        #expect(OPA.DecisionLogMaskDropPolicy.configPathToQuery("/system/log/mask") == "data/system/log/mask")
        #expect(OPA.DecisionLogMaskDropPolicy.configPathToQuery("system/log/drop") == "data/system/log/drop")
        #expect(OPA.DecisionLogMaskDropPolicy.configPathToQuery("/") == nil)
        #expect(OPA.DecisionLogMaskDropPolicy.configPathToQuery("") == nil)
    }

    @Test("queryToEventPath strips the data prefix into OPA path form")
    func testQueryToEventPath() {
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("data/foo/hello") == "foo/hello")
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("data.foo.hello") == "foo/hello")
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("data") == nil)
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("notdata/x") == nil)
        // The prefix must end at a separator.
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("database/x") == nil)
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("dataX.y") == nil)
        #expect(OPA.DecisionLogMaskDropPolicy.queryToEventPath("data/") == nil)
    }

    // MARK: - Result-set unwrapping / drop

    @Test("decisionValue unwraps the result wrapper")
    func testDecisionValue() {
        let rs: Rego.ResultSet = [["result": 1]]
        #expect(OPA.DecisionLogMaskDropPolicy.decisionValue(from: rs) == 1)
        #expect(OPA.DecisionLogMaskDropPolicy.decisionValue(from: []) == nil)
    }

    @Test("shouldDrop only fires on boolean true")
    func testShouldDrop() {
        #expect(OPA.DecisionLogMaskDropPolicy.shouldDrop([["result": true]]) == true)
        #expect(OPA.DecisionLogMaskDropPolicy.shouldDrop([["result": false]]) == false)
        #expect(OPA.DecisionLogMaskDropPolicy.shouldDrop([]) == false)
        #expect(OPA.DecisionLogMaskDropPolicy.shouldDrop([["result": "yes"]]) == false)
    }

    // MARK: - Mask rule parsing

    typealias Rule = OPA.DecisionLogMaskDropPolicy.MaskRule

    @Test(
        "parseMaskRules reads pointers and op/path/value objects from an array or set, counting each malformed rule",
        arguments: [
            (["/input/password"], [Rule(op: .remove, path: ["input", "password"])], 0),
            (
                [["op": "upsert", "path": "/input/ssn", "value": "***"], ["op": "remove", "path": "/result/secret"]],
                [Rule(op: .upsert("***"), path: ["input", "ssn"]), Rule(op: .remove, path: ["result", "secret"])], 0
            ),
            // A set of rules, with an array-form path.
            (.set([["op": "remove", "path": ["input", "a"]]]), [Rule(op: .remove, path: ["input", "a"])], 0),
            // A missing op means remove. A rule with no path, a non-rule and an empty pointer are malformed.
            ([["path": "/input/x"], ["op": "remove"], 42, ""], [Rule(op: .remove, path: ["input", "x"])], 3),
            // A defined non-collection value can't be applied, so fail-closed callers drop the event.
            (.boolean(true), [], 1),
            // An undefined mask decision is the no-policy case, not an error.
            (nil, [], 0),
        ] as [(AST.RegoValue?, [Rule], Int)])
    func testParseMaskRules(value: AST.RegoValue?, rules: [Rule], malformed: Int) {
        let parsed = OPA.DecisionLogMaskDropPolicy.parseMaskRules(from: value)
        #expect(parsed.rules == rules)
        #expect(parsed.malformed == malformed)
    }

    // MARK: - Applying rules

    @Test("apply removes and upserts within input/result, creating missing keys, and records erased/masked")
    func testApply() {
        var event = OPA.DecisionLogEvent(
            decisionID: "d1",
            input: ["password": "hunter2", "user": "alice"],
            result: ["allowed": true, "secret": "xyz", "user": ["ssn": "123-45-6789", "name": "alice"]],
            timestamp: .init(timeIntervalSince1970: 0))

        let rules: [Rule] = [
            .init(op: .remove, path: ["input", "password"]),
            .init(op: .upsert("***"), path: ["result", "secret"]),
            .init(op: .upsert("***"), path: ["result", "user", "ssn"]),
            .init(op: .upsert("ok"), path: ["result", "reason"]),
            .init(op: .upsert("***"), path: ["input", "a", "b"]),
        ]
        OPA.DecisionLogMaskDropPolicy.apply(rules: rules, to: &event)

        #expect(event.input == ["user": "alice", "a": ["b": "***"]])
        // Only the addressed leaf is overwritten, so the sibling `name` survives.
        #expect(
            event.result == [
                "allowed": true, "secret": "***", "user": ["ssn": "***", "name": "alice"], "reason": "ok",
            ])
        #expect(event.erased == ["/input/password"])
        #expect(event.masked == ["/result/secret", "/result/user/ssn", "/result/reason", "/input/a/b"])
    }

    /// The event's `input` is `{"a": 1, "keep": "me"}`, and its `result` is 1.
    @Test(
        "a rule that can't apply leaves the event unchanged, and records nothing",
        arguments: [
            Rule(op: .remove, path: ["nonexistent", "x"]),
            Rule(op: .remove, path: ["input", "missing"]),
            // A nested upsert into a scalar field would clobber its value.
            Rule(op: .upsert("***"), path: ["result", "x"]),
            // Like OPA, we don't pave over a present scalar intermediate.
            Rule(op: .upsert("***"), path: ["input", "a", "b"]),
        ])
    func testRuleLeavesEventUnchanged(rule: Rule) {
        var event = OPA.DecisionLogEvent(
            decisionID: "d1", input: ["a": 1, "keep": "me"], result: 1, timestamp: .init(timeIntervalSince1970: 0))
        OPA.DecisionLogMaskDropPolicy.apply(rules: [rule], to: &event)
        #expect(event.input == ["a": 1, "keep": "me"])
        #expect(event.result == 1)
        #expect(event.erased == nil)
        #expect(event.masked == nil)
    }

    /// Like OPA, we overwrite an existing field rather than merge into it.
    @Test(
        "upsert replaces the addressed value whole, even an object or a scalar",
        arguments: [
            (["user": ["ssn": "123", "name": "alice"]], ["result", "user"], ["ssn": "***"], ["user": ["ssn": "***"]]),
            (1, ["result"], "***", "***"),
        ] as [(AST.RegoValue, [String], AST.RegoValue, AST.RegoValue)])
    func testUpsertReplacesWhole(
        result: AST.RegoValue, path: [String], value: AST.RegoValue, expected: AST.RegoValue
    ) {
        var event = OPA.DecisionLogEvent(decisionID: "d1", result: result, timestamp: .init(timeIntervalSince1970: 0))
        OPA.DecisionLogMaskDropPolicy.apply(rules: [.init(op: .upsert(value), path: path)], to: &event)
        #expect(event.result == expected)
        #expect(event.masked == ["/" + path.joined(separator: "/")])
    }

    @Test(
        "upsert without a value writes null into present fields only, like OPA",
        arguments: [
            ("/input/password", ["password": .null, "user": "alice"] as AST.RegoValue, ["/input/password"]),
            ("/input", AST.RegoValue.null, ["/input"]),
            // `result` is absent (undefined decision), so these are no-ops.
            ("/result/token", ["password": "hunter2", "user": "alice"] as AST.RegoValue, nil),
            ("/result", ["password": "hunter2", "user": "alice"] as AST.RegoValue, nil),
        ] as [(String, AST.RegoValue, [String]?)])
    func testUpsertMissingValueWritesNull(
        path: String, expectedInput: AST.RegoValue, expectedMasked: [String]?
    ) {
        var event = OPA.DecisionLogEvent(
            decisionID: "d1",
            input: ["password": "hunter2", "user": "alice"],
            timestamp: .init(timeIntervalSince1970: 0))
        // A rule with no `value` key must still mask the field, not leave it in cleartext.
        let parsed = OPA.DecisionLogMaskDropPolicy.parseMaskRules(
            from: [["op": "upsert", "path": .string(path)]])
        #expect(parsed.malformed == 0)
        OPA.DecisionLogMaskDropPolicy.apply(rules: parsed.rules, to: &event)
        #expect(event.input == expectedInput)
        #expect(event.result == nil)
        #expect(event.masked == expectedMasked)
    }

    @Test("a whole-field null upsert still encodes the key as JSON null")
    func testUpsertWholeFieldNullEncodes() throws {
        var event = OPA.DecisionLogEvent(
            decisionID: "d1",
            input: ["password": "hunter2"],
            timestamp: .init(timeIntervalSince1970: 0))
        OPA.DecisionLogMaskDropPolicy.apply(rules: [.init(op: .upsert(.null), path: ["input"])], to: &event)
        // `.null` is a present value, so `encodeIfPresent` must emit `"input": null`.
        let data = try JSONEncoder().encode(event)
        let obj = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(obj["input"] is NSNull)
    }
}

@Suite("RegoValue.removing(at:)")
struct RegoValueRemoveTests {
    @Test(
        "removing(at:) removes a key or an array element, and leaves the value alone at an absent path",
        arguments: [
            (["a": ["b": 1, "c": 2]], ["a", "b"], ["a": ["c": 2]]),
            (["a": ["b": 1]], ["a", "z"], ["a": ["b": 1]]),
            (["a": ["b": 1]], ["x", "y"], ["a": ["b": 1]]),
            // The empty path resets to an empty object.
            (["a": 1], [], .object([:])),
            // A path can't descend into a scalar.
            (["a": 1], ["a", "b"], ["a": 1]),
            // Removing an array element compacts the array.
            (["items": ["x", "y", "z"]], ["items", "1"], ["items": ["x", "z"]]),
            (["items": ["x", "y"]], ["items", "5"], ["items": ["x", "y"]]),
            (["items": ["x", "y"]], ["items", "notint"], ["items": ["x", "y"]]),
        ] as [(AST.RegoValue, [String], AST.RegoValue)])
    func testRemoving(value: AST.RegoValue, path: [String], expected: AST.RegoValue) {
        #expect(value.removing(at: path) == expected)
    }
}
