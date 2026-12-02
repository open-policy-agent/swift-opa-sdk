import Foundation
import Rego
import Testing

@testable import Config

@Suite("DecisionLogsConfigTests")
struct DecisionLogsConfigTests {
    private func decode(_ json: String) throws -> OPA.DecisionLogsConfig {
        try JSONDecoder().decode(OPA.DecisionLogsConfig.self, from: Data(json.utf8))
    }

    @Test(
        "mask/drop paths keep what was configured and fall back to the defaults",
        arguments: [
            (#"{}"#, nil, nil, defaultMaskDecisionPath, defaultDropDecisionPath),
            (#"{"mask_decision": "/custom/mask"}"#, "/custom/mask", nil, "/custom/mask", defaultDropDecisionPath),
            (
                #"{"mask_decision": "", "drop_decision": "/system/log/drop"}"#, "", "/system/log/drop", "",
                "/system/log/drop"
            ),
        ] as [(String, String?, String?, String, String)])
    func testMaskDropPaths(
        json: String, configuredMask: String?, configuredDrop: String?, mask: String, drop: String
    ) throws {
        let dl = try decode(json)
        #expect(dl.configuredMaskDecision == configuredMask)
        #expect(dl.configuredDropDecision == configuredDrop)
        #expect(dl.maskDecision == mask)
        #expect(dl.dropDecision == drop)

        // Resolution injects the effective paths like the other defaults.
        let resolved = try dl.resolved(services: [], plugins: [], trigger: nil)
        #expect(resolved.configuredMaskDecision == mask)
        #expect(resolved.configuredDropDecision == drop)
    }

    @Test("an omitted path and an explicit default resolve equal")
    func testOmittedAndExplicitDefaultResolveEqual() throws {
        let omitted = try decode(#"{}"#)
        let explicit = try decode(
            #"{"mask_decision": "\#(defaultMaskDecisionPath)", "drop_decision": "\#(defaultDropDecisionPath)"}"#)
        #expect(omitted != explicit)
        #expect(
            try omitted.resolved(services: [], plugins: [], trigger: nil)
                == explicit.resolved(services: [], plugins: [], trigger: nil))
    }

    @Test("encoding omits an unset mask/drop path and keeps a set one")
    func testEncodeMaskDropPaths() throws {
        let encoded = try JSONEncoder().encode(try decode(#"{"drop_decision": ""}"#))
        let object = try #require(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        #expect(object["mask_decision"] == nil)
        #expect(object["drop_decision"] as? String == "")
    }
}
