import AST
import Foundation
import NIOConcurrencyHelpers
import Rego

/// A plan-only bundle of decision log drop/mask policies, built with
/// `opa build -t plan -e system/log/drop -e system/log/mask -e system/log/nullmask -e system/log/conflict`
/// (location `end_col`/`end_row` and lowercase `index` fields stripped) from:
///
///     package system.log
///
///     drop if input.input.drop_me
///
///     mask contains "/input/password" if input.input.password
///
///     nullmask := null
///
///     conflict = 1 if input
///
///     conflict = 2 if input
///
/// It also carries the example `foo/hello` plan, and any extra `planFiles`.
func makeMaskDropBundle(planFiles extra: [Rego.BundleFile] = []) throws -> OPA.Bundle {
    let plan = #"""
        {"static":{"strings":[{"value":"result"},{"value":"input"},{"value":"drop_me"},{"value":"password"},{"value":"/input/password"},{"value":"1"},{"value":"2"}],"files":[{"value":"maskdrop.rego"}]},
        "plans":{"plans":[
        {"name":"system/log/drop","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.drop","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":2,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":2},"target":3,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":3},"object":4,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":4,"file":0,"col":0,"row":0}}]}]},
        {"name":"system/log/mask","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.mask","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":5,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":5},"target":6,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":7,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":6},"object":7,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":7,"file":0,"col":0,"row":0}}]}]},
        {"name":"system/log/nullmask","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.nullmask","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":8,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":8},"target":9,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":10,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":9},"object":10,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":10,"file":0,"col":0,"row":0}}]}]},
        {"name":"system/log/conflict","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.conflict","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":11,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":11},"target":12,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":13,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":12},"object":13,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":13,"file":0,"col":0,"row":0}}]}]}]},
        "funcs":{"funcs":[
        {"name":"g0.data.system.log.drop","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":4,"file":0,"col":9,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":4},"key":{"type":"string_index","value":2},"target":5,"file":0,"col":9,"row":3}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":5},"b":{"type":"bool","value":false},"file":0,"col":9,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"bool","value":true},"target":3,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":3}}]}],"path":["g0","system","log","drop"]},
        {"name":"g0.data.system.log.mask","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"MakeSetStmt","stmt":{"target":2,"file":0,"col":1,"row":5}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":5}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":4,"file":0,"col":36,"row":5}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":4},"key":{"type":"string_index","value":3},"target":5,"file":0,"col":36,"row":5}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":5},"b":{"type":"bool","value":false},"file":0,"col":36,"row":5}},{"type":"SetAddStmt","stmt":{"value":{"type":"string_index","value":4},"set":2,"file":0,"col":1,"row":5}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":5}}]}],"path":["g0","system","log","mask"]},
        {"name":"g0.data.system.log.nullmask","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":7}},{"type":"MakeNullStmt","stmt":{"target":4,"file":0,"col":1,"row":7}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":4},"target":3,"file":0,"col":1,"row":7}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":7}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":7}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":7}}]}],"path":["g0","system","log","nullmask"]},
        {"name":"g0.data.system.log.conflict","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":9}},{"type":"IsDefinedStmt","stmt":{"source":0,"file":0,"col":17,"row":9}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":0},"b":{"type":"bool","value":false},"file":0,"col":17,"row":9}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":9,"Index":5,"target":4}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":4},"target":3,"file":0,"col":1,"row":9}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":9}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":9}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":11}},{"type":"IsDefinedStmt","stmt":{"source":0,"file":0,"col":17,"row":11}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":0},"b":{"type":"bool","value":false},"file":0,"col":17,"row":11}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":11,"Index":6,"target":4}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":4},"target":3,"file":0,"col":1,"row":11}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":11}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":11}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":9}}]}],"path":["g0","system","log","conflict"]}]}}
        """#
    var planFiles = [
        Rego.BundleFile(url: URL(string: "/plan.json")!, data: Data(plan.utf8)),
        makeExamplePlanFile(url: "/foo/plan.json"),
    ]
    planFiles += extra
    return try makeExampleBundle(
        manifest: OPA.Manifest(revision: UUID().uuidString, roots: ["system", "foo"]),
        planFiles: planFiles,
        regoFiles: [],
        data: [:])
}

/// A drop policy plan, built like ``makeMaskDropBundle(planFiles:)`` with
/// `-e system/log/error_drop`, from:
///
///     package system.log
///
///     error_drop if input.error.code == "eval_conflict_error"
func makeErrorDropPlanFile() -> Rego.BundleFile {
    let plan = #"""
        {"static":{"strings":[{"value":"result"},{"value":"error"},{"value":"code"},{"value":"eval_conflict_error"}],"files":[{"value":"errordrop.rego"}]},
        "plans":{"plans":[
        {"name":"system/log/error_drop","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.error_drop","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":2,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":2},"target":3,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":3},"object":4,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":4,"file":0,"col":0,"row":0}}]}]}]},
        "funcs":{"funcs":[
        {"name":"g0.data.system.log.error_drop","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":4,"file":0,"col":15,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":4},"key":{"type":"string_index","value":2},"target":5,"file":0,"col":15,"row":3}},{"type":"EqualStmt","stmt":{"a":{"type":"local","value":5},"b":{"type":"string_index","value":3},"file":0,"col":15,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"bool","value":true},"target":3,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":3}}]}],"path":["g0","system","log","error_drop"]}]}}
        """#
    return Rego.BundleFile(url: URL(string: "/errordrop/plan.json")!, data: Data(plan.utf8))
}

/// A mask policy plan, built like ``makeMaskDropBundle(planFiles:)`` with
/// `-e system/log/result_mask`, from:
///
///     package system.log
///
///     result_mask contains {"op": "upsert", "path": "/result", "value": "***"}
func makeResultMaskPlanFile() -> Rego.BundleFile {
    let plan = #"""
        {"static":{"strings":[{"value":"result"},{"value":"op"},{"value":"upsert"},{"value":"path"},{"value":"/result"},{"value":"value"},{"value":"***"}],"files":[{"value":"resultmask.rego"}]},
        "plans":{"plans":[
        {"name":"system/log/result_mask","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.system.log.result_mask","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":2,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":2},"target":3,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":3},"object":4,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":4,"file":0,"col":0,"row":0}}]}]}]},
        "funcs":{"funcs":[
        {"name":"g0.data.system.log.result_mask","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"MakeSetStmt","stmt":{"target":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":3}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":1,"row":3}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":1},"value":{"type":"string_index","value":2},"object":4,"file":0,"col":1,"row":3}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":3},"value":{"type":"string_index","value":4},"object":4,"file":0,"col":1,"row":3}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":5},"value":{"type":"string_index","value":6},"object":4,"file":0,"col":1,"row":3}},{"type":"SetAddStmt","stmt":{"value":{"type":"local","value":4},"set":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":3}}]}],"path":["g0","system","log","result_mask"]}]}}
        """#
    return Rego.BundleFile(url: URL(string: "/resultmask/plan.json")!, data: Data(plan.utf8))
}

/// Plans whose conflict errors interpolate an input value, built like
/// ``makeMaskDropBundle(planFiles:)`` with `-e foo/leak -e foo/mask_leak`, from:
///
///     package foo
///
///     leak[input.k] := 1 if input.k
///
///     leak[input.k] := 2 if input.k
///
///     mask_leak[input.input.k] := 1 if input.input.k
///
///     mask_leak[input.input.k] := 2 if input.input.k
///
/// `mask_leak` fails the same way as a mask policy, on the decision's input.
func makeLeakPlanFile() -> Rego.BundleFile {
    let plan = #"""
        {"static":{"strings":[{"value":"result"},{"value":"k"},{"value":"1"},{"value":"2"},{"value":"input"}],"files":[{"value":"leak.rego"}]},
        "plans":{"plans":[
        {"name":"foo/leak","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.foo.leak","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":2,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":2},"target":3,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":3},"object":4,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":4,"file":0,"col":0,"row":0}}]}]},
        {"name":"foo/mask_leak","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.foo.mask_leak","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":5,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":5},"target":6,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":7,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":6},"object":7,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":7,"file":0,"col":0,"row":0}}]}]}]},
        "funcs":{"funcs":[
        {"name":"g0.data.foo.leak","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"MakeObjectStmt","stmt":{"target":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":4,"file":0,"col":23,"row":3}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":4},"b":{"type":"bool","value":false},"file":0,"col":23,"row":3}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":5,"file":0,"col":6,"row":3}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":5},"target":6,"file":0,"col":6,"row":3}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":3,"Index":2,"target":7}},{"type":"ObjectInsertOnceStmt","stmt":{"key":{"type":"local","value":6},"value":{"type":"local","value":7},"object":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":5}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":4,"file":0,"col":23,"row":5}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":4},"b":{"type":"bool","value":false},"file":0,"col":23,"row":5}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":1},"target":5,"file":0,"col":6,"row":5}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":5},"target":6,"file":0,"col":6,"row":5}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":5,"Index":3,"target":7}},{"type":"ObjectInsertOnceStmt","stmt":{"key":{"type":"local","value":6},"value":{"type":"local","value":7},"object":2,"file":0,"col":1,"row":5}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":3}}]}],"path":["g0","foo","leak"]},
        {"name":"g0.data.foo.mask_leak","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"MakeObjectStmt","stmt":{"target":2,"file":0,"col":1,"row":7}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":7}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":4},"target":4,"file":0,"col":34,"row":7}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":4},"key":{"type":"string_index","value":1},"target":5,"file":0,"col":34,"row":7}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":5},"b":{"type":"bool","value":false},"file":0,"col":34,"row":7}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":4},"target":6,"file":0,"col":11,"row":7}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":6},"key":{"type":"string_index","value":1},"target":7,"file":0,"col":11,"row":7}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":7},"target":8,"file":0,"col":11,"row":7}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":7,"Index":2,"target":9}},{"type":"ObjectInsertOnceStmt","stmt":{"key":{"type":"local","value":8},"value":{"type":"local","value":9},"object":2,"file":0,"col":1,"row":7}}]},{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":9}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":4},"target":4,"file":0,"col":34,"row":9}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":4},"key":{"type":"string_index","value":1},"target":5,"file":0,"col":34,"row":9}},{"type":"NotEqualStmt","stmt":{"a":{"type":"local","value":5},"b":{"type":"bool","value":false},"file":0,"col":34,"row":9}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":0},"key":{"type":"string_index","value":4},"target":6,"file":0,"col":11,"row":9}},{"type":"DotStmt","stmt":{"source":{"type":"local","value":6},"key":{"type":"string_index","value":1},"target":7,"file":0,"col":11,"row":9}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":7},"target":8,"file":0,"col":11,"row":9}},{"type":"MakeNumberRefStmt","stmt":{"file":0,"col":1,"row":9,"Index":3,"target":9}},{"type":"ObjectInsertOnceStmt","stmt":{"key":{"type":"local","value":8},"value":{"type":"local","value":9},"object":2,"file":0,"col":1,"row":9}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":7}}]}],"path":["g0","foo","mask_leak"]}]}}
        """#
    return Rego.BundleFile(url: URL(string: "/leak/plan.json")!, data: Data(plan.utf8))
}

/// A `foo/gated` plan calling the ``DecisionGate`` builtin, built like
/// ``makeMaskDropBundle(planFiles:)`` with `-e foo/gated` and `--capabilities`
/// declaring `test.gate`, from:
///
///     package foo
///
///     gated := test.gate(input)
///
/// Queried as a decision, it holds the decision in evaluation. Configured as
/// `drop_decision`, it holds the decision's drop policy, and drops the event
/// only if the policy's task was cancelled.
func makeGatePlanFile() -> Rego.BundleFile {
    let plan = #"""
        {"static":{"strings":[{"value":"result"}],"builtin_funcs":[{"name":"test.gate","decl":{"args":[{"type":"any"}],"result":{"type":"boolean"},"type":"function"}}],"files":[{"value":"gate.rego"}]},
        "plans":{"plans":[
        {"name":"foo/gated","blocks":[{"stmts":[{"type":"CallStmt","stmt":{"func":"g0.data.foo.gated","args":[{"type":"local","value":0},{"type":"local","value":1}],"result":2,"file":0,"col":0,"row":0}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":2},"target":3,"file":0,"col":0,"row":0}},{"type":"MakeObjectStmt","stmt":{"target":4,"file":0,"col":0,"row":0}},{"type":"ObjectInsertStmt","stmt":{"key":{"type":"string_index","value":0},"value":{"type":"local","value":3},"object":4,"file":0,"col":0,"row":0}},{"type":"ResultSetAddStmt","stmt":{"value":4,"file":0,"col":0,"row":0}}]}]}]},
        "funcs":{"funcs":[
        {"name":"g0.data.foo.gated","params":[0,1],"return":2,"blocks":[{"stmts":[{"type":"ResetLocalStmt","stmt":{"target":3,"file":0,"col":1,"row":3}},{"type":"IsDefinedStmt","stmt":{"source":0,"file":0,"col":20,"row":3}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":0},"target":4,"file":0,"col":20,"row":3}},{"type":"CallStmt","stmt":{"func":"test.gate","args":[{"type":"local","value":4}],"result":5,"file":0,"col":10,"row":3}},{"type":"AssignVarStmt","stmt":{"source":{"type":"local","value":5},"target":6,"file":0,"col":10,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":6},"target":3,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"IsDefinedStmt","stmt":{"source":3,"file":0,"col":1,"row":3}},{"type":"AssignVarOnceStmt","stmt":{"source":{"type":"local","value":3},"target":2,"file":0,"col":1,"row":3}}]},{"stmts":[{"type":"ReturnLocalStmt","stmt":{"source":2,"file":0,"col":1,"row":3}}]}],"path":["g0","foo","gated"]}]}}
        """#
    return Rego.BundleFile(url: URL(string: "/gate/plan.json")!, data: Data(plan.utf8))
}

/// Backs the gate plan's `test.gate` builtin, so a test can hold an evaluation
/// at a known point. While it holds, the test cancels the caller or changes the
/// bundles or config, then calls ``open()`` and checks the event.
///
/// While closed, `test.gate` suspends until ``open()``, ignoring cancellation.
/// It then returns whether its task is cancelled.
final class DecisionGate: Sendable {
    private struct State {
        var isOpen = false
        var waiters: [CheckedContinuation<Void, Never>] = []
    }

    private let state = NIOLockedValueBox(State())

    /// The number of calls currently suspended.
    var waiting: Int { state.withLockedValue { $0.waiters.count } }

    var builtins: [String: Rego.BuiltinImpl] {
        [
            "test.gate": .asyncOnly({ _, _ in
                await self.wait()
                return .boolean(Task.isCancelled)
            })
        ]
    }

    func open() {
        let waiters = state.withLockedValue { state in
            state.isOpen = true
            defer { state.waiters = [] }
            return state.waiters
        }
        for waiter in waiters { waiter.resume() }
    }

    private func wait() async {
        await withCheckedContinuation { continuation in
            let isOpen = state.withLockedValue { state in
                if !state.isOpen { state.waiters.append(continuation) }
                return state.isOpen
            }
            if isOpen { continuation.resume() }
        }
    }
}
