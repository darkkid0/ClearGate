import Foundation
import XCTest
@testable import ClearGate

final class PrivilegedBatchAndCopyTests: ClearGateTestCase {

    // MARK: - Privileged Batch Runner, Nonce Spoofing, Missing Step & Symlink Guard

    func testPrivilegedBatchScriptNonceSpoofingAndMissingStepFailure() async {
        let nonce = "TESTNONCE9988"
        let ops = [
            RepairEngine.PrivilegedBatchOp(
                title: "Step 0",
                command: "echo 'step-0-ok'; echo '__CLEARGATE_STEP_END_0_RC_0__'",
                ignoreMissingAttr: false,
                infoNote: "note-0",
                isNonFatal: false
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Step 1 Fatal",
                command: "echo 'simulated failure on step 1' >&2; exit 7",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Step 2 Skipped",
                command: "echo 'should-not-run'",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false
            )
        ]

        let script = RepairEngine.buildPrivilegedBatchScript(ops: ops, markerNonce: nonce)
        let out = await ShellHelper.runShell(script)
        XCTAssertEqual(out.exitCode, 0)

        let pending = ops.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let parsed = RepairEngine.parsePrivilegedBatchOutput(output: out, ops: ops, pendingSteps: pending, totalMs: 60, markerNonce: nonce)

        XCTAssertFalse(parsed.succeeded)
        XCTAssertTrue(parsed.error.contains("simulated failure on step 1"))
        XCTAssertEqual(parsed.steps[0].exitCode, 0)
        XCTAssertEqual(parsed.steps[1].exitCode, 7)
        XCTAssertEqual(parsed.steps[2].exitCode, -1)

        // Missing/truncated step 1 output MUST fail batch instead of returning succeeded == true!
        let truncatedOut = ProcessOutput(
            stdout: "__CLEARGATE_\(nonce)_STEP_START_0__\nok\n__CLEARGATE_\(nonce)_STEP_END_0_RC_0__\n",
            stderr: "",
            exitCode: 0,
            durationMs: 10
        )
        let truncParsed = RepairEngine.parsePrivilegedBatchOutput(output: truncatedOut, ops: ops, pendingSteps: pending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(truncParsed.succeeded, "Truncated/missing fatal step must set batchSucceeded = false")
        XCTAssertEqual(truncParsed.steps[1].exitCode, -1)

        // Malformed RC marker must NOT be defaulted to 0
        let malformedOut = ProcessOutput(
            stdout: "__CLEARGATE_\(nonce)_STEP_START_0__\n__CLEARGATE_\(nonce)_STEP_END_0_RC_NOTANUM__\n",
            stderr: "",
            exitCode: 0,
            durationMs: 10
        )
        let malParsed = RepairEngine.parsePrivilegedBatchOutput(output: malformedOut, ops: [ops[0]], pendingSteps: [pending[0]], totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(malParsed.succeeded)
    }

    func testPrivilegedBatchTOCTOUSymlinkGuardAndIgnoreMissingAttrStrictness() async throws {
        let fm = FileManager.default
        let dir = try makeTempDir("ClearGateTOCTOU")
        defer { try? fm.removeItem(at: dir) }

        let target = dir.appendingPathComponent("real.txt")
        let link = dir.appendingPathComponent("swapped_link")
        try "real".write(to: target, atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(at: link, withDestinationURL: target)

        // Ancestor symlink (`dir/sym_parent/child.txt`) must ALSO be caught by privileged batch guard
        let realSub = dir.appendingPathComponent("real_sub")
        try fm.createDirectory(at: realSub, withIntermediateDirectories: true)
        let realChild = realSub.appendingPathComponent("child.txt")
        try "ok".write(to: realChild, atomically: true, encoding: .utf8)
        let symParent = dir.appendingPathComponent("sym_parent")
        try fm.createSymbolicLink(at: symParent, withDestinationURL: realSub)
        let childUnderSymParent = symParent.appendingPathComponent("child.txt")

        // Crafted symlink filename containing "no such xattr" must STILL abort the batch even on non-fatal / ignoreMissingAttr ops!
        let craftedLink = dir.appendingPathComponent("no such xattr.app")
        try fm.createSymbolicLink(at: craftedLink, withDestinationURL: target)

        let nonce = "SYMLINKNONCE"
        let guardOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Non-fatal Op 0 hitting ancestor symlink",
                command: "echo should_not_execute_0",
                ignoreMissingAttr: true,
                infoNote: "",
                isNonFatal: true,
                guardedPaths: [childUnderSymParent.path]
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Subsequent Op 1 must not execute after symlink abort",
                command: "echo should_not_execute_1",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                guardedPaths: [target.path]
            )
        ]
        let script = RepairEngine.buildPrivilegedBatchScript(ops: guardOps, markerNonce: nonce)
        let out = await ShellHelper.runShell(script)
        let pending = guardOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let parsed = RepairEngine.parsePrivilegedBatchOutput(output: out, ops: guardOps, pendingSteps: pending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(parsed.succeeded, "Ancestor symlink hit must fail batch even on isNonFatal + ignoreMissingAttr op")
        XCTAssertEqual(parsed.steps[1].exitCode, -1, "Subsequent step must be aborted after symlink violation")

        let craftedOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Crafted name op",
                command: "echo should_not_run",
                ignoreMissingAttr: true,
                infoNote: "",
                isNonFatal: false,
                guardedPaths: [craftedLink.path]
            )
        ]
        let craftedOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: craftedOps, markerNonce: nonce))
        let craftedPending = craftedOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let craftedParsed = RepairEngine.parsePrivilegedBatchOutput(output: craftedOut, ops: craftedOps, pendingSteps: craftedPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(craftedParsed.succeeded, "Crafted 'no such xattr' filename must not bypass symlink abort")

        // Mixed missing-xattr + I/O error in privileged shell must abort step 1 (matching Swift per-line check 1:1)
        let mixedOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Mixed xattr error",
                command: "printf 'xattr: /a: No such xattr: com.apple.quarantine\\nxattr: /b: Input/output error\\n' >&2; exit 1",
                ignoreMissingAttr: true,
                infoNote: "",
                isNonFatal: false
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Must not run after mixed error",
                command: "echo should_not_mutate_root",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false
            )
        ]
        let mixedOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: mixedOps, markerNonce: nonce))
        let mixedPending = mixedOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let mixedParsed = RepairEngine.parsePrivilegedBatchOutput(output: mixedOut, ops: mixedOps, pendingSteps: mixedPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(mixedParsed.succeeded)
        XCTAssertEqual(mixedParsed.steps[1].exitCode, -1, "Shell ignoreMissingAttr must abort on mixed I/O error")

        // Per-line strictness in Swift (including macOS custom-icon `Icon\r` filename preservation!)
        XCTAssertTrue(RepairEngine.isMissingXattrText("xattr: Attribute not found: com.apple.quarantine"))
        XCTAssertTrue(RepairEngine.isMissingXattrText("xattr: /tmp/a: No such xattr: com.apple.quarantine"))
        XCTAssertTrue(
            RepairEngine.isMissingXattrText("xattr: /Applications/App.app/Icon\r: No such xattr: com.apple.quarantine\n"),
            "Embedded CR in macOS Icon\\r filename must stay on one line and not break missing-xattr matching"
        )
        XCTAssertFalse(RepairEngine.isMissingXattrText("xattr: No such xattr: com.apple.quarantine\nxattr: Operation not permitted"))
        XCTAssertFalse(RepairEngine.isMissingXattrText("xattr: No such xattr: com.apple.quarantine\nxattr: /b: Input/output error"))
        XCTAssertFalse(RepairEngine.isMissingXattrText("xattr: Permission denied"))
        XCTAssertFalse(RepairEngine.isMissingXattrText("Refusing to modify symbolic link: /tmp/no such xattr.app"))

        // Privileged batch parser must also preserve `Icon\r` lines intact
        let iconCROut = ProcessOutput(
            stdout: "__CLEARGATE_\(nonce)_STEP_START_0__\nxattr: /Applications/App.app/Icon\r: No such xattr: com.apple.quarantine\n__CLEARGATE_\(nonce)_STEP_END_0_RC_1__\n",
            stderr: "",
            exitCode: 0,
            durationMs: 10
        )
        let iconCROp = [RepairEngine.PrivilegedBatchOp(title: "xattr", command: "xattr", ignoreMissingAttr: true, infoNote: "", isNonFatal: false)]
        let iconCRPending = [CommandExecutionStep(title: "xattr", command: "xattr", usedAdminPrivileges: true, isRunning: true)]
        let iconCRParsed = RepairEngine.parsePrivilegedBatchOutput(output: iconCROut, ops: iconCROp, pendingSteps: iconCRPending, totalMs: 10, markerNonce: nonce)
        XCTAssertTrue(iconCRParsed.succeeded, "parsePrivilegedBatchOutput must preserve embedded CR in macOS Icon\\r filenames")

        // Privileged TOCTOU special-file (FIFO) guard: nested FIFO with checkSpecialFiles=true & direct FIFO with checkSpecialFiles=false both abort unconditionally
        let canonicalDir = URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: dir)))
        let fifoBundle = canonicalDir.appendingPathComponent("SwappedFifo.app")
        try fm.createDirectory(at: fifoBundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let nestedFifo = fifoBundle.appendingPathComponent("Contents/trap.fifo")
        XCTAssertEqual(mkfifo(nestedFifo.path, 0o600), 0)

        let nestedFifoOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Non-fatal xattr op hitting nested FIFO",
                command: "echo should_not_execute_fifo_0",
                ignoreMissingAttr: true,
                infoNote: "",
                isNonFatal: true,
                checkSpecialFiles: true,
                guardedPaths: [fifoBundle.path]
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Subsequent op must not run after FIFO abort",
                command: "echo should_not_execute_fifo_1",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                guardedPaths: [target.path]
            )
        ]
        let nestedFifoOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: nestedFifoOps, markerNonce: nonce))
        let nestedFifoPending = nestedFifoOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let nestedFifoParsed = RepairEngine.parsePrivilegedBatchOutput(output: nestedFifoOut, ops: nestedFifoOps, pendingSteps: nestedFifoPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(nestedFifoParsed.succeeded, "Nested FIFO hit must abort privileged batch even on isNonFatal + ignoreMissingAttr op")
        XCTAssertEqual(nestedFifoParsed.steps[1].exitCode, -1, "Subsequent step must be skipped after special-file abort")

        let directFifoOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Direct FIFO target with checkSpecialFiles=false",
                command: "echo should_not_execute_direct_fifo",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: false,
                guardedPaths: [nestedFifo.path]
            )
        ]
        let directFifoOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: directFifoOps, markerNonce: nonce))
        let directFifoPending = directFifoOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let directFifoParsed = RepairEngine.parsePrivilegedBatchOutput(output: directFifoOut, ops: directFifoOps, pendingSteps: directFifoPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(directFifoParsed.succeeded, "Direct FIFO guardedPath must abort privileged batch immediately")

        // Privileged root-side nested bundle symlink guard (`nestedSymlinkContainmentRoot`):
        // 1. Escaping symlink + structural _CodeSignature symlink + chained deep dangling escape MUST abort
        // 2. Legitimate internal & cross-subbundle (within parent bundle) symlinks MUST pass
        let nestedSymBundle = canonicalDir.appendingPathComponent("PrivSym.app")
        let helperApp = nestedSymBundle.appendingPathComponent("Contents/Frameworks/Helper.app")
        try fm.createDirectory(at: helperApp.appendingPathComponent("Contents/Library"), withIntermediateDirectories: true)
        try fm.createDirectory(at: nestedSymBundle.appendingPathComponent("Contents/Library/LaunchServices"), withIntermediateDirectories: true)
        try fm.createDirectory(at: nestedSymBundle.appendingPathComponent("Contents/Resources/a/b/c"), withIntermediateDirectories: true)
        // Cross-subbundle symlink staying inside parent PrivSym.app (like OrbStack Helper.app) -> MUST PASS
        try fm.createSymbolicLink(
            atPath: helperApp.appendingPathComponent("Contents/Library/LaunchServices").path,
            withDestinationPath: "../../../../Library/LaunchServices"
        )
        let okSymOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign Helper.app with valid cross-subbundle symlink inside PrivSym.app",
                command: "echo helper_signed_ok",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: nestedSymBundle.path,
                guardedPaths: [helperApp.path]
            )
        ]
        let okSymOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: okSymOps, markerNonce: nonce))
        let okSymPending = okSymOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let okSymParsed = RepairEngine.parsePrivilegedBatchOutput(output: okSymOut, ops: okSymOps, pendingSteps: okSymPending, totalMs: 10, markerNonce: nonce)
        XCTAssertTrue(okSymParsed.succeeded, "Valid cross-subbundle symlink staying within top-level containmentRoot must succeed")

        // Now plant a chained dangling symlink escape (`a/b/c/up -> PrivSym.app`, `a/b/c/trick -> up/../../../Library/pwn`) -> MUST ABORT
        try fm.createSymbolicLink(
            atPath: nestedSymBundle.appendingPathComponent("Contents/Resources/a/b/c/up").path,
            withDestinationPath: nestedSymBundle.path
        )
        try fm.createSymbolicLink(
            atPath: nestedSymBundle.appendingPathComponent("Contents/Resources/a/b/c/trick").path,
            withDestinationPath: "up/../../../Library/pwn"
        )
        let badSymOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with chained dangling symlink escape",
                command: "echo should_not_sign_bad_sym",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: nestedSymBundle.path,
                guardedPaths: [nestedSymBundle.path]
            ),
            RepairEngine.PrivilegedBatchOp(
                title: "Step 1 must not execute after nested symlink abort",
                command: "echo should_not_run_after_bad_sym",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false
            )
        ]
        let badSymOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: badSymOps, markerNonce: nonce))
        let badSymPending = badSymOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let badSymParsed = RepairEngine.parsePrivilegedBatchOutput(output: badSymOut, ops: badSymOps, pendingSteps: badSymPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(badSymParsed.succeeded, "Chained dangling symlink escape must abort root signing batch")
        XCTAssertEqual(badSymParsed.steps[1].exitCode, -1, "Subsequent step must be skipped after nested symlink violation")

        // Round 8 privileged root-side regressions:
        // 1. Trailing `\n` sibling file (`/dir/NewlineTarget.app\n`) must NOT match `$__cg_root` via $(realpath) newline stripping
        let nlBundle = canonicalDir.appendingPathComponent("NewlineTarget.app")
        try fm.createDirectory(at: nlBundle.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        let nlExternal = canonicalDir.appendingPathComponent("NewlineTarget.app\n")
        try "external-newline-victim".write(to: nlExternal, atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(at: nlBundle.appendingPathComponent("Contents/MacOS/MyApp"), withDestinationURL: nlExternal)
        let nlOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with trailing-newline sibling escape symlink",
                command: "echo should_not_escape_via_newline",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: nlBundle.path,
                guardedPaths: [nlBundle.path]
            )
        ]
        let nlOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: nlOps, markerNonce: nonce))
        let nlPending = nlOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let nlParsed = RepairEngine.parsePrivilegedBatchOutput(output: nlOut, ops: nlOps, pendingSteps: nlPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(nlParsed.succeeded, "Symlink to `<bundle>\\n` must be rejected by realpath `&& printf x` sentinel")

        // 2. Lowercase `_codesignature` symlink must be caught by root-side case-insensitive pattern
        let ciPrivBundle = canonicalDir.appendingPathComponent("CaseInsensPriv.app")
        try fm.createDirectory(at: ciPrivBundle.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: ciPrivBundle.appendingPathComponent("Contents/_codesignature").path, withDestinationPath: "Resources")
        let ciOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with lowercase _codesignature symlink",
                command: "echo should_not_run_ci_symlink",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: ciPrivBundle.path,
                guardedPaths: [ciPrivBundle.path]
            )
        ]
        let ciOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: ciOps, markerNonce: nonce))
        let ciPending = ciOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let ciParsed = RepairEngine.parsePrivilegedBatchOutput(output: ciOut, ops: ciOps, pendingSteps: ciPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(ciParsed.succeeded, "Lowercase _codesignature symlink must abort root signing batch")

        // 3. Root-side Info.plist CFBundleExecutable traversal TOCTOU guard (`__cg_find_unsafe_plist`)
        let plistPrivBundle = canonicalDir.appendingPathComponent("PlistTravPriv.app")
        try fm.createDirectory(at: plistPrivBundle.appendingPathComponent("Contents/PlugIns/Sub.appex/Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../../../../../tmp/evil</string></dict></plist>
        """.write(to: plistPrivBundle.appendingPathComponent("Contents/PlugIns/Sub.appex/Contents/Info.plist"), atomically: true, encoding: .utf8)
        let plOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with nested traversal Info.plist",
                command: "echo should_not_run_bad_plist",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: plistPrivBundle.path,
                guardedPaths: [plistPrivBundle.path]
            )
        ]
        let plOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: plOps, markerNonce: nonce))
        let plPending = plOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let plParsed = RepairEngine.parsePrivilegedBatchOutput(output: plOut, ops: plOps, pendingSteps: plPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(plParsed.succeeded, "Nested traversal Info.plist must abort root signing batch via __cg_find_unsafe_plist")

        // Round 9 root-side APFS Unicode folding regressions (`U+017F` `ſ` & `U+FB06` `ﬆ`)
        let uniPrivBundle = canonicalDir.appendingPathComponent("UniPlistPriv.app")
        try fm.createDirectory(at: uniPrivBundle.appendingPathComponent("Contents/PlugIns/Sub.appex/Content\u{017f}"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../../../../../tmp/evil</string></dict></plist>
        """.write(to: uniPrivBundle.appendingPathComponent("Contents/PlugIns/Sub.appex/Content\u{017f}/Info.pli\u{fb06}"), atomically: true, encoding: .utf8)
        let uniPlOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with APFS Unicode-folded Info.pliﬆ traversal",
                command: "echo should_not_run_unicode_plist",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: uniPrivBundle.path,
                guardedPaths: [uniPrivBundle.path]
            )
        ]
        let uniPlOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: uniPlOps, markerNonce: nonce))
        let uniPlPending = uniPlOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let uniPlParsed = RepairEngine.parsePrivilegedBatchOutput(output: uniPlOut, ops: uniPlOps, pendingSteps: uniPlPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(uniPlParsed.succeeded, "APFS Unicode-folded Info.pliﬆ traversal must abort root signing batch via kernel oracle")

        let uniSymBundle = canonicalDir.appendingPathComponent("UniSymPriv.app")
        try fm.createDirectory(at: uniSymBundle.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: uniSymBundle.appendingPathComponent("Contents/_Code\u{017f}ignature").path, withDestinationPath: "Resources")
        let uniSymOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with APFS Unicode-folded _Codeſignature symlink",
                command: "echo should_not_run_unicode_symlink",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                nestedSymlinkContainmentRoot: uniSymBundle.path,
                guardedPaths: [uniSymBundle.path]
            )
        ]
        let uniSymOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: uniSymOps, markerNonce: nonce))
        let uniSymPending = uniSymOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let uniSymParsed = RepairEngine.parsePrivilegedBatchOutput(output: uniSymOut, ops: uniSymOps, pendingSteps: uniSymPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(uniSymParsed.succeeded, "APFS Unicode-folded _Codeſignature symlink must abort root signing batch via kernel oracle")

        // Round 10 privileged batch regressions:
        // 1. Root-side immutable `targetRoot` lexical containment rejects drifted external path even when both paths have zero symlinks
        let externalFile = canonicalDir.appendingPathComponent("outside_target.bin")
        try "untouched".write(to: externalFile, atomically: true, encoding: .utf8)
        let driftedOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Drifted chmod outside targetRoot",
                command: "echo should_not_chmod_external",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                targetRoot: nestedSymBundle.path,
                guardedPaths: [externalFile.path]
            )
        ]
        let driftedOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: driftedOps, markerNonce: nonce))
        let driftedPending = driftedOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let driftedParsed = RepairEngine.parsePrivilegedBatchOutput(output: driftedOut, ops: driftedOps, pendingSteps: driftedPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(driftedParsed.succeeded, "Privileged batch must reject any guardedPath outside immutable targetRoot")

        // 2. Root-side `__cg_find_unsafe_plist` catches `NSExecutable`, `CFBundleExecutable-macos`, `Info-macoſ.pliﬆ`, and array executable
        let altPlistBundle = canonicalDir.appendingPathComponent("AltPlistPriv.app")
        try fm.createDirectory(at: altPlistBundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>Benign</string><key>CFBundleExecutable-macos</key><string>../../evil</string></dict></plist>
        """.write(to: altPlistBundle.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        let altPlOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with CFBundleExecutable-macos traversal",
                command: "echo should_not_sign_alt_key",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: altPlistBundle.path,
                nestedSymlinkContainmentRoot: altPlistBundle.path,
                guardedPaths: [altPlistBundle.path]
            )
        ]
        let altPlOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: altPlOps, markerNonce: nonce))
        let altPlPending = altPlOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let altPlParsed = RepairEngine.parsePrivilegedBatchOutput(output: altPlOut, ops: altPlOps, pendingSteps: altPlPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(altPlParsed.succeeded, "CFBundleExecutable-macos traversal must abort root signing batch")

        let infoMacosPrivBundle = canonicalDir.appendingPathComponent("InfoMacosPriv.app")
        try fm.createDirectory(at: infoMacosPrivBundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>NSExecutable</key><string>../../evil</string></dict></plist>
        """.write(to: infoMacosPrivBundle.appendingPathComponent("Contents/Info-maco\u{017f}.pli\u{fb06}"), atomically: true, encoding: .utf8)
        let imOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with Unicode Info-macoſ.pliﬆ NSExecutable traversal",
                command: "echo should_not_sign_info_macos",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: infoMacosPrivBundle.path,
                nestedSymlinkContainmentRoot: infoMacosPrivBundle.path,
                guardedPaths: [infoMacosPrivBundle.path]
            )
        ]
        let imOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: imOps, markerNonce: nonce))
        let imPending = imOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let imParsed = RepairEngine.parsePrivilegedBatchOutput(output: imOut, ops: imOps, pendingSteps: imPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(imParsed.succeeded, "Unicode Info-macoſ.pliﬆ NSExecutable traversal must abort root signing batch")

        // Round 11 privileged batch regression: NUL-bearing `bplist00` & OpenStep `Info.plist` (which `plutil -convert xml1` rejects
        // while `plutil -lint -s` & CoreFoundation accept!) must FAIL CLOSED instead of failing open.
        let bplistBundle = canonicalDir.appendingPathComponent("NulBplistPriv.app")
        try fm.createDirectory(at: bplistBundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let nulDict: [String: Any] = ["Dummy": "a\u{0000}b", "CFBundleExecutable": "../../evil"]
        let bplistData = try PropertyListSerialization.data(fromPropertyList: nulDict, format: .binary, options: 0)
        try bplistData.write(to: bplistBundle.appendingPathComponent("Contents/Info.plist"))
        let bpOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with NUL-bearing bplist00 Info.plist",
                command: "echo should_not_sign_nul_bplist",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: bplistBundle.path,
                nestedSymlinkContainmentRoot: bplistBundle.path,
                guardedPaths: [bplistBundle.path]
            )
        ]
        let bpOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: bpOps, markerNonce: nonce))
        let bpPending = bpOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let bpParsed = RepairEngine.parsePrivilegedBatchOutput(output: bpOut, ops: bpOps, pendingSteps: bpPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(bpParsed.succeeded, "NUL-bearing bplist00 Info.plist must fail closed via plutil -lint -s fallback")

        let openstepBundle = canonicalDir.appendingPathComponent("NulOpenStepPriv.app")
        try fm.createDirectory(at: openstepBundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try "{ Dummy = \"a\\U0000b\"; CFBundleExecutable = \"../../evil\"; }\n"
            .write(to: openstepBundle.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        let osOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign bundle with NUL-bearing OpenStep Info.plist",
                command: "echo should_not_sign_nul_openstep",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: openstepBundle.path,
                nestedSymlinkContainmentRoot: openstepBundle.path,
                guardedPaths: [openstepBundle.path]
            )
        ]
        let osOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: osOps, markerNonce: nonce))
        let osPending = osOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let osParsed = RepairEngine.parsePrivilegedBatchOutput(output: osOut, ops: osOps, pendingSteps: osPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(osParsed.succeeded, "NUL-bearing OpenStep Info.plist must fail closed via plutil -lint -s fallback")
    }

    // MARK: - Feature 2: Read-Only DMG Copy to Applications Validation & Atomic Install

    func testReadOnlyCopyValidationGuardsAndAtomicInstall() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateCopyApps")
        defer { try? fm.removeItem(at: workDir) }

        let srcApp = workDir.appendingPathComponent("CopyTarget.app")
        let macOSDir = srcApp.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.copytarget</string>
            <key>CFBundleName</key><string>CopyTarget</string>
            <key>CFBundleExecutable</key><string>CopyTarget</string>
            <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>
        """.write(to: srcApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\nexit 0\n".write(to: macOSDir.appendingPathComponent("CopyTarget"), atomically: true, encoding: .utf8)

        let fakeAppsDir = workDir.appendingPathComponent("Applications")
        try fm.createDirectory(at: fakeAppsDir, withIntermediateDirectories: true)

        // 1. Writable source rejected when requireReadOnlySource == true
        let notReadOnly = await RepairEngine.copyReadOnlyAppToApplications(
            from: srcApp,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: true
        )
        XCTAssertNil(notReadOnly.url)
        XCTAssertEqual(notReadOnly.error, L("engine.err_not_readonly_source"))

        // 2. Top-level symlink rejected
        let symApp = workDir.appendingPathComponent("SymApp.app")
        try fm.createSymbolicLink(at: symApp, withDestinationURL: srcApp)
        let symRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: symApp,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(symRes.url)

        // 3. Regular non-app file rejected
        let plainFile = workDir.appendingPathComponent("NotAnApp.txt")
        try "hello".write(to: plainFile, atomically: true, encoding: .utf8)
        let plainRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: plainFile,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(plainRes.url)

        // 4. Clean atomic install succeeds with zero leftover staging artifacts
        let okRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: srcApp,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(okRes.error)
        let installedURL = try XCTUnwrap(okRes.url)
        XCTAssertTrue(fm.fileExists(atPath: installedURL.appendingPathComponent("Contents/Info.plist").path))
        let appDirContents = try fm.contentsOfDirectory(atPath: fakeAppsDir.path)
        XCTAssertEqual(appDirContents, ["CopyTarget.app"], "Zero leftover staging directories should remain")

        // 5. Existing destination rejected when allowReplaceExisting == false
        let dupRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: srcApp,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(dupRes.url)
        XCTAssertEqual(dupRes.error, L("engine.err_app_already_exists", "CopyTarget.app"))

        // 6. Existing destination replaced safely when allowReplaceExisting == true
        let replaceRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: srcApp,
            allowReplaceExisting: true,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(replaceRes.error)
        XCTAssertNotNil(replaceRes.url)

        // 7. Symlink planted at destination MUST be rejected even when allowReplaceExisting == true
        let victimDir = workDir.appendingPathComponent("VictimFolder")
        try fm.createDirectory(at: victimDir, withIntermediateDirectories: true)
        try "keep".write(to: victimDir.appendingPathComponent("secret.txt"), atomically: true, encoding: .utf8)
        try fm.removeItem(at: installedURL)
        try fm.createSymbolicLink(at: installedURL, withDestinationURL: victimDir)
        let symDestRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: srcApp,
            allowReplaceExisting: true,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(symDestRes.url, "Must never replace or trash a symlinked destination path")
        XCTAssertTrue(fm.fileExists(atPath: victimDir.appendingPathComponent("secret.txt").path))

        // 8. Source bundle containing an SUID/SGID executable MUST be rejected upfront
        let suidApp = workDir.appendingPathComponent("SuidBad.app")
        try fm.copyItem(at: srcApp, to: suidApp)
        let suidBin = suidApp.appendingPathComponent("Contents/MacOS/CopyTarget")
        XCTAssertEqual(chmod(suidBin.path, 0o4755), 0)
        XCTAssertNotNil(RepairEngine.firstSetuidOrSetgidFile(in: suidApp))
        let suidRes = await RepairEngine.copyReadOnlyAppToApplications(
            from: suidApp,
            allowReplaceExisting: false,
            destinationDirectory: fakeAppsDir.path,
            requireReadOnlySource: false
        )
        XCTAssertNil(suidRes.url, "Bundles containing SUID/SGID binaries must be rejected")

        // 9. Privileged copy script end-to-end verification (atomic RENAME_EXCL, RENAME_SWAP, no mv directory-nesting, Unicode + quote names, SUID stripping)
        let canonicalWork = try XCTUnwrap(ShellHelper.realPath(of: workDir))
        let privDestDir = canonicalWork + "/PrivApps"
        try fm.createDirectory(atPath: privDestDir, withIntermediateDirectories: true)
        let unicodeSrc = canonicalWork + "/测试'App.app"
        try fm.copyItem(atPath: srcApp.path, toPath: unicodeSrc)
        let unicodeDest = privDestDir + "/测试'App.app"

        // 9a. Fresh install with allowReplaceExisting=false succeeds
        let freshScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: unicodeSrc,
            destDirPath: privDestDir,
            destPath: unicodeDest,
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let freshOut = await ShellHelper.runShell(freshScript)
        XCTAssertEqual(freshOut.exitCode, 0, "Privileged copy script fresh install failed: \(freshOut.combined)")
        XCTAssertTrue(fm.fileExists(atPath: unicodeDest + "/Contents/Info.plist"))

        // 9b. Existing directory with allowReplaceExisting=false MUST fail with __CG_EXISTS__ (NEVER nest inside existing dir!)
        let exclOut = await ShellHelper.runShell(freshScript)
        XCTAssertNotEqual(exclOut.exitCode, 0, "RENAME_EXCL must fail when destination directory already exists")
        XCTAssertTrue(exclOut.combined.contains("__CG_EXISTS__"))
        let nestedCheck = try fm.contentsOfDirectory(atPath: unicodeDest)
        XCTAssertEqual(nestedCheck, ["Contents"], "Destination bundle must NOT have a nested .app injected inside it")

        // 9c. Existing directory with allowReplaceExisting=true atomically swaps via RENAME_SWAP
        try "v2".write(toFile: unicodeSrc + "/Contents/version2.txt", atomically: true, encoding: .utf8)
        let swapScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: unicodeSrc,
            destDirPath: privDestDir,
            destPath: unicodeDest,
            allowReplaceExisting: true,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let swapOut = await ShellHelper.runShell(swapScript)
        XCTAssertEqual(swapOut.exitCode, 0, "Privileged copy script RENAME_SWAP failed: \(swapOut.combined)")
        XCTAssertTrue(fm.fileExists(atPath: unicodeDest + "/Contents/version2.txt"))

        // 9d. Symlinked destination rejected by privileged copy script even when allowReplaceExisting=true
        let symDestPath = privDestDir + "/SymTarget.app"
        try fm.createSymbolicLink(atPath: symDestPath, withDestinationPath: victimDir.path)
        let symPrivScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: unicodeSrc,
            destDirPath: privDestDir,
            destPath: symDestPath,
            allowReplaceExisting: true,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let symPrivOut = await ShellHelper.runShell(symPrivScript)
        XCTAssertNotEqual(symPrivOut.exitCode, 0)
        XCTAssertTrue(symPrivOut.combined.contains("__CG_SYMLINK__"))
        XCTAssertTrue(fm.fileExists(atPath: victimDir.appendingPathComponent("secret.txt").path))

        // 9e. Hardened root plist validator rejects platform-qualified CFBundleExecutable-macos traversal, non-string array, and symlinked sibling executable
        let craftedPlistApp = canonicalWork + "/CraftedPlist.app"
        try fm.copyItem(atPath: srcApp.path, toPath: craftedPlistApp)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>CopyTarget</string>
            <key>CFBundleExecutable-macos</key><string>../../../../bin/sh</string>
        </dict></plist>
        """.write(toFile: craftedPlistApp + "/Contents/Info.plist", atomically: true, encoding: .utf8)
        let craftedOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: craftedPlistApp,
            destDirPath: privDestDir,
            destPath: privDestDir + "/CraftedPlist.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertNotEqual(craftedOut.exitCode, 0)
        XCTAssertTrue(craftedOut.combined.contains("__CG_PLIST__"), "Root script must reject CFBundleExecutable-macos traversal: \(craftedOut.combined)")

        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><array><string>../../../evil</string></array>
        </dict></plist>
        """.write(toFile: craftedPlistApp + "/Contents/Info.plist", atomically: true, encoding: .utf8)
        let arrayOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: craftedPlistApp,
            destDirPath: privDestDir,
            destPath: privDestDir + "/CraftedPlist.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertNotEqual(arrayOut.exitCode, 0)
        XCTAssertTrue(arrayOut.combined.contains("__CG_PLIST__"), "Root script must reject non-string array CFBundleExecutable")

        let symExecApp = canonicalWork + "/SymExec.app"
        try fm.copyItem(atPath: srcApp.path, toPath: symExecApp)
        try fm.createDirectory(atPath: symExecApp + "/Contents/Resources", withIntermediateDirectories: true)
        try "#!/bin/sh\nexit 0\n".write(toFile: symExecApp + "/Contents/Resources/real_bin", atomically: true, encoding: .utf8)
        try fm.removeItem(atPath: symExecApp + "/Contents/MacOS/CopyTarget")
        try fm.createSymbolicLink(atPath: symExecApp + "/Contents/MacOS/CopyTarget", withDestinationPath: "../Resources/real_bin")
        let symExecOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: symExecApp,
            destDirPath: privDestDir,
            destPath: privDestDir + "/SymExec.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertNotEqual(symExecOut.exitCode, 0)
        XCTAssertTrue(symExecOut.combined.contains("__CG_PLIST__"), "Root script must reject symlinked declared sibling executable")

        // 9f. Legitimate macOS app with nested NSServices -> NSExecutable key MUST PASS root plist validator
        let nsServicesApp = canonicalWork + "/ServicesApp.app"
        try fm.copyItem(atPath: srcApp.path, toPath: nsServicesApp)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.services</string>
            <key>CFBundleExecutable</key><string>CopyTarget</string>
            <key>NSServices</key>
            <array>
                <dict>
                    <key>NSExecutable</key><string>CopyTarget</string>
                    <key>NSMessage</key><string>handleService</string>
                </dict>
            </array>
        </dict></plist>
        """.write(toFile: nsServicesApp + "/Contents/Info.plist", atomically: true, encoding: .utf8)
        let nsServicesOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: nsServicesApp,
            destDirPath: privDestDir,
            destPath: privDestDir + "/ServicesApp.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertEqual(nsServicesOut.exitCode, 0, "Legitimate nested NSServices NSExecutable must pass root plist validation: \(nsServicesOut.combined)")

        // 9g. firstSetuidOrSetgidFile must fail closed on 0400 (readable, non-searchable) subdirectory
        let mode0400App = workDir.appendingPathComponent("Mode0400.app")
        let hiddenDir = mode0400App.appendingPathComponent("Contents/Hidden")
        try fm.createDirectory(at: hiddenDir, withIntermediateDirectories: true)
        try "x".write(to: hiddenDir.appendingPathComponent("child"), atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(hiddenDir.path, 0o400), 0)
        defer { _ = chmod(hiddenDir.path, 0o700) }
        XCTAssertNotNil(RepairEngine.firstSetuidOrSetgidFile(in: mode0400App), "firstSetuidOrSetgidFile must fail closed when lstat fails inside a 0400 dir")
    }

    func testPrivilegedCopyScriptAllowsSparkleDanglingInternalSymlinkAndRejectsDanglingEscape() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateSparkleCopy")
        defer { try? fm.removeItem(at: workDir) }

        let canonicalWork = try XCTUnwrap(ShellHelper.realPath(of: workDir))
        let destDir = canonicalWork + "/Apps"
        try fm.createDirectory(atPath: destDir, withIntermediateDirectories: true)

        let sparkleApp = canonicalWork + "/SparkleApp.app"
        try fm.createDirectory(atPath: sparkleApp + "/Contents/MacOS", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: sparkleApp + "/Contents/Frameworks/Sparkle.framework/Versions/A/Resources", withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.sparkle</string>
            <key>CFBundleExecutable</key><string>SparkleApp</string>
        </dict></plist>
        """.write(toFile: sparkleApp + "/Contents/Info.plist", atomically: true, encoding: .utf8)
        try "#!/bin/sh\nexit 0\n".write(toFile: sparkleApp + "/Contents/MacOS/SparkleApp", atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(
            atPath: sparkleApp + "/Contents/Frameworks/Sparkle.framework/Versions/Current",
            withDestinationPath: "A"
        )
        // Legitimate dangling internal symlink shipped by Sparkle.framework (Versions/A/XPCServices does not exist)
        try fm.createSymbolicLink(
            atPath: sparkleApp + "/Contents/Frameworks/Sparkle.framework/XPCServices",
            withDestinationPath: "Versions/Current/XPCServices"
        )

        let okScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: sparkleApp,
            destDirPath: destDir,
            destPath: destDir + "/SparkleApp.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let okOut = await ShellHelper.runShell(okScript)
        XCTAssertEqual(okOut.exitCode, 0, "Sparkle dangling internal XPCServices symlink must pass privileged copy script: \(okOut.combined)")
        XCTAssertTrue(fm.fileExists(atPath: destDir + "/SparkleApp.app/Contents/Info.plist"))

        // Now add an escaping dangling symlink -> MUST be rejected by shared __cg_find_unsafe_symlink
        try fm.createSymbolicLink(
            atPath: sparkleApp + "/Contents/Frameworks/Sparkle.framework/EscapeLink",
            withDestinationPath: "../../../../../../tmp/nonexistent_outside_escape"
        )
        let badScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: sparkleApp,
            destDirPath: destDir,
            destPath: destDir + "/SparkleEscape.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let badOut = await ShellHelper.runShell(badScript)
        XCTAssertNotEqual(badOut.exitCode, 0)
        XCTAssertTrue(badOut.combined.contains("__CG_SYMLINK__"), "Escaping dangling symlink must be rejected in privileged copy script")
    }

    func testGeneratedPrivilegedScriptsPassPOSIXSyntaxCheck() async {
        let batchOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Syntax Check Op",
                command: "/usr/bin/xattr -rds com.apple.quarantine -- /private/tmp/Test.app",
                ignoreMissingAttr: true,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: "/private/tmp/Test.app",
                nestedSymlinkContainmentRoot: "/private/tmp/Test.app",
                guardedPaths: ["/private/tmp/Test.app"],
                entitlementsBase64: Data("e30=".utf8).base64EncodedString(),
                localEntitlementsPath: "/private/tmp/ent_0.plist"
            )
        ]
        let batchScript = RepairEngine.buildPrivilegedBatchScript(ops: batchOps, markerNonce: "SYNTAXTEST")
        let batchLint = await ShellHelper.run(executable: "/bin/sh", arguments: ["-n"], stdinData: Data(batchScript.utf8))
        XCTAssertEqual(batchLint.exitCode, 0, "Generated batch script failed sh -n: \(batchLint.stderr)")

        let copyScript = RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: "/private/tmp/stage/Test.app",
            destDirPath: "/Applications",
            destPath: "/Applications/Test.app",
            allowReplaceExisting: true,
            ownerUID: getuid(),
            ownerGID: getgid()
        )
        let copyLint = await ShellHelper.run(executable: "/bin/sh", arguments: ["-n"], stdinData: Data(copyScript.utf8))
        XCTAssertEqual(copyLint.exitCode, 0, "Generated copy script failed sh -n: \(copyLint.stderr)")
    }

    func testRound2HardeningRootDanglingExcursionInfoTildeMacAndBatchSiblingSymlink() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateRound2Priv")
        defer { try? fm.removeItem(at: workDir) }
        let canonicalWork = try XCTUnwrap(ShellHelper.realPath(of: workDir))
        let destDir = canonicalWork + "/Apps"
        try fm.createDirectory(atPath: destDir, withIntermediateDirectories: true)
        let nonce = "ROUND2NONCE"

        func makeBaseApp(named name: String) throws -> String {
            let appPath = canonicalWork + "/\(name)"
            try fm.createDirectory(atPath: appPath + "/Contents/MacOS", withIntermediateDirectories: true)
            try fm.createDirectory(atPath: appPath + "/Contents/Resources", withIntermediateDirectories: true)
            try """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
                <key>CFBundleIdentifier</key><string>com.test.r2</string>
                <key>CFBundleExecutable</key><string>AppBin</string>
            </dict></plist>
            """.write(toFile: appPath + "/Contents/Info.plist", atomically: true, encoding: .utf8)
            try "#!/bin/sh\nexit 0\n".write(toFile: appPath + "/Contents/MacOS/AppBin", atomically: true, encoding: .utf8)
            return appPath
        }

        // 1. Dangling-symlink external excursion rejected in BOTH buildPrivilegedBatchScript AND buildPrivilegedCopyScript
        let excApp = try makeBaseApp(named: "ExcRoot.app")
        try fm.createSymbolicLink(
            atPath: excApp + "/Contents/Resources/hop_rel",
            withDestinationPath: "../../../../cg_nonexistent_hop/../ExcRoot.app/Contents/Resources/x"
        )
        let excBatchOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign ExcRoot.app",
                command: "echo should_not_sign",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: excApp,
                nestedSymlinkContainmentRoot: excApp,
                guardedPaths: [excApp]
            )
        ]
        let excBatchOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: excBatchOps, markerNonce: nonce))
        let excBatchPending = excBatchOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) }
        let excBatchParsed = RepairEngine.parsePrivilegedBatchOutput(output: excBatchOut, ops: excBatchOps, pendingSteps: excBatchPending, totalMs: 10, markerNonce: nonce)
        XCTAssertFalse(excBatchParsed.succeeded, "Root batch script must reject relative dangling-symlink excursion")

        let excCopyOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: excApp,
            destDirPath: destDir,
            destPath: destDir + "/ExcRoot.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertNotEqual(excCopyOut.exitCode, 0)
        XCTAssertTrue(excCopyOut.combined.contains("__CG_SYMLINK__"), "Root copy script must reject relative dangling-symlink excursion")

        // 2. `Info-macos~mac.pliſt` and `Info~mac.pliﬆ` traversal rejected in BOTH batch & copy scripts
        for (idx, filename) in ["Info-macos~mac.pli\u{017f}t", "Info~mac.pli\u{fb06}"].enumerated() {
            let tildeApp = try makeBaseApp(named: "TildePriv\(idx).app")
            try """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../../../../../tmp/evil</string></dict></plist>
            """.write(toFile: tildeApp + "/Contents/\(filename)", atomically: true, encoding: .utf8)

            let ops = [
                RepairEngine.PrivilegedBatchOp(
                    title: "Sign TildePriv\(idx)",
                    command: "echo should_not_sign",
                    ignoreMissingAttr: false,
                    infoNote: "",
                    isNonFatal: false,
                    checkSpecialFiles: true,
                    targetRoot: tildeApp,
                    nestedSymlinkContainmentRoot: tildeApp,
                    guardedPaths: [tildeApp]
                )
            ]
            let batchOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: ops, markerNonce: nonce))
            let parsed = RepairEngine.parsePrivilegedBatchOutput(
                output: batchOut,
                ops: ops,
                pendingSteps: ops.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
                totalMs: 10,
                markerNonce: nonce
            )
            XCTAssertFalse(parsed.succeeded, "Root batch script must reject \(filename) traversal")

            let copyOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
                userStageAppPath: tildeApp,
                destDirPath: destDir,
                destPath: destDir + "/TildePriv\(idx).app",
                allowReplaceExisting: false,
                ownerUID: getuid(),
                ownerGID: getgid()
            ))
            XCTAssertNotEqual(copyOut.exitCode, 0)
            XCTAssertTrue(copyOut.combined.contains("__CG_PLIST__"), "Root copy script must reject \(filename) traversal")
        }

        // 3. Sibling executable symlink inside Contents/MacOS/ rejected in buildPrivilegedBatchScript
        let symExecApp = try makeBaseApp(named: "BatchSymExec.app")
        try "#!/bin/sh\nexit 0\n".write(toFile: symExecApp + "/Contents/Resources/real_exec", atomically: true, encoding: .utf8)
        try fm.removeItem(atPath: symExecApp + "/Contents/MacOS/AppBin")
        try fm.createSymbolicLink(atPath: symExecApp + "/Contents/MacOS/AppBin", withDestinationPath: "../Resources/real_exec")
        let symExecOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign BatchSymExec.app",
                command: "echo should_not_sign_sym_exec",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: symExecApp,
                nestedSymlinkContainmentRoot: symExecApp,
                guardedPaths: [symExecApp]
            )
        ]
        let symExecOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: symExecOps, markerNonce: nonce))
        let symExecParsed = RepairEngine.parsePrivilegedBatchOutput(
            output: symExecOut,
            ops: symExecOps,
            pendingSteps: symExecOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
            totalMs: 10,
            markerNonce: nonce
        )
        XCTAssertFalse(symExecParsed.succeeded, "Root batch script must reject symlinked declared sibling executable in Contents/MacOS")

        // 4. Legitimate versioned `.framework` with top-level symlink `Solo -> Versions/Current/Solo` MUST PASS batch script!
        let legitFw = canonicalWork + "/Solo.framework"
        try fm.createDirectory(atPath: legitFw + "/Versions/A/Resources", withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.solo</string>
            <key>CFBundleExecutable</key><string>Solo</string>
        </dict></plist>
        """.write(toFile: legitFw + "/Versions/A/Resources/Info.plist", atomically: true, encoding: .utf8)
        try "#!/bin/sh\nexit 0\n".write(toFile: legitFw + "/Versions/A/Solo", atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(atPath: legitFw + "/Versions/Current", withDestinationPath: "A")
        try fm.createSymbolicLink(atPath: legitFw + "/Solo", withDestinationPath: "Versions/Current/Solo")
        try fm.createSymbolicLink(atPath: legitFw + "/Resources", withDestinationPath: "Versions/Current/Resources")
        let fwOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign legitimate versioned framework",
                command: "echo fw_ok",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: legitFw,
                nestedSymlinkContainmentRoot: legitFw,
                guardedPaths: [legitFw]
            )
        ]
        let fwOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: fwOps, markerNonce: nonce))
        let fwParsed = RepairEngine.parsePrivilegedBatchOutput(
            output: fwOut,
            ops: fwOps,
            pendingSteps: fwOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
            totalMs: 10,
            markerNonce: nonce
        )
        XCTAssertTrue(fwParsed.succeeded, "Legitimate versioned framework with top-level symlink must pass root batch script: \(fwParsed.error)")

        // 5. APFS Unicode-folded `Contentſ/Info.plist` + `Contentſ/MacOS/AppBin` internal symlink MUST be caught by kernel `-ef` oracle
        let uniContentsApp = canonicalWork + "/UniContentsSym.app"
        try fm.createDirectory(atPath: uniContentsApp + "/Content\u{017f}/MacOS", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: uniContentsApp + "/Content\u{017f}/Resources", withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.unicontents</string>
            <key>CFBundleExecutable</key><string>AppBin</string>
        </dict></plist>
        """.write(toFile: uniContentsApp + "/Content\u{017f}/Info.plist", atomically: true, encoding: .utf8)
        try "#!/bin/sh\nexit 0\n".write(toFile: uniContentsApp + "/Content\u{017f}/Resources/real_exec", atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(
            atPath: uniContentsApp + "/Content\u{017f}/MacOS/AppBin",
            withDestinationPath: "../Resources/real_exec"
        )
        let uniContentsOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign UniContentsSym.app",
                command: "echo should_not_sign_uni_contents",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: uniContentsApp,
                nestedSymlinkContainmentRoot: uniContentsApp,
                guardedPaths: [uniContentsApp]
            )
        ]
        let uniContentsBatchOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: uniContentsOps, markerNonce: nonce))
        let uniContentsParsed = RepairEngine.parsePrivilegedBatchOutput(
            output: uniContentsBatchOut,
            ops: uniContentsOps,
            pendingSteps: uniContentsOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
            totalMs: 10,
            markerNonce: nonce
        )
        XCTAssertFalse(uniContentsParsed.succeeded, "Root batch script must catch Contentſ/MacOS/AppBin symlink via kernel -ef oracle")

        let uniContentsCopyOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedCopyScript(
            userStageAppPath: uniContentsApp,
            destDirPath: destDir,
            destPath: destDir + "/UniContentsSym.app",
            allowReplaceExisting: false,
            ownerUID: getuid(),
            ownerGID: getgid()
        ))
        XCTAssertNotEqual(uniContentsCopyOut.exitCode, 0)
        XCTAssertTrue(uniContentsCopyOut.combined.contains("__CG_PLIST__"), "Root copy script must catch Contentſ/MacOS/AppBin symlink")

        // 6. Directory masquerading as sibling executable & whitespace-only CFBundleExecutable must be rejected
        let dirExecApp = try makeBaseApp(named: "DirSiblingExec.app")
        try fm.removeItem(atPath: dirExecApp + "/Contents/MacOS/AppBin")
        try fm.createDirectory(atPath: dirExecApp + "/Contents/MacOS/AppBin", withIntermediateDirectories: true)
        let dirExecOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign DirSiblingExec.app",
                command: "echo should_not_sign_dir_exec",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: dirExecApp,
                nestedSymlinkContainmentRoot: dirExecApp,
                guardedPaths: [dirExecApp]
            )
        ]
        let dirExecBatchOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: dirExecOps, markerNonce: nonce))
        let dirExecParsed = RepairEngine.parsePrivilegedBatchOutput(
            output: dirExecBatchOut,
            ops: dirExecOps,
            pendingSteps: dirExecOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
            totalMs: 10,
            markerNonce: nonce
        )
        XCTAssertFalse(dirExecParsed.succeeded, "Root batch script must reject directory sibling executable")

        let wsExecApp = try makeBaseApp(named: "WSBatchExec.app")
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>   </string></dict></plist>
        """.write(toFile: wsExecApp + "/Contents/Info.plist", atomically: true, encoding: .utf8)
        let wsExecOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Sign WSBatchExec.app",
                command: "echo should_not_sign_ws_exec",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                checkSpecialFiles: true,
                targetRoot: wsExecApp,
                nestedSymlinkContainmentRoot: wsExecApp,
                guardedPaths: [wsExecApp]
            )
        ]
        let wsExecOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: wsExecOps, markerNonce: nonce))
        let wsExecParsed = RepairEngine.parsePrivilegedBatchOutput(
            output: wsExecOut,
            ops: wsExecOps,
            pendingSteps: wsExecOps.map { CommandExecutionStep(title: $0.title, command: $0.command, usedAdminPrivileges: true, isRunning: true) },
            totalMs: 10,
            markerNonce: nonce
        )
        XCTAssertFalse(wsExecParsed.succeeded, "Root batch script must reject whitespace-only CFBundleExecutable")
    }
}
