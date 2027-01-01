import Foundation
import XCTest
@testable import ClearGate

final class ShellHelperTests: ClearGateTestCase {

    // MARK: - Quarantine & Shell Escaping / UTF-8 Decoding

    func testQuarantineParsingAndZeroEpoch() {
        let raw = "0083;65f00000;Google\\x20Chrome;12345678-1234-1234-1234-1234567890AB"
        let info = QuarantineInfo.parse(raw: raw)
        XCTAssertEqual(info.flagsHex, "0083")
        XCTAssertNotNil(info.timestamp)
        XCTAssertEqual(info.agentName, "Google\\x20Chrome")
        XCTAssertEqual(info.uuid, "12345678-1234-1234-1234-1234567890AB")

        // Epoch 0 must yield nil timestamp instead of 1970-01-01
        let zeroEpoch = QuarantineInfo.parse(raw: "0081;00000000;Safari;")
        XCTAssertNil(zeroEpoch.timestamp)
        XCTAssertNil(zeroEpoch.formattedDate)
    }

    func testShellEscapingRoundTripAndAppleScriptCRPreservation() async {
        let tricky = "/tmp/My App's $(id) `uname` \"quoted\" \\slash\nline2"
        let escaped = ShellHelper.escape(tricky)
        let out = await ShellHelper.runShell("printf '%s' \(escaped)")
        XCTAssertEqual(out.exitCode, 0)
        XCTAssertEqual(out.stdout, tricky, "ShellHelper.escape must round-trip exact bytes through /bin/sh without expansion")

        // escapeForAppleScript must preserve \r as \\r instead of deleting it
        let withCR = "/Applications/Icon\rTest\"\\A\nB"
        let asEscaped = ShellHelper.escapeForAppleScript(withCR)
        XCTAssertTrue(asEscaped.contains("\\r"), "CR must be escaped as \\r, not stripped")
        XCTAssertTrue(asEscaped.contains("\\n"))
        XCTAssertTrue(asEscaped.contains("\\\""))
        XCTAssertTrue(asEscaped.contains("\\\\"))

        // Round 13 regressions: Unicode combining marks & variation selectors fused onto `'`, `\`, `"`, `\n`, `\r`
        let combiningPayloads = [
            "/tmp/Test'\u{0301};echo INJECTED_0301;#.app",
            "/tmp/Test'\u{0300}$(echo INJECTED_0300)'\u{0300}.dylib",
            "/tmp/Test'\u{fe0f};echo INJECTED_FE0F;#.app",
            "/tmp/Test'\u{20e3}`echo INJECTED_20E3`'\u{20e3}.dylib"
        ]
        for payload in combiningPayloads {
            let esc = ShellHelper.escape(payload)
            let rt = await ShellHelper.runShell("printf '%s' \(esc)")
            XCTAssertEqual(rt.exitCode, 0)
            XCTAssertEqual(rt.stdout, payload, "ShellHelper.escape must escape raw 0x27 even when followed by combining mark/variation selector")
        }

        // Verify privileged batch `for __cg_p in ...` with combining-mark apostrophe payload does NOT execute injected subshell
        let injNonce = "COMB_ESC_NONCE"
        let injPath = "/private/tmp/lib'\u{0301}$(echo PWNED_IN_FOR_LOOP | tr _ -)'\u{0301}.dylib"
        let injOps = [
            RepairEngine.PrivilegedBatchOp(
                title: "Escaped combining-mark guardedPath",
                command: "printf '%s' \(ShellHelper.escape(injPath))",
                ignoreMissingAttr: false,
                infoNote: "",
                isNonFatal: false,
                targetRoot: "/private/tmp",
                guardedPaths: [injPath]
            )
        ]
        let injOut = await ShellHelper.runShell(RepairEngine.buildPrivilegedBatchScript(ops: injOps, markerNonce: injNonce))
        XCTAssertFalse(injOut.combined.contains("PWNED-IN-FOR-LOOP"), "Combining mark on apostrophe must never execute subshell inside root batch script")
        XCTAssertTrue(injOut.stdout.contains(injPath), "Literal combining-mark filename must round-trip untouched")

        // Verify escapeForAppleScript escapes raw `\`, `"`, `\n`, `\r` even when followed by U+0301 combining acute accent
        let combAS = "/tmp/a\\\u{0301}\"\u{0301}\n\u{0301}\r\u{0301}b"
        let escAS = ShellHelper.escapeForAppleScript(combAS)
        XCTAssertEqual(escAS, "/tmp/a\\\\\u{0301}\\\"\u{0301}\\n\u{0301}\\r\u{0301}b", "escapeForAppleScript must escape raw ASCII bytes even before combining marks")
    }

    func testNonUTF8SubprocessOutputUsesLossyDecodingInsteadOfWipingOutput() async {
        let out = await ShellHelper.runShell("printf 'PREFIX_'; printf '\\377\\376'; printf '_SUFFIX'")
        XCTAssertEqual(out.exitCode, 0)
        XCTAssertTrue(out.stdout.contains("PREFIX_"), "Lossy UTF-8 decoding must preserve valid text around invalid bytes")
        XCTAssertTrue(out.stdout.contains("_SUFFIX"))
    }

    func testShellHelperConcurrentLargeOutputAndStdinSIGPIPEResilience() async {
        // 1. High-concurrency large stdout stress test verifies zero PipeCollector data loss, reordering, or Obj-C exceptions
        await withTaskGroup(of: (Int, ProcessOutput).self) { group in
            for idx in 0..<20 {
                group.addTask {
                    let out = await ShellHelper.runShell("python3 -c \"print('L\(idx)_' + 'A'*120000 + '_END\(idx)')\"")
                    return (idx, out)
                }
            }
            for await (idx, out) in group {
                XCTAssertEqual(out.exitCode, 0)
                XCTAssertTrue(out.stdout.hasPrefix("L\(idx)_"))
                XCTAssertTrue(out.stdout.trimmingCharacters(in: .whitespacesAndNewlines).hasSuffix("_END\(idx)"))
                XCTAssertGreaterThan(out.stdout.count, 120_000)
            }
        }

        // 2. Early-exiting child with large stdin (>256KB) must NOT crash ClearGate with SIGPIPE
        let largeStdin = Data(repeating: 0x41, count: 300_000)
        let earlyExit = await ShellHelper.run(executable: "/usr/bin/true", arguments: [], stdinData: largeStdin)
        XCTAssertEqual(earlyExit.exitCode, 0)

        // 3. Failed process.run() (ENOENT) must return immediately without deadlocking PipeCollector
        let missingBin = await ShellHelper.run(
            executable: "/nonexistent/cleargate_missing_binary_\(UUID().uuidString)",
            arguments: [],
            stdinData: Data("payload".utf8)
        )
        XCTAssertEqual(missingBin.exitCode, -1)
        XCTAssertFalse(missingBin.stderr.isEmpty)

        // 4. Pre-cancelled Task calling ShellHelper.run must return immediately without deadlocking
        let cancelledTask = Task { () -> ProcessOutput in
            withUnsafeCurrentTask { $0?.cancel() }
            return await ShellHelper.run(executable: "/bin/echo", arguments: ["hi"], stdinData: Data("in".utf8))
        }
        let cancelledOut = await cancelledTask.value
        XCTAssertEqual(cancelledOut.exitCode, -2)
    }

    func testPermissionErrorDistinguishesReadOnlyVolumeAndMissingFiles() {
        let ro = ProcessOutput(stdout: "", stderr: "xattr: [Errno 30] Read-only file system: '/Volumes/App/Foo.app'", exitCode: 1, durationMs: 1)
        XCTAssertTrue(ShellHelper.isReadOnlyFileSystemError(ro))
        XCTAssertFalse(ShellHelper.isPermissionError(ro), "Read-only volume must not trigger a futile admin password prompt")

        let missing = ProcessOutput(stdout: "", stderr: "unable to open /tmp/doesnotexist: No such file or directory", exitCode: 1, durationMs: 1)
        XCTAssertFalse(ShellHelper.isPermissionError(missing))

        let denied = ProcessOutput(stdout: "", stderr: "chmod: Unable to change file mode: Operation not permitted", exitCode: 1, durationMs: 1)
        XCTAssertTrue(ShellHelper.isPermissionError(denied))
    }

    // MARK: - Mach-O & Classification Edge Cases

    func testMachODetectionAndSymlinkedBinaryClassification() throws {
        let fm = FileManager.default
        let dir = try makeTempDir("ClearGateMachOTest")
        defer { try? fm.removeItem(at: dir) }

        let javaClassURL = dir.appendingPathComponent("Hello.class")
        let javaBytes = Data([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41])
        try javaBytes.write(to: javaClassURL)
        XCTAssertFalse(ShellHelper.isMachOFile(at: javaClassURL))

        let disguisedJavaURL = dir.appendingPathComponent("HelloBytecode")
        try javaBytes.write(to: disguisedJavaURL)
        XCTAssertFalse(ShellHelper.isMachOFile(at: disguisedJavaURL))

        let fatURL = dir.appendingPathComponent("universal_bin")
        try Data([0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02]).write(to: fatURL)
        XCTAssertTrue(ShellHelper.isMachOFile(at: fatURL))

        let macho64URL = dir.appendingPathComponent("arm64_bin")
        try Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01]).write(to: macho64URL)
        XCTAssertTrue(ShellHelper.isMachOFile(at: macho64URL))

        // Symlink to Mach-O: rejected by default (bottom-up safety), allowed when followSymlinks=true (Homebrew classify)
        let symlinkURL = dir.appendingPathComponent("brew_tool")
        try fm.createSymbolicLink(at: symlinkURL, withDestinationURL: macho64URL)
        XCTAssertFalse(ShellHelper.isMachOFile(at: symlinkURL))
        XCTAssertTrue(ShellHelper.isMachOFile(at: symlinkURL, followSymlinks: true))
        XCTAssertEqual(SecurityInspector.classify(url: symlinkURL), .machOBinary)

        // Regular file named `fake.app` must NOT be classified as .appBundle
        let fakeAppFile = dir.appendingPathComponent("fake.app")
        try Data("not a bundle".utf8).write(to: fakeAppFile)
        XCTAssertEqual(SecurityInspector.classify(url: fakeAppFile), .other)

        // hasExecutableBit returns false for directories
        XCTAssertFalse(ShellHelper.hasExecutableBit(at: dir))
    }

    // MARK: - Feature 4: Apple Silicon Rosetta 2 Detection & Summary Tags

    func testRosetta2DetectionLogicAndSummaryTags() {
        XCTAssertTrue(ShellHelper.needsRosetta2(architectures: ["x86_64"], isAppleSilicon: true, isRosettaInstalled: false))
        XCTAssertFalse(ShellHelper.needsRosetta2(architectures: ["x86_64", "arm64"], isAppleSilicon: true, isRosettaInstalled: false))
        XCTAssertFalse(ShellHelper.needsRosetta2(architectures: ["arm64"], isAppleSilicon: true, isRosettaInstalled: false))
        XCTAssertFalse(ShellHelper.needsRosetta2(architectures: ["x86_64"], isAppleSilicon: false, isRosettaInstalled: false))
        XCTAssertFalse(ShellHelper.needsRosetta2(architectures: ["x86_64"], isAppleSilicon: true, isRosettaInstalled: true))
        XCTAssertFalse(ShellHelper.needsRosetta2(architectures: [], isAppleSilicon: true, isRosettaInstalled: false))

        let dummyURL = URL(fileURLWithPath: "/Volumes/TestDMG/IntelOnly.app")
        let insp = TargetInspection(
            url: dummyURL,
            name: "IntelOnly.app",
            path: dummyURL.path,
            fileKind: .appBundle,
            bundleIdentifier: "com.test.intel",
            version: "1.0",
            architectures: ["x86_64"],
            quarantine: nil,
            hasProvenance: false,
            extendedAttributes: [],
            signatureHealth: .validAdHoc,
            signingAuthorities: [],
            teamID: nil,
            codeIdentifier: nil,
            isHardenedRuntime: false,
            gatekeeperSummary: "",
            gatekeeperAccepted: true,
            entitlementsXML: nil,
            entitlementKeys: [],
            executablePath: nil,
            executableTargets: [],
            isExecutableBitSet: true,
            isImmutableLocked: false,
            nestedSignableCount: 0,
            isWritable: false,
            isOnReadOnlyVolume: true,
            requiresRosetta2Missing: true,
            issues: [],
            inspectedAt: Date()
        )
        XCTAssertTrue(insp.conciseSummary.contains(L("diag.readonly_volume")))
        XCTAssertTrue(insp.conciseSummary.contains(L("diag.rosetta_missing")))
    }

    func testGrandchildHoldingStdoutDoesNotWedgeCompletedProcess() async {
        let start = Date()
        let out = await ShellHelper.runShell("(sleep 3) & echo DONE_FAST; exit 0", timeoutSeconds: 10.0)
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertEqual(out.exitCode, 0)
        XCTAssertTrue(out.stdout.contains("DONE_FAST"), "Buffered stdout before exit must be preserved: \(out.stdout)")
        XCTAssertLessThan(elapsed, 1.5, "PipeCollector bounded poll must not block 3s waiting on a detached grandchild holding stdout")
    }
}
