import Foundation
import XCTest
@testable import ClearGate

final class RepairEngineE2ETests: ClearGateTestCase {

    // MARK: - End-to-End Smart Repair (with Clean Synchronous Defer Cleanup)

    func testEndToEndSmartRepairWithNestedComponentsAndEntitlementSanitization() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateE2E")
        defer {
            runSync("/usr/bin/chflags", arguments: ["-RP", "--", "nouchg", workDir.path])
            try? fm.removeItem(at: workDir)
        }

        let appURL = workDir.appendingPathComponent("BrokenTest.app")
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS")
        let fwDir = appURL.appendingPathComponent("Contents/Frameworks/Helper.framework/Versions/A")
        let dylibURL = appURL.appendingPathComponent("Contents/Frameworks/libhelper.dylib")
        let hiddenDylibDir = appURL.appendingPathComponent("Contents/Resources/.dylibs")
        let hiddenDylibURL = hiddenDylibDir.appendingPathComponent("libhidden.dylib")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: fwDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: hiddenDylibDir, withIntermediateDirectories: true)

        let appInfoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.brokentest</string>
            <key>CFBundleName</key><string>BrokenTest</string>
            <key>CFBundleExecutable</key><string>BrokenTest</string>
            <key>CFBundleShortVersionString</key><string>2.1.0</string>
            <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>
        """
        try appInfoPlist.write(to: appURL.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)

        let mainC = workDir.appendingPathComponent("main.c")
        try "int main(void) { return 42; }\n".write(to: mainC, atomically: true, encoding: .utf8)
        let libC = workDir.appendingPathComponent("lib.c")
        try "int helper_fn(void) { return 7; }\n".write(to: libC, atomically: true, encoding: .utf8)

        let mainBin = macOSDir.appendingPathComponent("BrokenTest")
        let ccMain = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [mainC.path, "-o", mainBin.path])
        XCTAssertEqual(ccMain.exitCode, 0, "clang main failed: \(ccMain.stderr)")

        let ccLib = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", libC.path, "-o", dylibURL.path])
        XCTAssertEqual(ccLib.exitCode, 0, "clang dylib failed: \(ccLib.stderr)")

        let ccHidden = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", libC.path, "-o", hiddenDylibURL.path])
        XCTAssertEqual(ccHidden.exitCode, 0, "clang hidden dylib failed: \(ccHidden.stderr)")

        let fwResourcesDir = fwDir.appendingPathComponent("Resources")
        try fm.createDirectory(at: fwResourcesDir, withIntermediateDirectories: true)
        let fwInfoPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.helperfw</string>
            <key>CFBundleName</key><string>Helper</string>
            <key>CFBundleExecutable</key><string>Helper</string>
            <key>CFBundleVersion</key><string>1.0</string>
            <key>CFBundlePackageType</key><string>FMWK</string>
        </dict></plist>
        """
        try fwInfoPlist.write(to: fwResourcesDir.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)

        let fwBin = fwDir.appendingPathComponent("Helper")
        let ccFw = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", libC.path, "-o", fwBin.path])
        XCTAssertEqual(ccFw.exitCode, 0, "clang framework failed: \(ccFw.stderr)")
        let fwRoot = appURL.appendingPathComponent("Contents/Frameworks/Helper.framework")
        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Versions/Current").path, withDestinationPath: "A")
        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Helper").path, withDestinationPath: "Versions/Current/Helper")
        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Resources").path, withDestinationPath: "Versions/Current/Resources")
        XCTAssertEqual(SecurityInspector.classify(url: fwRoot), .framework, "Standard versioned macOS .framework with internal Resources symlink must still classify as .framework")

        // Verify hidden `.dylibs/libhidden.dylib` IS discovered by bottom-up signable discovery
        let discovered = RepairEngine.discoverNestedSignableItems(in: appURL)
        XCTAssertTrue(discovered.contains(where: { $0.lastPathComponent == "libhidden.dylib" }), "Hidden .dylibs/ binaries must be discovered")

        _ = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--", dylibURL.path])
        _ = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--", hiddenDylibURL.path])
        _ = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--", fwRoot.path])

        let entPlist = workDir.appendingPathComponent("mixed.entitlements")
        let entXML = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>com.apple.security.cs.allow-jit</key><true/>
            <key>com.apple.developer.team-identifier</key><string>FAKE123456</string>
            <key>com.apple.private.security.storage.AppDataContainers</key><true/>
            <key>com.apple.security.application-groups</key><array><string>group.fake</string></array>
        </dict></plist>
        """
        try entXML.write(to: entPlist, atomically: true, encoding: .utf8)

        let initSign = await ShellHelper.run(
            executable: "/usr/bin/codesign",
            arguments: ["--force", "--sign", "-", "--entitlements", entPlist.path, "--", appURL.path]
        )
        XCTAssertEqual(initSign.exitCode, 0, "initial sign failed: \(initSign.stderr)")

        // Sabotage the app: tamper resource, add quarantine, strip +x, lock uchg
        try "tampered".write(to: appURL.appendingPathComponent("Contents/tamper.txt"), atomically: true, encoding: .utf8)
        let setQ = await ShellHelper.run(
            executable: "/usr/bin/xattr",
            arguments: ["-w", "com.apple.quarantine", "0083;65f00000;Safari;ABCD-1234", appURL.path]
        )
        XCTAssertEqual(setQ.exitCode, 0)
        let rmX = await ShellHelper.run(executable: "/bin/chmod", arguments: ["-x", mainBin.path])
        XCTAssertEqual(rmX.exitCode, 0)
        let lockRes = await ShellHelper.run(executable: "/usr/bin/chflags", arguments: ["uchg", appURL.path])
        XCTAssertEqual(lockRes.exitCode, 0)

        let before = await SecurityInspector.inspect(url: appURL)
        XCTAssertEqual(before.fileKind, .appBundle)
        XCTAssertNotNil(before.quarantine)
        XCTAssertEqual(before.quarantine?.agentName, "Safari")
        XCTAssertEqual(before.isExecutableBitSet, false)
        XCTAssertTrue(before.isImmutableLocked)
        if case .invalid = before.signatureHealth {} else {
            XCTFail("Expected invalid signature after tampering, got \(before.signatureHealth)")
        }
        XCTAssertGreaterThanOrEqual(before.nestedSignableCount, 3, "Should find dylib, hidden dylib, and framework")
        XCTAssertEqual(before.executableTargets.count, 1, "discoverExecutablesToChmod must deduplicate canonical realpaths under /var/folders vs /private/var/folders")

        let options = SigningOptions(
            identity: .adHoc,
            preserveEntitlements: true,
            stripRestrictedForAdHoc: true,
            useBottomUpSigning: true,
            hardenedRuntime: false,
            removeProvenance: false,
            unlockImmutable: true,
            autoLaunchAfterRepair: false
        )
        let result = await RepairEngine.execute(
            action: .smartRepair,
            on: appURL,
            inspection: before,
            options: options,
            onStepUpdate: { _ in }
        )
        XCTAssertTrue(result.succeeded, "Smart repair failed: \(result.summary)\nSteps: \(result.steps)")
        XCTAssertGreaterThanOrEqual(result.steps.count, 5)

        let after = await SecurityInspector.inspect(url: appURL)
        XCTAssertNil(after.quarantine)
        XCTAssertEqual(after.isExecutableBitSet, true)
        XCTAssertFalse(after.isImmutableLocked)
        XCTAssertEqual(after.signatureHealth, .validAdHoc)
        XCTAssertTrue(after.entitlementKeys.contains("com.apple.security.cs.allow-jit"))
        XCTAssertFalse(after.entitlementKeys.contains("com.apple.developer.team-identifier"))
        XCTAssertFalse(after.entitlementKeys.contains("com.apple.private.security.storage.AppDataContainers"))
        XCTAssertFalse(after.entitlementKeys.contains("com.apple.security.application-groups"))

        let execOut = await ShellHelper.run(executable: mainBin.path, arguments: [])
        XCTAssertEqual(execOut.exitCode, 42)
    }

    // MARK: - Standalone Framework Signing & Signature Removal

    func testStandaloneFrameworkResignAndRemoveSignatureWithoutDoubleSigning() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateStandaloneFW")
        defer { try? fm.removeItem(at: workDir) }

        let fwRoot = workDir.appendingPathComponent("Solo.framework")
        let verA = fwRoot.appendingPathComponent("Versions/A")
        let resDir = verA.appendingPathComponent("Resources")
        try fm.createDirectory(at: resDir, withIntermediateDirectories: true)

        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.solo</string>
            <key>CFBundleName</key><string>Solo</string>
            <key>CFBundleExecutable</key><string>Solo</string>
            <key>CFBundleVersion</key><string>1.0</string>
            <key>CFBundlePackageType</key><string>FMWK</string>
        </dict></plist>
        """
        try plist.write(to: resDir.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)

        let cFile = workDir.appendingPathComponent("solo.c")
        try "int solo_fn(void) { return 1; }\n".write(to: cFile, atomically: true, encoding: .utf8)
        let fwBin = verA.appendingPathComponent("Solo")
        let cc = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", cFile.path, "-o", fwBin.path])
        XCTAssertEqual(cc.exitCode, 0)

        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Versions/Current").path, withDestinationPath: "A")
        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Solo").path, withDestinationPath: "Versions/Current/Solo")
        try fm.createSymbolicLink(atPath: fwRoot.appendingPathComponent("Resources").path, withDestinationPath: "Versions/Current/Resources")

        // Versions/A/Solo must NOT appear as a separate nested item for standalone Solo.framework
        let nested = RepairEngine.discoverNestedSignableItems(in: fwRoot)
        XCTAssertFalse(nested.contains(where: { $0.lastPathComponent == "Solo" }), "Standalone framework binary must not be double-signed")

        let resign = await RepairEngine.execute(
            action: .smartResign,
            on: fwRoot,
            inspection: nil,
            options: SigningOptions(),
            onStepUpdate: { _ in }
        )
        XCTAssertTrue(resign.succeeded, "Standalone framework resign failed: \(resign.summary)")

        let removeSig = await RepairEngine.execute(
            action: .removeSignature,
            on: fwRoot,
            inspection: nil,
            options: SigningOptions(),
            onStepUpdate: { _ in }
        )
        XCTAssertTrue(removeSig.succeeded, "Standalone framework removeSignature failed: \(removeSig.summary)")
    }

    func testEntitlementSanitizationForAdHocAndDeveloperID() {
        let raw: [String: Any] = [
            "com.apple.security.cs.allow-jit": true,
            "com.apple.security.network.client": true,
            "com.apple.private.tcc.allow": true,
            "com.apple.rootless.storage.test": true,
            "com.apple.security.get-task-allow": true,
            "com.apple.security.cs.allow-dyld-environment-variables": true,
            "com.apple.security.cs.disable-library-validation": true,
            "com.apple.security.endpoint-security.client": true,
            "com.apple.security.temporary-exception.files.absolute-path.read-write": ["/"]
        ]

        // Ad-Hoc mode strips restricted/private/endpoint-security/get-task-allow while preserving allow-jit
        let adHocOpts = SigningOptions(identity: .adHoc, preserveEntitlements: true, stripRestrictedForAdHoc: true)
        let adHocSan = RepairEngine.sanitizeEntitlementsDictionary(raw, options: adHocOpts)
        XCTAssertNotNil(adHocSan.sanitized["com.apple.security.cs.allow-jit"])
        XCTAssertNil(adHocSan.sanitized["com.apple.private.tcc.allow"])
        XCTAssertNil(adHocSan.sanitized["com.apple.rootless.storage.test"])
        XCTAssertNil(adHocSan.sanitized["com.apple.security.get-task-allow"])
        XCTAssertNil(adHocSan.sanitized["com.apple.security.endpoint-security.client"])

        // Developer ID mode strips private/dangerous injection entitlements even on trusted cert
        let devID = SigningIdentity(hash: String(repeating: "A", count: 40), name: "Developer ID Application: Test (TEAM)", isAdHoc: false)
        let devOpts = SigningOptions(identity: devID, preserveEntitlements: true, stripRestrictedForAdHoc: true)
        let devSan = RepairEngine.sanitizeEntitlementsDictionary(raw, options: devOpts)
        XCTAssertNotNil(devSan.sanitized["com.apple.security.cs.allow-jit"])
        XCTAssertNotNil(devSan.sanitized["com.apple.security.network.client"])
        XCTAssertNil(devSan.sanitized["com.apple.security.get-task-allow"])
        XCTAssertNil(devSan.sanitized["com.apple.security.cs.allow-dyld-environment-variables"])
        XCTAssertNil(devSan.sanitized["com.apple.security.cs.disable-library-validation"])
        XCTAssertNil(devSan.sanitized["com.apple.private.tcc.allow"])
        XCTAssertNil(devSan.sanitized["com.apple.security.temporary-exception.files.absolute-path.read-write"])
    }

    // MARK: - Preview Planner & Hotkeys

    func testPreviewStepsUsesCachedInspectionWithoutDiskWalk() {
        let fakeAppURL = URL(fileURLWithPath: "/tmp/NonExistentCached.app")
        let cachedInspection = TargetInspection(
            url: fakeAppURL,
            name: "CachedApp",
            path: fakeAppURL.path,
            fileKind: .appBundle,
            bundleIdentifier: "com.test.cached",
            version: "1.0",
            architectures: ["arm64"],
            quarantine: nil,
            hasProvenance: false,
            extendedAttributes: [],
            signatureHealth: .unsigned,
            signingAuthorities: [],
            teamID: nil,
            codeIdentifier: nil,
            isHardenedRuntime: false,
            gatekeeperSummary: "",
            gatekeeperAccepted: false,
            entitlementsXML: nil,
            entitlementKeys: [],
            executablePath: "/tmp/NonExistentCached.app/Contents/MacOS/CachedApp",
            executableTargets: [URL(fileURLWithPath: "/tmp/NonExistentCached.app/Contents/MacOS/CachedApp")],
            isExecutableBitSet: true,
            isImmutableLocked: false,
            nestedSignableCount: 3,
            isWritable: true,
            issues: [],
            inspectedAt: Date()
        )

        let steps = RepairEngine.previewSteps(
            for: fakeAppURL,
            inspection: cachedInspection,
            action: .smartRepair,
            options: SigningOptions()
        )
        XCTAssertTrue(steps.contains { $0.command.contains("/bin/chmod -h -- +x") })
        XCTAssertTrue(steps.contains { $0.command.contains("/usr/bin/xattr -rds com.apple.quarantine --") })
        XCTAssertTrue(steps.contains { $0.command.contains("codesign --verify --deep --strict --verbose=2 --") })
        XCTAssertTrue(steps.contains { $0.title == L("engine.step_sign_nested_preview", 3) })

        // Verify preserveEntitlements == false uses plain top-level step title
        var noEntOpts = SigningOptions()
        noEntOpts.preserveEntitlements = false
        let noEntSteps = RepairEngine.previewSteps(for: fakeAppURL, inspection: cachedInspection, action: .smartResign, options: noEntOpts)
        XCTAssertTrue(noEntSteps.contains { $0.title == L("engine.step_sign_top_plain") })
    }

    func testHotKeyValidationAndSequoiaGatekeeperDetection() {
        XCTAssertEqual(HotKeyCombo.defaultToggleWindow.displayString, "⌥⌘S")
        XCTAssertEqual(HotKeyCombo.defaultRepairFinder.displayString, "⌃⌥⌘R")
        XCTAssertTrue(HotKeyCombo.isSupportedKeyCode(1)) // S
        XCTAssertFalse(HotKeyCombo.isSupportedKeyCode(36)) // Return
        XCTAssertTrue(HotKeyCombo.isReservedSystemShortcut(keyCode: 12, modifiers: 256)) // ⌘Q
        XCTAssertTrue(HotKeyCombo.isReservedSystemShortcut(keyCode: 13, modifiers: 256)) // ⌘W
        XCTAssertFalse(HotKeyCombo.isReservedSystemShortcut(keyCode: 1, modifiers: 256 | 2048)) // ⌥⌘S

        XCTAssertTrue(RepairEngine.isSequoiaSystemSettingsGatekeeperMessage(
            "Globally disabling the assessment system needs to be confirmed in System Settings."
        ))
        XCTAssertFalse(RepairEngine.isSequoiaSystemSettingsGatekeeperMessage("User canceled."))
    }

    // MARK: - Feature 1: Minimal-Destruction Smart Repair (Preserve Valid Signature)

    func testSmartRepairPreservesValidSignatureWhenOnlyQuarantinedAndRejectsStaleInspectionOnTamper() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGatePreserveSig")
        defer { try? fm.removeItem(at: workDir) }

        let appURL = workDir.appendingPathComponent("ValidSigned.app")
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.validsigned</string>
            <key>CFBundleName</key><string>ValidSigned</string>
            <key>CFBundleExecutable</key><string>ValidSigned</string>
            <key>CFBundleShortVersionString</key><string>1.0.0</string>
            <key>CFBundlePackageType</key><string>APPL</string>
        </dict></plist>
        """
        try plist.write(to: appURL.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)

        let mainC = workDir.appendingPathComponent("main.c")
        try "int main(void) { return 0; }\n".write(to: mainC, atomically: true, encoding: .utf8)
        let mainBin = macOSDir.appendingPathComponent("ValidSigned")
        let cc = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [mainC.path, "-o", mainBin.path])
        XCTAssertEqual(cc.exitCode, 0)

        let signOut = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--", appURL.path])
        XCTAssertEqual(signOut.exitCode, 0)

        func extractCDHash(at url: URL) async -> String? {
            let out = await ShellHelper.run(executable: "/usr/bin/codesign", arguments: ["-dvvv", "--", url.path])
            return (out.stderr + "\n" + out.stdout)
                .components(separatedBy: .newlines)
                .first { $0.hasPrefix("CDHash=") }
        }
        let rawOriginalCDHash = await extractCDHash(at: appURL)
        let originalCDHash = try XCTUnwrap(rawOriginalCDHash)

        // Add quarantine without tampering bundle
        let setQ = await ShellHelper.run(
            executable: "/usr/bin/xattr",
            arguments: ["-w", "com.apple.quarantine", "0083;65f00000;Safari;1111-2222", appURL.path]
        )
        XCTAssertEqual(setQ.exitCode, 0)

        let validInsp = await SecurityInspector.inspect(url: appURL)
        XCTAssertEqual(validInsp.signatureHealth, .validAdHoc)
        XCTAssertNotNil(validInsp.quarantine)
        XCTAssertEqual(validInsp.isExecutableBitSet, true)

        let adHocOpts = SigningOptions(
            identity: .adHoc,
            preserveEntitlements: true,
            stripRestrictedForAdHoc: true,
            useBottomUpSigning: true,
            hardenedRuntime: false,
            removeProvenance: false,
            unlockImmutable: true,
            autoLaunchAfterRepair: false
        )
        XCTAssertTrue(RepairEngine.shouldPreserveValidSignature(inspection: validInsp, options: adHocOpts))

        // Preview must skip destructive codesign --force when valid signature can be preserved
        let preview = RepairEngine.previewSteps(for: appURL, inspection: validInsp, action: .smartRepair, options: adHocOpts)
        XCTAssertTrue(preview.contains { $0.title == L("engine.step_sig_preserved") })
        XCTAssertFalse(preview.contains { $0.command.contains("codesign --force") })

        // Custom Developer ID identity should still allow upgrading Ad-Hoc, while preserving validDeveloper
        var customDevOpts = adHocOpts
        customDevOpts.identity = SigningIdentity(hash: "AABBCCDD", name: "Developer ID Application: Test", isAdHoc: false)
        XCTAssertFalse(RepairEngine.shouldPreserveValidSignature(inspection: validInsp, options: customDevOpts))

        let devInsp = TargetInspection(
            url: appURL,
            name: "ValidSigned",
            path: appURL.path,
            fileKind: .appBundle,
            bundleIdentifier: "com.test.validsigned",
            version: "1.0.0",
            architectures: ["arm64"],
            quarantine: validInsp.quarantine,
            hasProvenance: false,
            extendedAttributes: ["com.apple.quarantine"],
            signatureHealth: .validDeveloper(authority: "Developer ID Application: Example"),
            signingAuthorities: ["Developer ID Application: Example"],
            teamID: "TEAM123456",
            codeIdentifier: "com.test.validsigned",
            isHardenedRuntime: true,
            gatekeeperSummary: "",
            gatekeeperAccepted: true,
            entitlementsXML: nil,
            entitlementKeys: [],
            executablePath: mainBin.path,
            executableTargets: [mainBin],
            isExecutableBitSet: true,
            isImmutableLocked: false,
            nestedSignableCount: 0,
            isWritable: true,
            issues: [],
            inspectedAt: Date()
        )
        XCTAssertTrue(RepairEngine.shouldPreserveValidSignature(inspection: devInsp, options: customDevOpts))

        // Execute smartRepair -> must strip quarantine & preserve exact original signature (zero codesign --force)
        let preserveRes = await RepairEngine.execute(
            action: .smartRepair,
            on: appURL,
            inspection: validInsp,
            options: adHocOpts,
            onStepUpdate: { _ in }
        )
        XCTAssertTrue(preserveRes.succeeded, "Preserve smartRepair failed: \(preserveRes.summary)")
        XCTAssertFalse(preserveRes.steps.contains { $0.command.contains("codesign --force") })
        XCTAssertFalse(preserveRes.steps.contains { $0.command.contains("/bin/chmod") })
        XCTAssertTrue(preserveRes.steps.contains { $0.title == L("engine.step_sig_preserved") })

        let afterPreserve = await SecurityInspector.inspect(url: appURL)
        XCTAssertNil(afterPreserve.quarantine)
        let preservedCDHash = await extractCDHash(at: appURL)
        XCTAssertEqual(preservedCDHash, originalCDHash, "Original signature CDHash must remain untouched")

        // Tamper the app and pass the STALE `validInsp` -> live verification MUST catch tamper and perform full re-sign!
        try "tampered_after_inspect".write(to: appURL.appendingPathComponent("Contents/extra.txt"), atomically: true, encoding: .utf8)
        let tamperRes = await RepairEngine.execute(
            action: .smartRepair,
            on: appURL,
            inspection: validInsp,
            options: adHocOpts,
            onStepUpdate: { _ in }
        )
        XCTAssertTrue(tamperRes.succeeded, "Tampered smartRepair failed: \(tamperRes.summary)")
        XCTAssertTrue(tamperRes.steps.contains { $0.command.contains("codesign --force") }, "Stale valid inspection must not skip re-signing a tampered bundle")
    }

    func testEntitlementsSanitizerSkipsDynamicLibrariesAndBatchesBundlesConcurrently() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateEntBatch")
        defer { try? fm.removeItem(at: workDir) }

        let mainC = workDir.appendingPathComponent("main.c")
        try "int main(void) { return 0; }\n".write(to: mainC, atomically: true, encoding: .utf8)
        let libC = workDir.appendingPathComponent("lib.c")
        try "int lib_fn(void) { return 1; }\n".write(to: libC, atomically: true, encoding: .utf8)

        let bundleRoot = workDir.appendingPathComponent("BatchRoot")
        try fm.createDirectory(at: bundleRoot, withIntermediateDirectories: true)

        let dylib = bundleRoot.appendingPathComponent("libfoo.dylib")
        let soLib = bundleRoot.appendingPathComponent("mod.so")
        let ccDylib = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", libC.path, "-o", dylib.path])
        XCTAssertEqual(ccDylib.exitCode, 0)
        try Data("stub".utf8).write(to: soLib)

        let uniqueKeys = [
            "com.apple.security.network.client",
            "com.apple.security.network.server",
            "com.apple.security.files.user-selected.read-only"
        ]
        var tools: [URL] = []
        for (idx, uniqueKey) in uniqueKeys.enumerated() {
            let tool = bundleRoot.appendingPathComponent("cli_tool_\(idx)")
            let cc = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [mainC.path, "-o", tool.path])
            XCTAssertEqual(cc.exitCode, 0)

            let entFile = workDir.appendingPathComponent("ent_src_\(idx).plist")
            let xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
                <key>com.apple.security.cs.allow-jit</key><true/>
                <key>\(uniqueKey)</key><true/>
                <key>com.apple.developer.team-identifier</key><string>FAKE123456</string>
            </dict></plist>
            """
            try xml.write(to: entFile, atomically: true, encoding: .utf8)
            let signOut = await ShellHelper.run(
                executable: "/usr/bin/codesign",
                arguments: ["--force", "--sign", "-", "--entitlements", entFile.path, "--", tool.path]
            )
            XCTAssertEqual(signOut.exitCode, 0, "Failed signing tool \(idx): \(signOut.stderr)")
            tools.append(tool)
        }

        // Also attach entitlements directly to the .dylib to prove EntitlementsSanitizer intentionally skips .dylib files
        let dylibEnt = workDir.appendingPathComponent("ent_src_0.plist")
        _ = await ShellHelper.run(
            executable: "/usr/bin/codesign",
            arguments: ["--force", "--sign", "-", "--entitlements", dylibEnt.path, "--", dylib.path]
        )

        XCTAssertTrue(EntitlementsSanitizer.isDynamicLibraryFile(dylib))
        XCTAssertTrue(EntitlementsSanitizer.isDynamicLibraryFile(soLib))
        XCTAssertFalse(EntitlementsSanitizer.isDynamicLibraryFile(tools[0]))

        let canonicalRoot = try XCTUnwrap(ShellHelper.realPath(of: bundleRoot))
        let canonicalDylib = URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: dylib)))
        let canonicalSo = URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: soLib)))
        let canonicalTools = try tools.map { URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: $0))) }

        let tempDir = workDir.appendingPathComponent("ent_tmp")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)

        // 5 items with maxConcurrency == 2 exercises the bounded TaskGroup refill loop and index-alignment guarantees
        let inputItems = [canonicalDylib, canonicalTools[0], canonicalSo, canonicalTools[1], canonicalTools[2]]
        let rawBatch = await EntitlementsSanitizer.prepareEntitlementsBatch(
            for: inputItems,
            tempDir: tempDir,
            options: SigningOptions(),
            immutableCanonicalRoot: canonicalRoot,
            maxConcurrency: 2
        )
        let batch = try XCTUnwrap(rawBatch)
        XCTAssertEqual(batch.count, 5)
        XCTAssertNil(batch[0], "Standalone .dylib must be skipped even if signed with entitlements")
        XCTAssertNil(batch[2], "Standalone .so must be skipped")

        let expectedToolPositions: [(batchIdx: Int, uniqueKey: String)] = [
            (1, uniqueKeys[0]),
            (3, uniqueKeys[1]),
            (4, uniqueKeys[2])
        ]
        for (batchIdx, expectedKey) in expectedToolPositions {
            let prepared = try XCTUnwrap(batch[batchIdx], "Executable at batch index \(batchIdx) must have sanitized entitlements")
            var st = stat()
            XCTAssertEqual(lstat(prepared.filePath, &st), 0)
            XCTAssertEqual(st.st_mode & 0o777, 0o600, "Staged entitlements plist must have 0600 permissions")

            let plistData = try Data(contentsOf: URL(fileURLWithPath: prepared.filePath))
            let dict = try XCTUnwrap(
                PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any]
            )
            XCTAssertNotNil(dict["com.apple.security.cs.allow-jit"], "Allowed entitlement must be preserved")
            XCTAssertNotNil(dict[expectedKey], "Index \(batchIdx) must preserve exact per-item entitlement \(expectedKey)")
            XCTAssertNil(dict["com.apple.developer.team-identifier"], "Restricted entitlement must be stripped for Ad-Hoc")
        }

        // Drift detection: item outside immutableCanonicalRoot MUST fail closed and return nil for the whole batch
        let outsideFile = workDir.appendingPathComponent("outside_bin")
        try Data("x".utf8).write(to: outsideFile)
        let canonicalOutside = URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: outsideFile)))
        let driftedBatch = await EntitlementsSanitizer.prepareEntitlementsBatch(
            for: [canonicalTools[0], canonicalOutside],
            tempDir: tempDir,
            options: SigningOptions(),
            immutableCanonicalRoot: canonicalRoot,
            maxConcurrency: 2
        )
        XCTAssertNil(driftedBatch, "prepareEntitlementsBatch must return nil when any item triggers .driftDetected")
    }
}
