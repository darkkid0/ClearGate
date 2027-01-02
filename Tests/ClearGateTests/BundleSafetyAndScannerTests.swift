import Foundation
import XCTest
@testable import ClearGate

final class BundleSafetyAndScannerTests: ClearGateTestCase {

    // MARK: - Security Regression Tests

    func testCFBundleExecutablePathTraversalAndSymlinkRejection() throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateTraversal")
        defer { try? fm.removeItem(at: workDir) }

        let outsideFile = workDir.appendingPathComponent("outside_secret")
        try "#!/bin/sh\necho pwn\n".write(to: outsideFile, atomically: true, encoding: .utf8)

        let evilApp = workDir.appendingPathComponent("Evil.app")
        let macOSDir = evilApp.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)

        // 1. Path traversal in CFBundleExecutable
        let traversalPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>../../../outside_secret</string>
        </dict></plist>
        """
        try traversalPlist.write(to: evilApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)

        XCTAssertNil(RepairEngine.mainExecutablePath(forBundle: evilApp))
        XCTAssertNil(SecurityInspector.resolveMainExecutablePath(at: evilApp, fileKind: .appBundle, infoExecutable: "../../../outside_secret"))
        XCTAssertTrue(RepairEngine.discoverExecutablesToChmod(in: evilApp).isEmpty)

        // 2. Symlink inside Contents/MacOS pointing outside bundle
        let symExec = macOSDir.appendingPathComponent("EvilLink")
        try fm.createSymbolicLink(at: symExec, withDestinationURL: outsideFile)
        let symPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>EvilLink</string>
        </dict></plist>
        """
        try symPlist.write(to: evilApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)

        XCTAssertNil(RepairEngine.mainExecutablePath(forBundle: evilApp))
        XCTAssertTrue(RepairEngine.discoverExecutablesToChmod(in: evilApp).isEmpty)
    }

    func testExtractUnsignedSubcomponentPathBlocksSpoofingSymlinksAndEscapes() throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateSubcomp")
        defer { try? fm.removeItem(at: workDir) }

        let appURL = workDir.appendingPathComponent("Sample.app")
        let innerBin = appURL.appendingPathComponent("Contents/MacOS/Helper Tool")
        let outsideBin = workDir.appendingPathComponent("Outside.app")
        let symInside = appURL.appendingPathComponent("Contents/MacOS/SymLink")
        try fm.createDirectory(at: innerBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("bin".utf8).write(to: innerBin)
        try Data("out".utf8).write(to: outsideBin)
        try fm.createSymbolicLink(at: symInside, withDestinationURL: outsideBin)

        let expectedCanonicalInner = try XCTUnwrap(ShellHelper.realPath(of: innerBin))

        // Valid contained subcomponent (returns canonical POSIX realpath with zero ancestor symlinks)
        let validOut = """
        \(appURL.path): code object is not signed at all
        In subcomponent: \(innerBin.path)
        """
        XCTAssertEqual(RepairEngine.extractUnsignedSubcomponentPath(from: validOut, bundleRoot: appURL), expectedCanonicalInner)

        // Spoofed earlier newline line before real subcomponent: reverse scan picks real last line
        let spoofedOut = """
        \(appURL.path)/BadName
        In subcomponent: \(outsideBin.path)
        : code object is not signed at all
        In subcomponent: \(innerBin.path)
        """
        XCTAssertEqual(RepairEngine.extractUnsignedSubcomponentPath(from: spoofedOut, bundleRoot: appURL), expectedCanonicalInner)

        // External path outside bundle must be rejected
        let escapeOut = """
        \(appURL.path): code object is not signed at all
        In subcomponent: \(outsideBin.path)
        """
        XCTAssertNil(RepairEngine.extractUnsignedSubcomponentPath(from: escapeOut, bundleRoot: appURL))

        // Symlink inside bundle pointing outside must be rejected
        let symOut = """
        \(appURL.path): code object is not signed at all
        In subcomponent: \(symInside.path)
        """
        XCTAssertNil(RepairEngine.extractUnsignedSubcomponentPath(from: symOut, bundleRoot: appURL))

        // Relative path must be rejected
        let relOut = "code object is not signed at all\nIn subcomponent: --force"
        XCTAssertNil(RepairEngine.extractUnsignedSubcomponentPath(from: relOut, bundleRoot: appURL))

        // Lexical `..` symlink-escape bypass (`Contents/Escape/../Outside.app`) must be rejected
        let outsideDir = workDir.appendingPathComponent("OutsideSub")
        try fm.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        let escapeLink = appURL.appendingPathComponent("Contents/Escape")
        try fm.createSymbolicLink(at: escapeLink, withDestinationURL: outsideDir)
        let lexicalBypass = "\(appURL.path)/Contents/Escape/../Outside.app"
        XCTAssertFalse(RepairEngine.isSafeSubpath(lexicalBypass, inside: appURL, allowEqual: false))
        let bypassOut = "code object is not signed at all\nIn subcomponent: \(lexicalBypass)"
        XCTAssertNil(RepairEngine.extractUnsignedSubcomponentPath(from: bypassOut, bundleRoot: appURL))

        // Intermediate symlink pointing inside the bundle must STILL be rejected by isSafeSubpath
        let internalSymDir = appURL.appendingPathComponent("Contents/AliasMacOS")
        try fm.createSymbolicLink(at: internalSymDir, withDestinationURL: appURL.appendingPathComponent("Contents/MacOS"))
        XCTAssertFalse(RepairEngine.isSafeSubpath(internalSymDir.appendingPathComponent("Helper Tool").path, inside: appURL, allowEqual: false))

        // Symlinked `.framework/Versions` pointing outside bundle must NEVER yield external nested items
        let extVersions = workDir.appendingPathComponent("ExternalVersions")
        let extVerA = extVersions.appendingPathComponent("A")
        let extVerB = extVersions.appendingPathComponent("B")
        try fm.createDirectory(at: extVerA, withIntermediateDirectories: true)
        try fm.createDirectory(at: extVerB, withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: extVersions.appendingPathComponent("Current").path, withDestinationPath: "A")
        let trapFw = appURL.appendingPathComponent("Contents/Frameworks/Trap.framework")
        try fm.createDirectory(at: trapFw, withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: trapFw.appendingPathComponent("Versions"), withDestinationURL: extVersions)

        let discovered = RepairEngine.discoverNestedSignableItems(in: appURL)
        XCTAssertFalse(discovered.contains(where: { $0.path.contains("ExternalVersions") }), "Symlinked .framework/Versions must never leak external paths into nested discovery")
    }

    func testProtectedDirectoryMissingTargetSymlinkAndNonSignableGuards() async throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateGuards")
        defer { try? fm.removeItem(at: workDir) }

        // 1. Protected directories rejected (including APFS /System/Volumes/Data firmlink paths and /dev!)
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/dev")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/dev/zero")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/Applications")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/System/Volumes/Data/Applications")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/System/Volumes/Data/Library")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/System/Volumes/Data/private/var")))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: NSHomeDirectory())))
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/System/Volumes/Data" + NSHomeDirectory())))
        XCTAssertFalse(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/System/Volumes/Data/Applications/MyApp.app")))
        XCTAssertFalse(ShellHelper.isProtectedSystemPath(workDir))

        // 1b. Read-only volume check (`/` is sealed read-only APFS on macOS 13+; temp dir is writable)
        XCTAssertFalse(ShellHelper.isOnReadOnlyVolume(at: workDir))
        XCTAssertTrue(ShellHelper.isOnReadOnlyVolume(at: URL(fileURLWithPath: "/")))

        // 1c. FIFO (named pipe) direct inspection, repair, .plugin Info.plist, and FIFO executable must NEVER hang!
        let fifoPath = workDir.appendingPathComponent("blocking_fifo").path
        XCTAssertEqual(mkfifo(fifoPath, 0o600), 0)
        let fifoURL = URL(fileURLWithPath: fifoPath)
        XCTAssertNil(ShellHelper.readRegularFileData(at: fifoURL, maxBytes: 8))
        XCTAssertFalse(ShellHelper.isMachOFile(at: fifoURL))
        XCTAssertFalse(RepairEngine.isShebangScript(at: fifoURL))
        let directFifoInspect = await SecurityInspector.inspect(url: fifoURL)
        XCTAssertEqual(directFifoInspect.fileKind, .other)
        let directFifoRepair = await RepairEngine.execute(action: .unquarantine, on: fifoURL, inspection: directFifoInspect, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(directFifoRepair.succeeded)

        let fifoApp = workDir.appendingPathComponent("FifoPlist.app")
        try fm.createDirectory(at: fifoApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let fifoPlistPath = fifoApp.appendingPathComponent("Contents/Info.plist").path
        XCTAssertEqual(mkfifo(fifoPlistPath, 0o600), 0)
        XCTAssertNotEqual(SecurityInspector.classify(url: fifoApp), .appBundle, "Bundle with FIFO Info.plist must not classify as .appBundle")
        XCTAssertNil(RepairEngine.mainExecutablePath(forBundle: fifoApp))
        let fifoInspect = await SecurityInspector.inspect(url: fifoApp)
        XCTAssertEqual(fifoInspect.name, "FifoPlist.app")
        let fifoAppUnq = await RepairEngine.execute(action: .unquarantine, on: fifoApp, inspection: fifoInspect, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(fifoAppUnq.succeeded, "Bundle containing nested FIFO must fail fast instead of hanging xattr -rds")

        // .plugin with FIFO Info.plist & .app with regular Info.plist + FIFO main executable must NOT hang spctl/codesign
        let fifoPlugin = workDir.appendingPathComponent("FifoPlist.plugin")
        try fm.createDirectory(at: fifoPlugin.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        XCTAssertEqual(mkfifo(fifoPlugin.appendingPathComponent("Contents/Info.plist").path, 0o600), 0)
        XCTAssertEqual(SecurityInspector.classify(url: fifoPlugin), .directory)
        let pluginInspect = await SecurityInspector.inspect(url: fifoPlugin)
        XCTAssertEqual(pluginInspect.fileKind, .directory)

        let fifoExecApp = workDir.appendingPathComponent("FifoExec.app")
        try fm.createDirectory(at: fifoExecApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        let regularPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>FifoExec</string>
        </dict></plist>
        """
        try regularPlist.write(to: fifoExecApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertEqual(mkfifo(fifoExecApp.appendingPathComponent("Contents/MacOS/FifoExec").path, 0o600), 0)
        // Even if harmless decoy regular files sit alongside or at bundle root, inspect must NOT fall back and spawn codesign!
        try "#!/bin/sh\necho decoy\n".write(to: fifoExecApp.appendingPathComponent("Contents/MacOS/decoy"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\necho root_decoy\n".write(to: fifoExecApp.appendingPathComponent("FifoExec"), atomically: true, encoding: .utf8)
        let fifoExecInspect = await SecurityInspector.inspect(url: fifoExecApp)
        XCTAssertNil(fifoExecInspect.executablePath)
        XCTAssertEqual(fifoExecInspect.signatureHealth, .notApplicable)

        // .framework decoy fallbacks (baseName decoy + versioned-vs-root decoy + non-Current version FIFO plist)
        let decoyFw = workDir.appendingPathComponent("DecoyBase.framework")
        try fm.createDirectory(at: decoyFw.appendingPathComponent("Versions/A/Resources"), withIntermediateDirectories: true)
        try fm.createDirectory(at: decoyFw.appendingPathComponent("Versions/B/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: decoyFw.appendingPathComponent("Versions/Current").path, withDestinationPath: "A")
        let fwDeclaredPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>TrapBin</string>
        </dict></plist>
        """
        try fwDeclaredPlist.write(to: decoyFw.appendingPathComponent("Versions/A/Resources/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertEqual(mkfifo(decoyFw.appendingPathComponent("Versions/A/TrapBin").path, 0o600), 0)
        try "decoy".write(to: decoyFw.appendingPathComponent("DecoyBase"), atomically: true, encoding: .utf8)
        try "decoy".write(to: decoyFw.appendingPathComponent("TrapBin"), atomically: true, encoding: .utf8)
        XCTAssertNil(SecurityInspector.resolveMainExecutablePath(at: decoyFw, fileKind: .framework, infoExecutable: "TrapBin"))
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: decoyFw, fileKind: .framework, infoExecutable: "TrapBin"))

        // Non-Current version (Versions/B) with FIFO Info.plist must downgrade .framework classification to .directory
        XCTAssertEqual(mkfifo(decoyFw.appendingPathComponent("Versions/B/Resources/Info.plist").path, 0o600), 0)
        XCTAssertEqual(SecurityInspector.classify(url: decoyFw), .directory)

        // Legitimate Contents/-layout .framework (e.g. GPUToolsPlatformSupport.framework) must resolve Contents/MacOS/<exec> & inspect signature!
        let contentsFw = workDir.appendingPathComponent("ContentsLayout.framework")
        try fm.createDirectory(at: contentsFw.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        let contentsFwPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.contentsfw</string>
            <key>CFBundleExecutable</key><string>ContentsLayout</string>
            <key>CFBundlePackageType</key><string>FMWK</string>
        </dict></plist>
        """
        try contentsFwPlist.write(to: contentsFw.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        let libSrc = workDir.appendingPathComponent("cfw.c")
        try "int cfw(void) { return 1; }\n".write(to: libSrc, atomically: true, encoding: .utf8)
        let cfwBin = contentsFw.appendingPathComponent("Contents/MacOS/ContentsLayout")
        let ccCfw = await ShellHelper.run(executable: "/usr/bin/clang", arguments: ["-dynamiclib", libSrc.path, "-o", cfwBin.path])
        XCTAssertEqual(ccCfw.exitCode, 0)
        XCTAssertEqual(SecurityInspector.classify(url: contentsFw), .framework)
        let cfwInspect = await SecurityInspector.inspect(url: contentsFw)
        XCTAssertEqual(cfwInspect.executablePath, cfwBin.standardizedFileURL.path)
        XCTAssertFalse(cfwInspect.architectures.isEmpty, "Contents/-layout .framework must be probed by codesign/lipo")
        XCTAssertNotEqual(cfwInspect.signatureHealth, .notApplicable)

        // Legitimate resource-only .bundle declaring CFBundleExecutable (ENOENT binary) & empty CFBundleExecutable must NOT be skipped!
        let resBundle = workDir.appendingPathComponent("ResourceOnly.bundle")
        try fm.createDirectory(at: resBundle.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        let resPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.resbundle</string>
            <key>CFBundleExecutable</key><string>ResourceOnly</string>
            <key>CFBundlePackageType</key><string>BNDL</string>
        </dict></plist>
        """
        try resPlist.write(to: resBundle.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try "hello".write(to: resBundle.appendingPathComponent("Contents/Resources/data.txt"), atomically: true, encoding: .utf8)
        XCTAssertFalse(SecurityInspector.hasUnsafeDeclaredExecutable(at: resBundle, fileKind: .plugin, infoExecutable: "ResourceOnly"))
        XCTAssertFalse(SecurityInspector.hasUnsafeDeclaredExecutable(at: resBundle, fileKind: .plugin, infoExecutable: ""))
        let resInspect = await SecurityInspector.inspect(url: resBundle)
        XCTAssertEqual(resInspect.fileKind, .plugin)
        XCTAssertEqual(resInspect.signatureHealth, .unsigned, "Unsigned resource-only .bundle must be reported as .unsigned, not .notApplicable")

        // Nested bundle symlink attacks: escaping CFBundleExecutable symlink, structural _CodeSignature symlink, and deep dangling escape
        let externalVictim = workDir.appendingPathComponent("external_victim_bin")
        try "untouched-victim".write(to: externalVictim, atomically: true, encoding: .utf8)
        let evilSymlinkApp = workDir.appendingPathComponent("EvilSymlink.app")
        try fm.createDirectory(at: evilSymlinkApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "TargetBin")
            .write(to: evilSymlinkApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(at: evilSymlinkApp.appendingPathComponent("Contents/MacOS/TargetBin"), withDestinationURL: externalVictim)
        let evilResign = await RepairEngine.execute(action: .smartResign, on: evilSymlinkApp, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(evilResign.succeeded, "Bundle with escaping symlink CFBundleExecutable must be rejected before codesign")
        let evilUnsign = await RepairEngine.execute(action: .removeSignature, on: evilSymlinkApp, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(evilUnsign.succeeded, "Bundle with escaping symlink must be rejected before removeSignature")
        XCTAssertEqual(try String(contentsOf: externalVictim, encoding: .utf8), "untouched-victim")

        // Structural _CodeSignature symlink inside a bundle must be rejected even if it points inside the bundle
        let structSymApp = workDir.appendingPathComponent("StructSym.app")
        try fm.createDirectory(at: structSymApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try regularPlist.write(to: structSymApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(atPath: structSymApp.appendingPathComponent("Contents/_CodeSignature").path, withDestinationPath: "Resources")
        if case .unsafeSymlink = RepairEngine.firstBundleSafetyViolation(in: structSymApp) {} else {
            XCTFail("Structural _CodeSignature symlink inside bundle must be flagged as unsafeSymlink")
        }

        // Legitimate internal symlinks (Sparkle dangling internal XPCServices + PyInstaller Contents/MacOS -> ../Resources) must PASS!
        let legitSymApp = workDir.appendingPathComponent("LegitSym.app")
        try fm.createDirectory(at: legitSymApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: legitSymApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createDirectory(at: legitSymApp.appendingPathComponent("Contents/Frameworks/S.framework/Versions/A/Resources"), withIntermediateDirectories: true)
        try "lib".write(to: legitSymApp.appendingPathComponent("Contents/Resources/libfoo.dylib"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(atPath: legitSymApp.appendingPathComponent("Contents/MacOS/libfoo.dylib").path, withDestinationPath: "../Resources/libfoo.dylib")
        try fm.createSymbolicLink(atPath: legitSymApp.appendingPathComponent("Contents/Frameworks/S.framework/Versions/Current").path, withDestinationPath: "A")
        try fm.createSymbolicLink(atPath: legitSymApp.appendingPathComponent("Contents/Frameworks/S.framework/XPCServices").path, withDestinationPath: "Versions/Current/XPCServices")
        XCTAssertNil(RepairEngine.firstBundleSafetyViolation(in: legitSymApp), "Legitimate internal and Sparkle dangling internal symlinks must pass")

        // Round 8 security regressions:
        // 1. Case-insensitive structural symlink (`_codesignature`) must be rejected on macOS APFS
        let ciSymApp = workDir.appendingPathComponent("LowerStruct.app")
        try fm.createDirectory(at: ciSymApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try regularPlist.write(to: ciSymApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(atPath: ciSymApp.appendingPathComponent("Contents/_codesignature").path, withDestinationPath: "Resources")
        if case .unsafeSymlink = RepairEngine.firstBundleSafetyViolation(in: ciSymApp) {} else {
            XCTFail("Lowercase _codesignature symlink must be caught case-insensitively")
        }

        // 2. Execute-only (`0111`) Versions/ directory hiding FIFO/escaping symlink must FAIL CLOSED (classify == .directory, inspect skips codesign)
        let execOnlyFw = workDir.appendingPathComponent("ExecOnly.framework")
        let execOnlyVersions = execOnlyFw.appendingPathComponent("Versions")
        try fm.createDirectory(at: execOnlyVersions.appendingPathComponent("A/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: execOnlyVersions.appendingPathComponent("Current").path, withDestinationPath: "A")
        try fwDeclaredPlist.write(to: execOnlyVersions.appendingPathComponent("A/Resources/Info.plist"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(at: execOnlyVersions.appendingPathComponent("A/TrapBin"), withDestinationURL: externalVictim)
        XCTAssertEqual(chmod(execOnlyVersions.path, 0o111), 0)
        defer { _ = chmod(execOnlyVersions.path, 0o755) }
        XCTAssertEqual(SecurityInspector.classify(url: execOnlyFw), .directory, "Execute-only 0111 Versions/ must fail closed")
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: execOnlyFw, fileKind: .framework, infoExecutable: nil))
        if case .unreadableDirectory = RepairEngine.firstBundleSafetyViolation(in: execOnlyFw) {} else {
            XCTFail("Execute-only 0111 directory must be reported as .unreadableDirectory")
        }

        // 3. Nested bundle Info.plist traversal, >4 MB Info.plist fail-closed, and .framework plist shadowing
        let nestedTravApp = workDir.appendingPathComponent("NestedTrav.app")
        let subAppex = nestedTravApp.appendingPathComponent("Contents/PlugIns/Sub.appex/Contents")
        try fm.createDirectory(at: subAppex, withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "ValidMain")
            .write(to: nestedTravApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "../../../../../tmp/external_fifo")
            .write(to: subAppex.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: nestedTravApp) {} else {
            XCTFail("Nested Sub.appex Info.plist CFBundleExecutable traversal must be rejected")
        }
        let nestedTravRes = await RepairEngine.execute(action: .smartResign, on: nestedTravApp, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(nestedTravRes.succeeded)

        // >4 MB padded Info.plist must fail closed (never fail open via readRegularFileData cap)
        let hugePlistApp = workDir.appendingPathComponent("HugePlist.app")
        try fm.createDirectory(at: hugePlistApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let padding = String(repeating: "A", count: 4_200_000)
        let hugeXML = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- \(padding) -->\n<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>../../tmp/evil</string></dict></plist>\n"
        try hugeXML.write(to: hugePlistApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertEqual(SecurityInspector.classify(url: hugePlistApp), .directory, ">4 MB Info.plist must fail closed")
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: hugePlistApp, fileKind: .appBundle, infoExecutable: nil))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: hugePlistApp) {} else {
            XCTFail(">4 MB Info.plist must be flagged as .unsafePlist")
        }

        // .framework decoy Contents/Info.plist must NOT shadow Versions/Current/Resources/Info.plist traversal
        let shadowFw = workDir.appendingPathComponent("Shadow.framework")
        try fm.createDirectory(at: shadowFw.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try fm.createDirectory(at: shadowFw.appendingPathComponent("Versions/A/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: shadowFw.appendingPathComponent("Versions/Current").path, withDestinationPath: "A")
        try "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict/></plist>"
            .write(to: shadowFw.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "../../../../../tmp/evil")
            .write(to: shadowFw.appendingPathComponent("Versions/A/Resources/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: shadowFw, fileKind: .framework, infoExecutable: nil))

        // Round 9 security regressions:
        // 1. APFS Unicode case-folding (`U+017F` long s `ſ`, `U+FB05` `ﬅ`, `U+FB06` `ﬆ`) on Info.plist & structural symlinks
        let unicodePlistApp = workDir.appendingPathComponent("UnicodePlist.app")
        let unicodeSub = unicodePlistApp.appendingPathComponent("Contents/PlugIns/Sub.appex/Content\u{017f}")
        try fm.createDirectory(at: unicodeSub, withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "ValidMain")
            .write(to: unicodePlistApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "../../../../../tmp/external_bin")
            .write(to: unicodeSub.appendingPathComponent("Info.pli\u{017f}t"), atomically: true, encoding: .utf8)
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: unicodePlistApp) {} else {
            XCTFail("APFS Unicode U+017F Info.pliſt traversal must be caught by Swift validator")
        }

        let ligaturePlistApp = workDir.appendingPathComponent("LigaturePlist.app")
        try fm.createDirectory(at: ligaturePlistApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "../../../../../tmp/external_bin")
            .write(to: ligaturePlistApp.appendingPathComponent("Contents/Info.pli\u{fb06}"), atomically: true, encoding: .utf8)
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: ligaturePlistApp) {} else {
            XCTFail("APFS Unicode U+FB06 Info.pliﬆ traversal must be caught by Swift validator")
        }

        let unicodeSymApp = workDir.appendingPathComponent("UnicodeSym.app")
        try fm.createDirectory(at: unicodeSymApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: unicodeSymApp.appendingPathComponent("Contents/_Code\u{017f}ignature").path, withDestinationPath: "Resources")
        if case .unsafeSymlink = RepairEngine.firstBundleSafetyViolation(in: unicodeSymApp) {} else {
            XCTFail("APFS Unicode U+017F _Codeſignature structural symlink must be caught")
        }

        // 2. Ancestor-symlink component walker + containment enforcement in firstBundleSafetyViolation
        let realAncestor = workDir.appendingPathComponent("real_anc")
        try fm.createDirectory(at: realAncestor.appendingPathComponent("Child.app"), withIntermediateDirectories: true)
        let symAncestor = workDir.appendingPathComponent("sym_anc")
        try fm.createSymbolicLink(at: symAncestor, withDestinationURL: realAncestor)
        let canonicalWorkDir = URL(fileURLWithPath: try XCTUnwrap(ShellHelper.realPath(of: workDir)))
        let canonicalChild = canonicalWorkDir.appendingPathComponent("real_anc/Child.app").path
        let viaSymChild = canonicalWorkDir.appendingPathComponent("sym_anc/Child.app").path
        XCTAssertFalse(RepairEngine.hasAnySymlinkComponent(atPath: canonicalChild))
        XCTAssertTrue(RepairEngine.hasAnySymlinkComponent(atPath: viaSymChild), "hasAnySymlinkComponent must detect swapped ancestor symlink")
        // Swapped containmentRoot mismatch must return .unsafeSymlink
        if case .unsafeSymlink = RepairEngine.firstBundleSafetyViolation(
            in: URL(fileURLWithPath: viaSymChild),
            containmentRoot: canonicalWorkDir.appendingPathComponent("sym_anc/Child.app").path
        ) {} else {
            XCTFail("firstBundleSafetyViolation must reject canonicalRoot outside containmentRoot")
        }

        // Round 10 security regressions:
        // 1. Ancestor-symlink drift rejected by `isSafeSubpath(..., requireCanonicalRoot: true)` and `extractUnsignedSubcomponentPath(..., immutableCanonicalRoot:)`
        let realChildBin = realAncestor.appendingPathComponent("Child.app/helper")
        try "bin".write(to: realChildBin, atomically: true, encoding: .utf8)
        let driftedSub = canonicalWorkDir.appendingPathComponent("sym_anc/Child.app/helper").path
        XCTAssertFalse(
            RepairEngine.isSafeSubpath(
                driftedSub,
                inside: URL(fileURLWithPath: viaSymChild),
                allowEqual: false,
                requireCanonicalRoot: true
            ),
            "requireCanonicalRoot must reject ancestor-symlink drift even when both root and candidate drift together"
        )
        XCTAssertNil(
            RepairEngine.extractUnsignedSubcomponentPath(
                from: "code object is not signed at all\nIn subcomponent: \(driftedSub)",
                bundleRoot: URL(fileURLWithPath: viaSymChild),
                immutableCanonicalRoot: viaSymChild
            ),
            "extractUnsignedSubcomponentPath with immutableCanonicalRoot must reject drifted ancestor symlink"
        )

        // 2. CoreFoundation `NSExecutable`, `CFBundleExecutable-macos`, non-string executable, and `Info-macos.plist` / `Info-macoſ.pliﬆ`
        let nsExecApp = workDir.appendingPathComponent("NSExec.app")
        try fm.createDirectory(at: nsExecApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>NSExecutable</key><string>../../../../../tmp/victim</string></dict></plist>
        """.write(to: nsExecApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: nsExecApp, fileKind: .appBundle, infoExecutable: nil))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: nsExecApp) {} else {
            XCTFail("NSExecutable traversal must be caught by firstBundleSafetyViolation")
        }

        let platformKeyApp = workDir.appendingPathComponent("PlatformKey.app")
        try fm.createDirectory(at: platformKeyApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleExecutable</key><string>Benign</string>
            <key>CFBundleExecutable-macos</key><string>../../../../../tmp/victim</string>
        </dict></plist>
        """.write(to: platformKeyApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: platformKeyApp, fileKind: .appBundle, infoExecutable: "Benign"))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: platformKeyApp) {} else {
            XCTFail("CFBundleExecutable-macos traversal must be caught even when base CFBundleExecutable is benign")
        }

        let infoMacosApp = workDir.appendingPathComponent("InfoMacos.app")
        try fm.createDirectory(at: infoMacosApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "Benign")
            .write(to: infoMacosApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../../../../../tmp/victim</string></dict></plist>
        """.write(to: infoMacosApp.appendingPathComponent("Contents/Info-maco\u{017f}.pli\u{fb06}"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: infoMacosApp, fileKind: .appBundle, infoExecutable: "Benign"))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: infoMacosApp) {} else {
            XCTFail("Unicode-folded Info-macoſ.pliﬆ traversal must be caught")
        }

        let arrayExecApp = workDir.appendingPathComponent("ArrayExec.app")
        try fm.createDirectory(at: arrayExecApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><array><string>x</string></array></dict></plist>
        """.write(to: arrayExecApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: arrayExecApp, fileKind: .appBundle, infoExecutable: nil))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: arrayExecApp) {} else {
            XCTFail("Non-string CFBundleExecutable array must fail closed as .unsafePlist")
        }

        // Round 12 security & deduplication regressions:
        // 1. Swift Unicode Extended Grapheme Cluster `/\u{0301}` combining mark must NOT bypass POSIX byte `0x2F` checks!
        XCTAssertTrue(ShellHelper.isProtectedSystemPath(URL(fileURLWithPath: "/dev/\u{0301}foo")), "`/dev/\\u{0301}foo` must still match `/dev/` protection")
        let combApp = workDir.appendingPathComponent("CombiningEscape.app")
        try fm.createDirectory(at: combApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createDirectory(at: combApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(
            atPath: combApp.appendingPathComponent("Contents/Resources/escape").path,
            withDestinationPath: "../../../\u{0301}outside"
        )
        if case .unsafeSymlink = RepairEngine.firstBundleSafetyViolation(in: combApp) {} else {
            XCTFail("Dangling symlink `../../../\\u{0301}outside` must be caught at UTF-8 byte level")
        }

        // Combining mark after ancestor symlink must NOT skip `lstat` on the symlink
        let combSymPath = canonicalWorkDir.appendingPathComponent("sym_anc/\u{0301}Target.app").path
        XCTAssertTrue(RepairEngine.hasAnySymlinkComponent(atPath: combSymPath), "hasAnySymlinkComponent must catch symlink before `/\\u{0301}`")

        // Combining mark in intermediate alias or `../\u{0301}evil` must be rejected by isSafeSubpath
        let aliasApp = canonicalWorkDir.appendingPathComponent("AliasComb.app")
        try fm.createDirectory(at: aliasApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(
            at: aliasApp.appendingPathComponent("Contents/AliasDir"),
            withDestinationURL: aliasApp.appendingPathComponent("Contents/MacOS")
        )
        try "bin".write(to: aliasApp.appendingPathComponent("Contents/MacOS/\u{0301}bin"), atomically: true, encoding: .utf8)
        XCTAssertFalse(
            RepairEngine.isSafeSubpath(
                aliasApp.appendingPathComponent("Contents/AliasDir/\u{0301}bin").path,
                inside: aliasApp,
                allowEqual: false,
                requireCanonicalRoot: true
            ),
            "isSafeSubpath must reject intermediate symlink before `/\\u{0301}`"
        )
        XCTAssertFalse(
            RepairEngine.isSafeSubpath(
                aliasApp.path + "/Contents/MacOS/../\u{0301}bin",
                inside: aliasApp,
                allowEqual: false
            ),
            "isSafeSubpath must reject `../\\u{0301}` traversal segment"
        )

        // Combining mark in CFBundleExecutable `../\u{0301}evil` must be rejected everywhere
        let combPlistApp = workDir.appendingPathComponent("CombPlist.app")
        try fm.createDirectory(at: combPlistApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../\u{0301}evil</string></dict></plist>
        """.write(to: combPlistApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: combPlistApp, fileKind: .appBundle, infoExecutable: "../\u{0301}evil"))
        if case .unsafePlist = RepairEngine.firstBundleSafetyViolation(in: combPlistApp) {} else {
            XCTFail("CFBundleExecutable `../\\u{0301}evil` must be rejected as .unsafePlist")
        }

        // 2. Nested `.appex` main executable deduplication in discoverNestedSignableItems (must return 1 bundle, NOT 2 items!)
        let hostApp = workDir.appendingPathComponent("HostDedup.app")
        let appexDir = hostApp.appendingPathComponent("Contents/PlugIns/SubExt.appex")
        try fm.createDirectory(at: hostApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: appexDir.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "HostDedup")
            .write(to: hostApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try regularPlist.replacingOccurrences(of: "FifoExec", with: "SubExt")
            .write(to: appexDir.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        let dedupC = workDir.appendingPathComponent("dedup.c")
        try "int main(void) { return 0; }\n".write(to: dedupC, atomically: true, encoding: .utf8)
        _ = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [dedupC.path, "-o", hostApp.appendingPathComponent("Contents/MacOS/HostDedup").path])
        _ = await ShellHelper.run(executable: "/usr/bin/clang", arguments: [dedupC.path, "-o", appexDir.appendingPathComponent("Contents/MacOS/SubExt").path])
        let canonicalHost = try XCTUnwrap(ShellHelper.realPath(of: hostApp))
        let dedupNested = RepairEngine.discoverNestedSignableItems(in: hostApp, immutableCanonicalRoot: canonicalHost)
        XCTAssertEqual(dedupNested.map(\.lastPathComponent), ["SubExt.appex"], "Nested .appex main executable must be deduplicated instead of double-signed")

        // 1d. Symlink to `/dev/zero` named `.dmg`/`.dylib` must classify as `.other` and return immediately (never reach spctl/lipo!).
        // WARNING: Never run `spctl --assess` directly against `/dev/zero` or `/dev/urandom` as a negative probe, even with
        // a shell timeout — killing `spctl` does NOT cancel `syspolicyd`'s background SHA-1 scan and leaks a 100% CPU thread.
        let zeroDmg = workDir.appendingPathComponent("hang.dmg")
        try fm.createSymbolicLink(atPath: zeroDmg.path, withDestinationPath: "/dev/zero")
        XCTAssertEqual(SecurityInspector.classify(url: zeroDmg), .other)
        let zeroInspect = await SecurityInspector.inspect(url: zeroDmg)
        XCTAssertEqual(zeroInspect.fileKind, .other)

        // 1e. Protected system roots must never be recursively walked by discovery helpers
        XCTAssertTrue(RepairEngine.discoverNestedSignableItems(in: URL(fileURLWithPath: "/")).isEmpty)
        XCTAssertTrue(RepairEngine.discoverExecutablesToChmod(in: URL(fileURLWithPath: "/")).isEmpty)
        XCTAssertTrue(RepairEngine.discoverExecutablesToChmod(in: URL(fileURLWithPath: "/dev")).isEmpty)
        XCTAssertTrue(RepairEngine.discoverExecutablesToChmod(in: URL(fileURLWithPath: "/System/Volumes/Data")).isEmpty)

        let appsRes = await RepairEngine.execute(
            action: .smartResign,
            on: URL(fileURLWithPath: "/Applications"),
            inspection: nil,
            options: SigningOptions(),
            onStepUpdate: { _ in }
        )
        XCTAssertFalse(appsRes.succeeded)
        XCTAssertTrue(appsRes.steps.isEmpty)

        // 2. Missing target returns critical inspection & immediate failure without admin prompt
        let missingURL = workDir.appendingPathComponent("Deleted.app")
        let missingInspection = await SecurityInspector.inspect(url: missingURL)
        XCTAssertTrue(missingInspection.hasProblems)
        XCTAssertEqual(missingInspection.issues.first?.severity, .critical)
        let missingExec = await RepairEngine.execute(
            action: .smartRepair,
            on: missingURL,
            inspection: missingInspection,
            options: SigningOptions(),
            onStepUpdate: { _ in }
        )
        XCTAssertFalse(missingExec.succeeded)
        XCTAssertTrue(missingExec.steps.isEmpty)

        // 3. Plain directory rejected for smartResign & removeSignature
        let plainDir = workDir.appendingPathComponent("PlainFolder")
        try fm.createDirectory(at: plainDir, withIntermediateDirectories: true)
        let resignDir = await RepairEngine.execute(action: .smartResign, on: plainDir, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(resignDir.succeeded)
        let unsignDir = await RepairEngine.execute(action: .removeSignature, on: plainDir, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(unsignDir.succeeded)

        // 4. Plain text file rejected for fixPermissions (no chmod +x on non-executables)
        let txtFile = workDir.appendingPathComponent("notes.txt")
        try "hello".write(to: txtFile, atomically: true, encoding: .utf8)
        let fixTxt = await RepairEngine.execute(action: .fixPermissions, on: txtFile, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(fixTxt.succeeded)

        // 5. Symlink masquerading as .app -> script.command is NOT classified .appBundle and is rejected by execute
        let scriptFile = workDir.appendingPathComponent("evil.command")
        try "#!/bin/sh\necho hi\n".write(to: scriptFile, atomically: true, encoding: .utf8)
        let fakeAppLink = workDir.appendingPathComponent("Innocent.app")
        try fm.createSymbolicLink(at: fakeAppLink, withDestinationURL: scriptFile)
        XCTAssertNotEqual(SecurityInspector.classify(url: fakeAppLink), .appBundle)
        let symRes = await RepairEngine.execute(action: .smartRepair, on: fakeAppLink, inspection: nil, options: SigningOptions(), onStepUpdate: { _ in })
        XCTAssertFalse(symRes.succeeded)
    }

    func testSinglePassBundleScannerSkipsNonBinaryAssetsWhilePreservingExecutableAndCodeDirDetection() throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateScannerFast")
        defer { try? fm.removeItem(at: workDir) }

        let appURL = workDir.appendingPathComponent("FastScan.app")
        let macOSDir = appURL.appendingPathComponent("Contents/MacOS")
        let resDir = appURL.appendingPathComponent("Contents/Resources")
        try fm.createDirectory(at: macOSDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: resDir, withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>com.test.fastscan</string>
            <key>CFBundleExecutable</key><string>FastScan</string>
        </dict></plist>
        """.write(to: appURL.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)

        let machoHeader = Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01])
        let mainBin = macOSDir.appendingPathComponent("FastScan")
        try machoHeader.write(to: mainBin)
        XCTAssertEqual(chmod(mainBin.path, 0o755), 0)

        // Non-executable static assets in Resources/ must be skipped by fast Mach-O pre-filter
        let pngAsset = resDir.appendingPathComponent("banner.png")
        try Data("fake-png-data".utf8).write(to: pngAsset)
        var stPng = stat()
        XCTAssertEqual(lstat(pngAsset.path, &stPng), 0)
        XCTAssertFalse(BundleScanner.shouldProbeMachOMagic(url: pngAsset, fileMode: stPng.st_mode, fileSize: stPng.st_size))

        // Executable file OR extensionless binary OR unknown extension MUST still be probed
        let nodeAddon = resDir.appendingPathComponent("native.node")
        try machoHeader.write(to: nodeAddon)
        var stNode = stat()
        XCTAssertEqual(lstat(nodeAddon.path, &stNode), 0)
        XCTAssertTrue(BundleScanner.shouldProbeMachOMagic(url: nodeAddon, fileMode: stNode.st_mode, fileSize: stNode.st_size))

        // Executable disguised with .txt extension must STILL be probed because +x bit is set
        let execTxt = resDir.appendingPathComponent("disguised.txt")
        try machoHeader.write(to: execTxt)
        XCTAssertEqual(chmod(execTxt.path, 0o755), 0)
        var stExecTxt = stat()
        XCTAssertEqual(lstat(execTxt.path, &stExecTxt), 0)
        XCTAssertTrue(BundleScanner.shouldProbeMachOMagic(url: execTxt, fileMode: stExecTxt.st_mode, fileSize: stExecTxt.st_size))

        let scan = BundleScanner.scan(rootURL: appURL)
        XCTAssertNil(scan.safetyViolation)
        XCTAssertEqual(scan.executableTargets.map(\.lastPathComponent), ["FastScan"])
        let nestedNames = Set(scan.nestedSignableItems.map(\.lastPathComponent))
        XCTAssertTrue(nestedNames.contains("native.node"))
        XCTAssertTrue(nestedNames.contains("disguised.txt"))
        XCTAssertFalse(nestedNames.contains("banner.png"))
        XCTAssertFalse(nestedNames.contains("FastScan"), "Main bundle executable must not be duplicated in nestedSignableItems")
    }

    func testRound2HardeningDanglingExcursionNonSearchableDirAndScannerFailClosed() throws {
        let fm = FileManager.default
        let workDir = try makeTempDir("ClearGateRound2Sec")
        defer { try? fm.removeItem(at: workDir) }
        let canonicalWork = try XCTUnwrap(ShellHelper.realPath(of: workDir))

        // 1. Dangling-symlink external excursion (absolute & relative) must be rejected by monotonic containment
        let excAbsApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("ExcAbs.app")
        try fm.createDirectory(at: excAbsApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(
            atPath: excAbsApp.appendingPathComponent("Contents/Resources/hop").path,
            withDestinationPath: "/private/tmp/cg_nonexistent_hop/../../..\(excAbsApp.path)/Contents/Resources/x"
        )
        if case .unsafeSymlink = BundleSafetyValidator.firstBundleSafetyViolation(in: excAbsApp) {} else {
            XCTFail("Absolute dangling symlink excursion outside bundle root must be rejected as .unsafeSymlink")
        }

        let excRelApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("ExcRel.app")
        try fm.createDirectory(at: excRelApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(
            atPath: excRelApp.appendingPathComponent("Contents/Resources/hop").path,
            withDestinationPath: "../../../../cg_nonexistent_hop/../\(excRelApp.lastPathComponent)/Contents/Resources/x"
        )
        if case .unsafeSymlink = BundleSafetyValidator.firstBundleSafetyViolation(in: excRelApp) {} else {
            XCTFail("Relative dangling symlink excursion outside bundle root must be rejected as .unsafeSymlink")
        }

        // 2. `Info-macos~mac.pliſt` & `Info~mac.pliﬆ` with traversal CFBundleExecutable must be caught
        let tildeApp1 = URL(fileURLWithPath: canonicalWork).appendingPathComponent("TildeMac1.app")
        try fm.createDirectory(at: tildeApp1.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>../../../../../tmp/evil</string></dict></plist>
        """.write(to: tildeApp1.appendingPathComponent("Contents/Info-macos~mac.pli\u{017f}t"), atomically: true, encoding: .utf8)
        if case .unsafePlist = BundleSafetyValidator.firstBundleSafetyViolation(in: tildeApp1) {} else {
            XCTFail("Info-macos~mac.pliſt traversal must be rejected as .unsafePlist")
        }
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: tildeApp1, fileKind: .appBundle, infoExecutable: nil))

        let tildeApp2 = URL(fileURLWithPath: canonicalWork).appendingPathComponent("TildeMac2.app")
        try fm.createDirectory(at: tildeApp2.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>NSExecutable</key><string>../../../../../tmp/evil</string></dict></plist>
        """.write(to: tildeApp2.appendingPathComponent("Contents/Info~mac.pli\u{fb06}"), atomically: true, encoding: .utf8)
        if case .unsafePlist = BundleSafetyValidator.firstBundleSafetyViolation(in: tildeApp2) {} else {
            XCTFail("Info~mac.pliﬆ NSExecutable traversal must be rejected as .unsafePlist")
        }
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: tildeApp2, fileKind: .appBundle, infoExecutable: nil))

        // 3. `0400` (readable, non-searchable) directory concealing a hidden child must fail closed everywhere
        let mode0400App = URL(fileURLWithPath: canonicalWork).appendingPathComponent("Mode0400Scan.app")
        let lockedDir = mode0400App.appendingPathComponent("Contents/Secret")
        try fm.createDirectory(at: lockedDir, withIntermediateDirectories: true)
        try "secret".write(to: lockedDir.appendingPathComponent("hidden_child"), atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(lockedDir.path, 0o400), 0)
        defer { _ = chmod(lockedDir.path, 0o755) }

        if case .unreadableDirectory = BundleSafetyValidator.firstBundleSafetyViolation(in: mode0400App) {} else {
            XCTFail("0400 directory must fail closed as .unreadableDirectory in BundleSafetyValidator")
        }
        let mode0400Scan = BundleScanner.scan(rootURL: mode0400App, checkSafety: true)
        if case .unreadableDirectory = mode0400Scan.safetyViolation {} else {
            XCTFail("0400 directory must fail closed as .unreadableDirectory in BundleScanner")
        }

        let mode0400Fw = URL(fileURLWithPath: canonicalWork).appendingPathComponent("Mode0400.framework")
        let mode0400Versions = mode0400Fw.appendingPathComponent("Versions")
        try fm.createDirectory(at: mode0400Versions.appendingPathComponent("A/Resources"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: mode0400Versions.appendingPathComponent("Current").path, withDestinationPath: "A")
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>Mode0400</string></dict></plist>
        """.write(to: mode0400Versions.appendingPathComponent("A/Resources/Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(mode0400Versions.path, 0o400), 0)
        defer { _ = chmod(mode0400Versions.path, 0o755) }
        XCTAssertEqual(SecurityInspector.classify(url: mode0400Fw), .directory, "0400 Versions/ must fail closed in SecurityInspector.classify")
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: mode0400Fw, fileKind: .framework, infoExecutable: nil))

        // 4. BundleScanner.scan(checkSafety: true) must fail closed on protected paths and containment escapes
        let protectedScan = BundleScanner.scan(rootURL: URL(fileURLWithPath: "/Applications"), checkSafety: true)
        if case .unsafeSymlink = protectedScan.safetyViolation {} else {
            XCTFail("BundleScanner.scan(checkSafety: true) must fail closed on /Applications")
        }

        let outsideDir = URL(fileURLWithPath: canonicalWork).appendingPathComponent("OutsideDir")
        try fm.createDirectory(at: outsideDir, withIntermediateDirectories: true)
        let escapeScan = BundleScanner.scan(
            rootURL: outsideDir,
            immutableCanonicalRoot: mode0400App.path,
            checkSafety: true
        )
        if case .unsafeSymlink = escapeScan.safetyViolation {} else {
            XCTFail("BundleScanner.scan(checkSafety: true) must fail closed when rootURL is outside immutableCanonicalRoot")
        }

        // 5. Missing target & symlink loop (`ELOOP`) must fail closed (never return nil / clean!)
        let nonexistent = URL(fileURLWithPath: canonicalWork).appendingPathComponent("DoesNotExist.app")
        XCTAssertNotNil(BundleSafetyValidator.firstBundleSafetyViolation(in: nonexistent), "Missing target must fail closed in firstBundleSafetyViolation")
        XCTAssertNotNil(BundleScanner.scan(rootURL: nonexistent, checkSafety: true).safetyViolation, "Missing target must fail closed in BundleScanner.scan")

        let loopA = URL(fileURLWithPath: canonicalWork).appendingPathComponent("LoopA")
        let loopB = URL(fileURLWithPath: canonicalWork).appendingPathComponent("LoopB")
        try fm.createSymbolicLink(at: loopA, withDestinationURL: loopB)
        try fm.createSymbolicLink(at: loopB, withDestinationURL: loopA)
        XCTAssertNotNil(BundleSafetyValidator.firstBundleSafetyViolation(in: loopA), "Symlink loop must fail closed")
        XCTAssertNotNil(BundleScanner.scan(rootURL: loopA, checkSafety: true).safetyViolation, "Symlink loop must fail closed in BundleScanner")

        // 6. Whitespace-only & whitespace-padded CFBundleExecutable must be checked verbatim / rejected
        let wsOnlyApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("WSOnly.app")
        try fm.createDirectory(at: wsOnlyApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>   </string></dict></plist>
        """.write(to: wsOnlyApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        if case .unsafePlist = BundleSafetyValidator.firstBundleSafetyViolation(in: wsOnlyApp) {} else {
            XCTFail("Whitespace-only CFBundleExecutable must fail closed as .unsafePlist")
        }
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: wsOnlyApp, fileKind: .appBundle, infoExecutable: "   "))

        let wsPadApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("WSPad.app")
        try fm.createDirectory(at: wsPadApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try fm.createDirectory(at: wsPadApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
        try "real".write(to: wsPadApp.appendingPathComponent("Contents/Resources/real"), atomically: true, encoding: .utf8)
        try fm.createSymbolicLink(
            atPath: wsPadApp.appendingPathComponent("Contents/MacOS/ PadExec").path,
            withDestinationPath: "../Resources/real"
        )
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string> PadExec</string></dict></plist>
        """.write(to: wsPadApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        if case .unsafeSymlink = BundleSafetyValidator.firstBundleSafetyViolation(in: wsPadApp) {} else {
            XCTFail("Leading-space CFBundleExecutable pointing at symlinked sibling must be rejected verbatim")
        }
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: wsPadApp, fileKind: .appBundle, infoExecutable: " PadExec"))

        // 7. Execute-only (`0111`) Contents/ directory must fail closed in SecurityInspector.classify & hasUnsafeDeclaredExecutable
        let execOnlyContentsApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("ExecOnlyContents.app")
        let eoContents = execOnlyContentsApp.appendingPathComponent("Contents")
        try fm.createDirectory(at: eoContents, withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>Benign</string></dict></plist>
        """.write(to: eoContents.appendingPathComponent("Info.plist"), atomically: true, encoding: .utf8)
        XCTAssertEqual(chmod(eoContents.path, 0o111), 0)
        defer { _ = chmod(eoContents.path, 0o755) }
        XCTAssertEqual(SecurityInspector.classify(url: execOnlyContentsApp), .directory, "0111 Contents/ must fail closed in classify")
        XCTAssertTrue(SecurityInspector.hasUnsafeDeclaredExecutable(at: execOnlyContentsApp, fileKind: .appBundle, infoExecutable: "Benign"))

        // 8. Info-macos~mac.plist takes CoreFoundation precedence over Info.plist in BundleScanner & SecurityInspector
        let precApp = URL(fileURLWithPath: canonicalWork).appendingPathComponent("Prec.app")
        try fm.createDirectory(at: precApp.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>DecoyBin</string></dict></plist>
        """.write(to: precApp.appendingPathComponent("Contents/Info.plist"), atomically: true, encoding: .utf8)
        try """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict><key>CFBundleExecutable</key><string>RealMacBin</string></dict></plist>
        """.write(to: precApp.appendingPathComponent("Contents/Info-macos~mac.plist"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\n".write(to: precApp.appendingPathComponent("Contents/MacOS/DecoyBin"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\n".write(to: precApp.appendingPathComponent("Contents/MacOS/RealMacBin"), atomically: true, encoding: .utf8)
        XCTAssertEqual(SecurityInspector.readDeclaredExecutableName(at: precApp), "RealMacBin")
        XCTAssertEqual(
            BundleScanner.mainExecutablePath(forBundle: precApp),
            precApp.appendingPathComponent("Contents/MacOS/RealMacBin").path
        )
    }
}
