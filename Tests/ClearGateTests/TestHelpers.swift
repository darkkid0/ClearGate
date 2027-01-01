import Foundation
import XCTest
@testable import ClearGate

class ClearGateTestCase: XCTestCase {
    var repoRootURL: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // ClearGateTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root
    }

    func runSync(_ executable: String, arguments: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        p.standardOutput = Pipe()
        p.standardError = Pipe()
        try? p.run()
        p.waitUntilExit()
    }

    func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("\(prefix)-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func makeIsolatedDefaults() -> (defaults: UserDefaults, suiteName: String) {
        let suite = "com.cleargate.tests.\(UUID().uuidString)"
        let ud = UserDefaults(suiteName: suite)!
        return (ud, suite)
    }
}
