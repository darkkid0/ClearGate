import Foundation

struct ProcessOutput: Sendable {
    let stdout: String
    let stderr: String
    let exitCode: Int32
    let durationMs: Int

    var combined: String {
        [stdout, stderr]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")
    }

    var succeeded: Bool { exitCode == 0 }
}

private final class ActiveProcessRegistry: @unchecked Sendable {
    static let shared = ActiveProcessRegistry()

    private struct Slot {
        var process: Process?
        var cancelled: Bool = false
        var escalationScheduled: Bool = false
        var operationID: UUID?
    }

    private let lock = NSLock()
    private var slots: [UUID: Slot] = [:]

    /// Reserves a slot before `withTaskCancellationHandler` so cancellation racing with `process.run()` is tracked safely.
    func reserveSlot(operationID: UUID? = nil) -> UUID {
        let id = UUID()
        lock.lock()
        slots[id] = Slot(process: nil, cancelled: false, operationID: operationID)
        lock.unlock()
        return id
    }

    /// Returns whether this slot was already cancelled before `process.run()` started.
    func isCancelled(_ id: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return slots[id]?.cancelled ?? true
    }

    /// Attaches a launched `Process` under lock; returns `true` if cancellation already fired and caller should terminate it.
    func attachRunning(_ process: Process, for id: UUID) -> Bool {
        lock.lock()
        guard var slot = slots[id] else {
            lock.unlock()
            return true
        }
        slot.process = process
        slots[id] = slot
        let shouldTerminate = slot.cancelled
        lock.unlock()
        return shouldTerminate
    }

    func unregister(_ id: UUID) {
        lock.lock()
        slots.removeValue(forKey: id)
        lock.unlock()
    }

    func cancel(_ id: UUID) {
        lock.lock()
        var procToTerminate: Process?
        if var slot = slots[id] {
            slot.cancelled = true
            if let p = slot.process, !slot.escalationScheduled {
                slot.escalationScheduled = true
                procToTerminate = p
            }
            slots[id] = slot
        }
        lock.unlock()
        if let proc = procToTerminate {
            terminateWithEscalation(proc)
        }
    }

    /// Terminates ONLY processes associated with `operationID`, leaving unrelated concurrent inspections untouched.
    func cancelAll(forOperationID operationID: UUID) {
        lock.lock()
        var procs: [Process] = []
        for (id, var slot) in slots where slot.operationID == operationID {
            slot.cancelled = true
            if let p = slot.process, !slot.escalationScheduled {
                slot.escalationScheduled = true
                procs.append(p)
            }
            slots[id] = slot
        }
        lock.unlock()
        for proc in procs {
            terminateWithEscalation(proc)
        }
    }

    func terminateAll() {
        lock.lock()
        var procs: [Process] = []
        for (id, var slot) in slots {
            slot.cancelled = true
            if let p = slot.process, !slot.escalationScheduled {
                slot.escalationScheduled = true
                procs.append(p)
            }
            slots[id] = slot
        }
        lock.unlock()
        for proc in procs {
            terminateWithEscalation(proc)
        }
    }

    private func terminateWithEscalation(_ proc: Process) {
        guard proc.isRunning else { return }
        let pid = proc.processIdentifier
        proc.terminate()
        guard pid > 0 else { return }
        // Bounded SIGKILL fallback so unresponsive/trapped subprocesses never wedge cancellation forever
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2.0) {
            if proc.isRunning {
                _ = Darwin.kill(pid, SIGKILL)
            }
        }
    }
}

/// Lock-serialized POSIX `read(2)` collector for a subprocess pipe.
/// Guarantees strict byte ordering, zero lost chunks, zero `EBADF`, and zero Objective-C `NSFileHandleOperationException` crashes
/// even when `readabilityHandler` and `terminationHandler` execute concurrently on separate dispatch threads.
private final class PipeCollector: @unchecked Sendable {
    private let lock = NSLock()
    private let handle: FileHandle
    private let fd: Int32
    private var isClosed = false
    private var data = Data()

    init(handle: FileHandle) {
        self.handle = handle
        self.fd = handle.fileDescriptor
    }

    func startReading() {
        handle.readabilityHandler = { [weak self] _ in
            self?.readAvailableChunk()
        }
    }

    private func readAvailableChunk() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }

        var buf = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n > 0 {
                data.append(contentsOf: buf[0..<n])
                // Perform a single read per readability callback so we never block the dispatch thread
                break
            } else if n == 0 {
                // EOF reached
                handle.readabilityHandler = nil
                break
            } else if errno == EINTR {
                continue
            } else {
                handle.readabilityHandler = nil
                break
            }
        }
    }

    /// Closes the read handle immediately without invoking `Darwin.read` — mandatory on non-launch paths
    /// (pre-launch cancel or failed `process.run()`) where the parent still holds the pipe's write end open.
    func closeWithoutDraining() {
        lock.lock()
        defer { lock.unlock() }
        handle.readabilityHandler = nil
        if !isClosed {
            isClosed = true
            try? handle.close()
        }
    }

    func drainAndClose(nonBlocking: Bool = false, isCancelledCheck: (() -> Bool)? = nil) -> Data {
        lock.lock()
        defer { lock.unlock() }

        handle.readabilityHandler = nil
        if !isClosed {
            let flags = fcntl(fd, F_GETFL)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }
            var buf = [UInt8](repeating: 0, count: 16_384)
            let deadline = nonBlocking ? Date.distantPast : Date().addingTimeInterval(0.25)
            while true {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    data.append(contentsOf: buf[0..<n])
                } else if n == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    if nonBlocking || (isCancelledCheck?() ?? false) {
                        break
                    }
                    let remainingMs = Int32(deadline.timeIntervalSinceNow * 1000)
                    if remainingMs <= 0 {
                        break
                    }
                    var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                    let pollRc = Darwin.poll(&pfd, 1, min(remainingMs, 25))
                    if pollRc < 0 {
                        if errno == EINTR { continue }
                        break
                    }
                    if pollRc == 0 {
                        continue
                    }
                    if (pfd.revents & Int16(POLLIN)) != 0 {
                        continue
                    }
                    // POLLHUP / POLLERR / POLLNVAL with no remaining bytes to read
                    break
                } else {
                    break
                }
            }
            isClosed = true
            try? handle.close()
        }
        return data
    }
}

private final class ContinuationGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private var timeoutTimer: DispatchSourceTimer?
    private let slotID: UUID
    private let continuation: CheckedContinuation<ProcessOutput, Never>

    init(slotID: UUID, continuation: CheckedContinuation<ProcessOutput, Never>) {
        self.slotID = slotID
        self.continuation = continuation
    }

    func attachAndStartTimeoutTimer(_ timer: DispatchSourceTimer) {
        lock.lock()
        let alreadyResumed = resumed
        if !alreadyResumed {
            timeoutTimer = timer
        }
        lock.unlock()
        if alreadyResumed {
            timer.cancel()
        }
        timer.resume()
    }

    func resumeOnce(_ output: ProcessOutput) {
        lock.lock()
        guard !resumed else {
            lock.unlock()
            return
        }
        resumed = true
        let timer = timeoutTimer
        timeoutTimer = nil
        lock.unlock()
        timer?.cancel()
        ActiveProcessRegistry.shared.unregister(slotID)
        continuation.resume(returning: output)
    }
}

enum ShellHelper {
    /// Task-local operation group ID so cancelling one user operation can target ONLY its subprocesses
    /// without killing unrelated concurrent `SecurityInspector` or `refreshSystemStatus` subprocesses.
    @TaskLocal static var currentOperationID: UUID?

    /// Terminates ONLY child processes belonging to `operationID`.
    static func terminateProcesses(forOperationID operationID: UUID) {
        ActiveProcessRegistry.shared.cancelAll(forOperationID: operationID)
    }

    /// Terminates all currently running child processes spawned via `ShellHelper.run` (reserved for app Force Quit).
    static func terminateAllActiveProcesses() {
        ActiveProcessRegistry.shared.terminateAll()
    }

    /// Resolves `url` via POSIX `realpath(3)`, eliminating all symlinks across every ancestor component
    /// (preserving canonical `/private/tmp`, `/private/var`, `/private/etc` rather than symlinked aliases).
    static func realPath(of url: URL) -> String? {
        realPath(ofPath: url.path)
    }

    static func realPath(ofPath path: String) -> String? {
        guard let resolved = Darwin.realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Safely escapes a string for POSIX `/bin/sh` strictly at the raw UTF-8 byte level
    /// (immune to Foundation grapheme-cluster fusion such as `'\u{0301}` skipping `.replacingOccurrences`).
    static func escape(_ value: String) -> String {
        let bytes = Array(value.utf8)
        if bytes.isEmpty { return "''" }
        let isSafeASCII = bytes.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) // 0-9
            || (b >= 0x41 && b <= 0x5A) // A-Z
            || (b >= 0x61 && b <= 0x7A) // a-z
            || b == 0x5F || b == 0x40 || b == 0x25 || b == 0x2B || b == 0x3D
            || b == 0x3A || b == 0x2C || b == 0x2E || b == 0x2F || b == 0x2D
        }
        if isSafeASCII {
            return value
        }
        var out: [UInt8] = [0x27] // '
        out.reserveCapacity(bytes.count + 8)
        for b in bytes {
            if b == 0x27 { // raw ASCII ' -> '"'"'
                out.append(contentsOf: [0x27, 0x22, 0x27, 0x22, 0x27])
            } else {
                out.append(b)
            }
        }
        out.append(0x27) // '
        return String(decoding: out, as: UTF8.self)
    }

    /// Formats an executable + arguments array into a copyable POSIX command string.
    static func formatCommand(_ executable: String, arguments: [String]) -> String {
        ([executable] + arguments).map { escape($0) }.joined(separator: " ")
    }

    /// Executes a binary directly without invoking a shell, using lock-serialized POSIX `read(2)` pipe
    /// collectors (zero blocked GCD threads, zero `FileHandle` Obj-C races), `F_SETNOSIGPIPE` stdin safety,
    /// lossy UTF-8 decoding, and race-free cooperative `Task` cancellation.
    static func run(
        executable: String,
        arguments: [String],
        environment: [String: String]? = nil,
        stdinData: Data? = nil,
        timeoutSeconds: Double? = nil
    ) async -> ProcessOutput {
        if Task.isCancelled {
            return ProcessOutput(stdout: "", stderr: L("common.cancel"), exitCode: -2, durationMs: 0)
        }

        let start = Date()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        if let environment {
            var env = ProcessInfo.processInfo.environment
            for (k, v) in environment { env[k] = v }
            process.environment = env
        }

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let stdinPipe: Pipe? = stdinData != nil ? Pipe() : nil
        if let stdinPipe {
            process.standardInput = stdinPipe
        }

        let stdoutCollector = PipeCollector(handle: stdoutPipe.fileHandleForReading)
        let stderrCollector = PipeCollector(handle: stderrPipe.fileHandleForReading)

        let slotID = ActiveProcessRegistry.shared.reserveSlot(operationID: currentOperationID)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let gate = ContinuationGate(slotID: slotID, continuation: continuation)

                if Task.isCancelled || ActiveProcessRegistry.shared.isCancelled(slotID) {
                    stdoutCollector.closeWithoutDraining()
                    stderrCollector.closeWithoutDraining()
                    try? stdoutPipe.fileHandleForWriting.close()
                    try? stderrPipe.fileHandleForWriting.close()
                    if let stdinPipe {
                        try? stdinPipe.fileHandleForReading.close()
                        try? stdinPipe.fileHandleForWriting.close()
                    }
                    gate.resumeOnce(ProcessOutput(stdout: "", stderr: L("common.cancel"), exitCode: -2, durationMs: 0))
                    return
                }

                stdoutCollector.startReading()
                stderrCollector.startReading()

                process.terminationHandler = { proc in
                    let isCancelledCheck = { ActiveProcessRegistry.shared.isCancelled(slotID) }
                    let wasCancelled = isCancelledCheck()
                    let outBytes = stdoutCollector.drainAndClose(nonBlocking: wasCancelled, isCancelledCheck: isCancelledCheck)
                    let errBytes = stderrCollector.drainAndClose(nonBlocking: wasCancelled, isCancelledCheck: isCancelledCheck)
                    let elapsed = Int(Date().timeIntervalSince(start) * 1000)
                    let outStr = String(decoding: outBytes, as: UTF8.self)
                    let errStr = String(decoding: errBytes, as: UTF8.self)
                    gate.resumeOnce(ProcessOutput(
                        stdout: outStr,
                        stderr: errStr,
                        exitCode: proc.terminationStatus,
                        durationMs: elapsed
                    ))
                }

                do {
                    try process.run()

                    if ActiveProcessRegistry.shared.attachRunning(process, for: slotID) || Task.isCancelled {
                        ActiveProcessRegistry.shared.cancel(slotID)
                    } else if let timeoutSeconds, timeoutSeconds > 0 {
                        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                        timer.schedule(deadline: .now() + timeoutSeconds)
                        timer.setEventHandler {
                            ActiveProcessRegistry.shared.cancel(slotID)
                        }
                        gate.attachAndStartTimeoutTimer(timer)
                    }

                    if let stdinPipe, let stdinData {
                        DispatchQueue.global(qos: .userInitiated).async {
                            let writeHandle = stdinPipe.fileHandleForWriting
                            let wfd = writeHandle.fileDescriptor
                            // Prevent SIGPIPE from killing ClearGate if the child exits before stdin finishes writing
                            _ = fcntl(wfd, F_SETNOSIGPIPE, 1)
                            stdinData.withUnsafeBytes { rawBuf in
                                guard let base = rawBuf.baseAddress else { return }
                                var written = 0
                                while written < stdinData.count {
                                    let n = Darwin.write(wfd, base.advanced(by: written), stdinData.count - written)
                                    if n > 0 {
                                        written += n
                                    } else if n < 0 && errno == EINTR {
                                        continue
                                    } else {
                                        break
                                    }
                                }
                            }
                            try? writeHandle.close()
                        }
                    }
                } catch {
                    stdoutCollector.closeWithoutDraining()
                    stderrCollector.closeWithoutDraining()
                    try? stdoutPipe.fileHandleForWriting.close()
                    try? stderrPipe.fileHandleForWriting.close()
                    if let stdinPipe {
                        try? stdinPipe.fileHandleForReading.close()
                        try? stdinPipe.fileHandleForWriting.close()
                    }
                    let elapsed = Int(Date().timeIntervalSince(start) * 1000)
                    gate.resumeOnce(ProcessOutput(
                        stdout: "",
                        stderr: error.localizedDescription,
                        exitCode: -1,
                        durationMs: elapsed
                    ))
                }
            }
        } onCancel: {
            ActiveProcessRegistry.shared.cancel(slotID)
        }
    }

    /// Executes a shell script via `/bin/sh -c`.
    static func runShell(_ command: String, timeoutSeconds: Double? = nil) async -> ProcessOutput {
        await run(executable: "/bin/sh", arguments: ["-c", command], timeoutSeconds: timeoutSeconds)
    }

    /// Executes a shell command with macOS administrator privileges via `/usr/bin/osascript -` (stdin),
    /// encoding the shell script in base64 so:
    /// 1. No command arguments or temp paths appear in `ps aux` during the password prompt.
    /// 2. Arbitrary bytes (`\r`, `\n`, quotes, Unicode) are preserved verbatim with zero AppleScript escaping bugs.
    /// 3. `without altering line endings` preserves exact LF markers in `stdout`.
    static func runPrivilegedShell(
        _ command: String,
        prompt: String? = nil
    ) async -> ProcessOutput {
        let effectivePrompt = prompt ?? L("engine.admin_default_prompt")
        let escapedPrompt = escapeForAppleScript(effectivePrompt)
        let b64 = Data(command.utf8).base64EncodedString()
        let wrappedShell = "/usr/bin/base64 -D <<'__CG_B64__' | /bin/sh -s\n\(b64)\n__CG_B64__"
        let script = "do shell script \"\(wrappedShell)\" with prompt \"\(escapedPrompt)\" with administrator privileges without altering line endings\n"
        return await run(
            executable: "/usr/bin/osascript",
            arguments: ["-"],
            stdinData: Data(script.utf8)
        )
    }

    /// Safely escapes a string for an AppleScript double-quoted literal strictly at the raw UTF-8 byte level
    /// (immune to combining-mark fusion on `\`, `"`, `\n`, and `\r`).
    static func escapeForAppleScript(_ input: String) -> String {
        var out: [UInt8] = []
        out.reserveCapacity(input.utf8.count + 8)
        for b in input.utf8 {
            switch b {
            case 0x5C: // \ -> \\
                out.append(contentsOf: [0x5C, 0x5C])
            case 0x22: // " -> \"
                out.append(contentsOf: [0x5C, 0x22])
            case 0x0A: // \n -> \n
                out.append(contentsOf: [0x5C, 0x6E])
            case 0x0D: // \r -> \r
                out.append(contentsOf: [0x5C, 0x72])
            default:
                out.append(b)
            }
        }
        return String(decoding: out, as: UTF8.self)
    }

    static func isReadOnlyFileSystemError(_ output: ProcessOutput) -> Bool {
        let text = (output.stderr + " " + output.stdout).lowercased()
        return text.contains("read-only file system") || text.contains("erofs")
    }

    static func isPermissionError(_ output: ProcessOutput) -> Bool {
        if isReadOnlyFileSystemError(output) { return false }
        let text = (output.stderr + " " + output.stdout).lowercased()
        let indicators = [
            "permission denied",
            "operation not permitted",
            "not permitted",
            "cannot modify",
            "eacces",
            "eperm",
            "must be root",
            "requires root"
        ]
        return indicators.contains(where: { text.contains($0) })
    }

    /// Returns whether `url` itself is a symbolic link (via `lstat`, without following symlinks).
    static func isSymbolicLink(at url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    /// Returns whether `url` is a regular file (`S_IFREG`), rejecting FIFOs, devices (`/dev/zero`), sockets, and directories.
    static func isRegularFile(at url: URL, followSymlinks: Bool = false) -> Bool {
        var st = stat()
        let rc = followSymlinks ? stat(url.path, &st) : lstat(url.path, &st)
        guard rc == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFREG
    }

    /// Returns whether `url` itself (via `lstat`, never following symlinks) is strictly a regular file (`S_IFREG`) or directory (`S_IFDIR`),
    /// rejecting FIFOs, character/block devices (`/dev/*`), sockets, and symbolic links.
    static func isRegularOrDirectory(at url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        let kind = st.st_mode & S_IFMT
        return kind == S_IFREG || kind == S_IFDIR
    }

    /// Lists extended attribute names using native `Darwin.listxattr(..., XATTR_NOFOLLOW)` with bounded `ERANGE` retry.
    /// Never calls `open(2)`, so it cannot block on FIFOs or blocking device nodes like `/dev/tty.*`.
    static func listExtendedAttributes(at url: URL, maxBytes: Int = 262_144) -> [String] {
        for _ in 0..<4 {
            let size = Darwin.listxattr(url.path, nil, 0, XATTR_NOFOLLOW)
            if size == 0 { return [] }
            guard size > 0, size <= maxBytes else { return [] }
            var buf = [CChar](repeating: 0, count: size)
            let actual = Darwin.listxattr(url.path, &buf, size, XATTR_NOFOLLOW)
            if actual >= 0 {
                let bytes = buf.prefix(actual).map { UInt8(bitPattern: $0) }
                return bytes
                    .split(separator: 0, omittingEmptySubsequences: true)
                    .map { String(decoding: $0, as: UTF8.self) }
                    .filter { !$0.isEmpty }
            }
            if errno != ERANGE {
                return []
            }
        }
        return []
    }

    /// Reads an extended attribute as UTF-8 text using native `Darwin.getxattr(..., XATTR_NOFOLLOW)` with bounded `ERANGE` retry.
    /// Never calls `open(2)`, so it cannot block on FIFOs or blocking device nodes.
    static func getExtendedAttribute(named name: String, at url: URL, maxBytes: Int = 65_536) -> String? {
        for _ in 0..<4 {
            let size = Darwin.getxattr(url.path, name, nil, 0, 0, XATTR_NOFOLLOW)
            if size == 0 { return "" }
            guard size > 0, size <= maxBytes else { return nil }
            var buf = [UInt8](repeating: 0, count: size)
            let actual = Darwin.getxattr(url.path, name, &buf, size, 0, XATTR_NOFOLLOW)
            if actual >= 0 {
                return String(decoding: buf.prefix(actual), as: UTF8.self)
            }
            if errno != ERANGE {
                return nil
            }
        }
        return nil
    }

    /// Returns whether `url` resides on a read-only mounted volume (e.g. a mounted DMG) via `statfs(2)`.
    static func isOnReadOnlyVolume(at url: URL) -> Bool {
        var sfs = statfs()
        guard statfs(url.path, &sfs) == 0 else { return false }
        return (sfs.f_flags & UInt32(MNT_RDONLY)) != 0
    }

    /// Safely reads up to `maxBytes` from a regular file using `O_RDONLY | O_NONBLOCK` (+ optional `O_NOFOLLOW`)
    /// and `fstat(2)` `S_IFREG` verification so FIFOs, sockets, blocking devices, or multi-GB files can never
    /// hang the cooperative thread pool or cause OOM.
    /// - Parameter enforceMaxFileSize: When `true`, returns `nil` if `st.st_size > maxBytes` (used for whole-file reads like `Info.plist`).
    static func readRegularFileData(
        at url: URL,
        maxBytes: Int,
        enforceMaxFileSize: Bool = false,
        followSymlinks: Bool = false
    ) -> Data? {
        guard maxBytes > 0 else { return nil }
        var flags = O_RDONLY | O_NONBLOCK
        if !followSymlinks {
            flags |= O_NOFOLLOW
        }
        let fd = Darwin.open(url.path, flags)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG else {
            return nil
        }
        if enforceMaxFileSize && st.st_size > Int64(maxBytes) {
            return nil
        }

        let targetCount = enforceMaxFileSize ? min(Int(st.st_size), maxBytes) : maxBytes
        guard targetCount > 0 else { return Data() }

        var result = Data()
        result.reserveCapacity(min(targetCount, 65_536))
        var buf = [UInt8](repeating: 0, count: min(targetCount, 16_384))
        while result.count < targetCount {
            let remaining = targetCount - result.count
            let toRead = min(buf.count, remaining)
            let n = Darwin.read(fd, &buf, toRead)
            if n > 0 {
                result.append(contentsOf: buf[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        return result
    }

    // MARK: - Byte-Level UTF-8 POSIX Path Helpers (Immune to Extended Grapheme Cluster `/\u{0301}` Fusion)

    /// Returns whether `path` starts with raw UTF-8 byte `/` (`0x2F`) and contains zero embedded NUL (`0x00`) bytes.
    static func isAbsolutePOSIXPath(_ path: String) -> Bool {
        path.utf8.first == 0x2F && !path.utf8.contains(0x00)
    }

    /// Returns whether `value` contains raw UTF-8 byte `/` (`0x2F`) or NUL (`0x00`).
    static func containsPOSIXSlashOrNul(_ value: String) -> Bool {
        value.utf8.contains(0x2F) || value.utf8.contains(0x00)
    }

    /// Strips trailing ASCII `/` (`0x2F`) bytes at the UTF-8 byte level while preserving root `"/"`.
    static func normalizeTrailingSlash(_ raw: String) -> String {
        var bytes = Array(raw.utf8)
        while bytes.count > 1 && bytes.last == 0x2F {
            bytes.removeLast()
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Splits a POSIX path strictly on raw UTF-8 byte `0x2F` (`/`).
    static func splitPOSIXPath(_ path: String) -> [String] {
        path.utf8
            .split(separator: 0x2F, omittingEmptySubsequences: true)
            .map { String(decoding: $0, as: UTF8.self) }
    }

    /// Returns the parent directory path by scanning raw UTF-8 bytes for the last `0x2F` (`/`).
    static func parentPOSIXPath(of rawPath: String) -> String? {
        let norm = normalizeTrailingSlash(rawPath)
        guard norm.utf8.count > 1,
              let lastSlash = norm.utf8.lastIndex(of: 0x2F) else {
            return nil
        }
        if lastSlash == norm.utf8.startIndex {
            return "/"
        }
        return String(decoding: norm.utf8[..<lastSlash], as: UTF8.self)
    }

    /// Checks POSIX path containment strictly at the raw UTF-8 byte level (`candidate == root` or `candidate` begins with `root` + `0x2F`).
    static func pathIsInside(_ candidate: String, root: String, allowEqual: Bool = false) -> Bool {
        let normCandidate = normalizeTrailingSlash(candidate)
        let normRoot = normalizeTrailingSlash(root)
        if allowEqual && normCandidate == normRoot {
            return true
        }
        let candBytes = normCandidate.utf8
        if normRoot == "/" {
            return candBytes.first == 0x2F && candBytes.count > 1
        }
        let rootBytes = normRoot.utf8
        guard candBytes.count > rootBytes.count,
              candBytes.starts(with: rootBytes) else {
            return false
        }
        let sepIdx = candBytes.index(candBytes.startIndex, offsetBy: rootBytes.count)
        return candBytes[sepIdx] == 0x2F
    }

    /// Strips a leading UTF-8 directory prefix (`root + 0x2F`) from `candidate`, returning the relative remainder.
    static func relativePOSIXSubpath(of candidate: String, inside root: String) -> String? {
        let normCandidate = normalizeTrailingSlash(candidate)
        let normRoot = normalizeTrailingSlash(root)
        if normCandidate == normRoot {
            return ""
        }
        let candBytes = normCandidate.utf8
        if normRoot == "/" {
            guard candBytes.first == 0x2F else { return nil }
            return String(decoding: candBytes.dropFirst(), as: UTF8.self)
        }
        let rootBytes = normRoot.utf8
        guard candBytes.count > rootBytes.count,
              candBytes.starts(with: rootBytes) else {
            return nil
        }
        let sepIdx = candBytes.index(candBytes.startIndex, offsetBy: rootBytes.count)
        guard candBytes[sepIdx] == 0x2F else { return nil }
        let afterSep = candBytes.index(after: sepIdx)
        return String(decoding: candBytes[afterSep...], as: UTF8.self)
    }

    /// Returns whether `url` points to a protected broad/system root directory that must never be
    /// recursively modified (re-signed, unsigned, chmodded, or stripped) as a whole target.
    static func isProtectedSystemPath(_ url: URL) -> Bool {
        var rawCandidates: Set<String> = [
            normalizeTrailingSlash(url.path),
            normalizeTrailingSlash(url.standardizedFileURL.path),
            normalizeTrailingSlash(url.resolvingSymlinksInPath().standardizedFileURL.path)
        ]
        if let rp = realPath(of: url) {
            rawCandidates.insert(normalizeTrailingSlash(rp))
        }

        // Also strip macOS APFS dual-volume `/System/Volumes/Data` firmlink prefix so
        // `/System/Volumes/Data/Applications`, `/System/Volumes/Data/Users/<user>`, etc. cannot bypass protection.
        let dataVolumePrefix = "/System/Volumes/Data"
        var candidates = rawCandidates
        for p in rawCandidates {
            if let rel = relativePOSIXSubpath(of: p, inside: dataVolumePrefix), !rel.isEmpty {
                candidates.insert(normalizeTrailingSlash("/" + rel))
            }
        }

        let home = normalizeTrailingSlash(NSHomeDirectory())
        let realHome = normalizeTrailingSlash(realPath(ofPath: home) ?? home)
        let strippedRealHome: String = {
            if let rel = relativePOSIXSubpath(of: realHome, inside: dataVolumePrefix), !rel.isEmpty {
                return normalizeTrailingSlash("/" + rel)
            }
            return realHome
        }()
        let protectedRoots: Set<String> = [
            "/",
            "/System",
            "/System/Applications",
            "/System/Library",
            "/System/Volumes",
            "/System/Volumes/Data",
            "/Library",
            "/Applications",
            "/Users",
            "/Volumes",
            "/private",
            "/private/etc",
            "/private/var",
            "/private/tmp",
            "/etc",
            "/var",
            "/tmp",
            "/dev",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/bin",
            "/sbin",
            home,
            realHome,
            strippedRealHome
        ]

        for path in candidates {
            if protectedRoots.contains(path) || pathIsInside(path, root: "/dev", allowEqual: true) {
                return true
            }
        }
        return false
    }

    /// Checks whether a file is a Mach-O binary or Fat/Universal Mach-O binary.
    /// Correctly distinguishes Java `.class` files (`0xCAFEBABE`) from Universal Mach-O binaries.
    /// Uses `O_NONBLOCK` + `fstat(S_IFREG)` so FIFOs/blocking devices can never hang inspection.
    static func isMachOFile(at url: URL, followSymlinks: Bool = false) -> Bool {
        let targetURL = followSymlinks ? url.resolvingSymlinksInPath() : url
        if targetURL.pathExtension.lowercased() == "class" {
            return false
        }
        guard let data = readRegularFileData(
            at: url,
            maxBytes: 8,
            enforceMaxFileSize: false,
            followSymlinks: followSymlinks
        ), data.count >= 4 else {
            return false
        }
        let magic = data.withUnsafeBytes { $0.load(as: UInt32.self) }
        switch magic {
        case 0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE:
            return true
        case 0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA:
            guard data.count >= 8 else { return false }
            let secondWordBE = UInt32(data[4]) << 24 | UInt32(data[5]) << 16 | UInt32(data[6]) << 8 | UInt32(data[7])
            return secondWordBE >= 1 && secondWordBE <= 16
        default:
            return false
        }
    }

    /// Returns whether the file has `UF_IMMUTABLE` (user immutable / locked) flag set.
    static func isImmutableLocked(at url: URL) -> Bool {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return false }
        return (st.st_flags & UInt32(UF_IMMUTABLE)) != 0
    }

    /// Executes a binary synchronously with discarded output (for non-throwing `defer` cleanup paths).
    @discardableResult
    static func runSyncNoThrow(executable: String, arguments: [String]) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus
        } catch {
            return -1
        }
    }

    /// Returns whether `url` is a regular file executable by the current user (`S_IFREG` + `access(X_OK)`).
    static func hasExecutableBit(at url: URL) -> Bool {
        var st = stat()
        guard stat(url.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG else {
            return false
        }
        return access(url.path, X_OK) == 0
    }

    /// Returns whether the current Mac runs on Apple Silicon (`hw.optional.arm64 == 1`),
    /// accurately detecting Apple Silicon even if the current process were ever translated under Rosetta.
    static func isAppleSiliconHost() -> Bool {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        if sysctlbyname("hw.optional.arm64", &value, &size, nil, 0) == 0 {
            return value == 1
        }
        #if arch(arm64)
        return true
        #else
        return false
        #endif
    }

    /// Returns whether Apple Rosetta 2 runtime binaries are installed on this Mac.
    static func isRosetta2Installed() -> Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: "/Library/Apple/usr/share/rosetta/rosetta")
            || fm.fileExists(atPath: "/Library/Apple/usr/libexec/oah/libRosettaRuntime")
    }

    /// Pure predicate returning `true` when an Intel-only (`x86_64`) target is inspected on Apple Silicon
    /// without Rosetta 2 installed.
    static func needsRosetta2(
        architectures: [String],
        isAppleSilicon: Bool = isAppleSiliconHost(),
        isRosettaInstalled: Bool = isRosetta2Installed()
    ) -> Bool {
        guard isAppleSilicon, !isRosettaInstalled, !architectures.isEmpty else { return false }
        let normalized = Set(architectures.map { $0.lowercased() })
        let hasArm = normalized.contains("arm64") || normalized.contains("arm64e")
        let hasIntel = normalized.contains("x86_64") || normalized.contains("x86_64h")
        return !hasArm && hasIntel
    }
}
