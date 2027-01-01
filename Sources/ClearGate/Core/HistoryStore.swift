import Foundation

@MainActor
final class HistoryStore: ObservableObject {
    @Published private(set) var records: [HistoryRecord] = []

    private let storageURL: URL
    private let maxRecords: Int
    private let ioQueue = DispatchQueue(label: "com.cleargate.historyStore.io", qos: .utility)
    private var writesSuppressed = false

    init(storageURL: URL? = nil, maxRecords: Int = 500) {
        self.maxRecords = maxRecords
        if let storageURL {
            let folder = storageURL.deletingLastPathComponent()
            Self.ensurePrivateFolder(at: folder)
            self.storageURL = storageURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let folder = appSupport.appendingPathComponent("ClearGate", isDirectory: true)
            Self.ensurePrivateFolder(at: folder)
            self.storageURL = folder.appendingPathComponent("history.json")
        }
        load()
    }

    func append(_ record: HistoryRecord) {
        guard !writesSuppressed else { return }
        records.insert(record, at: 0)
        if records.count > maxRecords {
            records = Array(records.prefix(maxRecords))
        }
        save()
    }

    func delete(id: UUID) {
        guard !writesSuppressed else { return }
        records.removeAll { $0.id == id }
        save()
    }

    func clearAll() {
        guard !writesSuppressed else { return }
        records.removeAll()
        save()
    }

    /// Temporarily suppresses new disk writes and drains already-queued async I/O
    /// without wiping in-memory records yet (allows safe rollback via `resumeWrites()` if purge fails).
    func suspendWritesAndDrain() {
        writesSuppressed = true
        ioQueue.sync {}
    }

    /// Re-enables disk writes if a pre-uninstall purge aborted before modifying persistent state.
    func resumeWrites() {
        writesSuppressed = false
    }

    /// Permanently suppresses future disk writes for this instance, clears in-memory records,
    /// and drains any already-queued disk writes before local data cleanup completes.
    func suppressWritesAndClear() {
        writesSuppressed = true
        records.removeAll()
        ioQueue.sync {}
    }

    /// Flushes any pending asynchronous disk writes (used by unit tests and graceful app termination).
    func flushPendingWrites() {
        ioQueue.sync {}
    }

    func exportMarkdown() -> String {
        var md = "\(L("export.title"))\n\n"
        for record in records {
            let status = record.succeeded ? L("export.status_success") : L("export.status_failed")
            md += "## [\(record.formattedTimestamp)] \(record.action.title) — \(record.targetName) (\(status))\n"
            md += "\(L("export.path_label"))`\(record.targetPath)`\n"
            md += "\(L("export.result_label"))\(record.summary)\n\n"
            if !record.steps.isEmpty {
                md += "```bash\n\(record.allCommandsScript)\n```\n\n"
            }
        }
        return md
    }

    @discardableResult
    nonisolated private static func ensurePrivateFolder(at folder: URL) -> Bool {
        let fm = FileManager.default
        var st = stat()
        if lstat(folder.path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFDIR else { return false }
            _ = chmod(folder.path, 0o700)
            return true
        }
        try? fm.createDirectory(
            at: folder,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        guard lstat(folder.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            return false
        }
        _ = chmod(folder.path, 0o700)
        return true
    }

    /// Atomically writes `data` to `targetURL` with strict `0600` permissions from file creation
    /// (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmod(0600)` + `rename()`), eliminating
    /// default-umask exposure windows and symlink-following risks.
    nonisolated private static func writeAtomicallyPrivate(_ data: Data, to targetURL: URL) throws {
        let folder = targetURL.deletingLastPathComponent()
        guard ensurePrivateFolder(at: folder) else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTDIR))
        }

        var existingStat = stat()
        if lstat(targetURL.path, &existingStat) == 0 && (existingStat.st_mode & S_IFMT) == S_IFLNK {
            unlink(targetURL.path)
        }

        let tmpURL = folder.appendingPathComponent(".history.tmp.\(UUID().uuidString)")
        let fd = Darwin.open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var writeErr: Int32 = 0
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < data.count {
                let n = Darwin.write(fd, base.advanced(by: totalWritten), data.count - totalWritten)
                if n > 0 {
                    totalWritten += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    writeErr = errno
                    break
                }
            }
        }
        _ = fchmod(fd, 0o600)
        Darwin.close(fd)

        if writeErr != 0 {
            unlink(tmpURL.path)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(writeErr))
        }

        if Darwin.rename(tmpURL.path, targetURL.path) != 0 {
            let err = errno
            unlink(tmpURL.path)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
    }

    private func load() {
        let fm = FileManager.default
        let folder = storageURL.deletingLastPathComponent()
        var folderStat = stat()
        guard lstat(folder.path, &folderStat) == 0,
              (folderStat.st_mode & S_IFMT) == S_IFDIR else {
            return
        }
        var st = stat()
        guard lstat(storageURL.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              let data = ShellHelper.readRegularFileData(
                at: storageURL,
                maxBytes: 32 * 1024 * 1024,
                enforceMaxFileSize: true,
                followSymlinks: false
              ),
              !data.isEmpty else {
            return
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            records = try decoder.decode([HistoryRecord].self, from: data)
        } catch {
            // Preserve unreadable/corrupted history file as a timestamped backup instead of silently destroying it on next save.
            let ts = Int(Date().timeIntervalSince1970)
            let backupName = "history.corrupt.\(ts).json"
            let backupURL = storageURL.deletingLastPathComponent().appendingPathComponent(backupName)
            try? fm.moveItem(at: storageURL, to: backupURL)
            fputs("ClearGate HistoryStore: backed up unreadable history to \(backupURL.path): \(error.localizedDescription)\n", stderr)
            records = []
        }
    }

    private func save() {
        guard !writesSuppressed else { return }
        let snapshot = records
        let targetURL = storageURL
        ioQueue.async {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            do {
                let data = try encoder.encode(snapshot)
                try Self.writeAtomicallyPrivate(data, to: targetURL)
            } catch {
                fputs("ClearGate HistoryStore save error: \(error.localizedDescription)\n", stderr)
            }
        }
    }
}
