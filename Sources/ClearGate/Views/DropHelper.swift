import Foundation
import UniformTypeIdentifiers

private final class LockedURLBox: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [URL] = []

    func append(_ url: URL) {
        lock.lock()
        urls.append(url)
        lock.unlock()
    }

    func snapshot() -> [URL] {
        lock.lock()
        defer { lock.unlock() }
        return urls
    }
}

/// Shared file-URL drag-and-drop provider extractor used by `WorkbenchView` and `MenuBarPopoverView`.
enum DropHelper {
    static func handleDrop(
        providers: [NSItemProvider],
        onURLs: @escaping @MainActor ([URL]) -> Void
    ) -> Bool {
        let fileProviders = providers.filter {
            $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier)
        }
        guard !fileProviders.isEmpty else { return false }

        let group = DispatchGroup()
        let box = LockedURLBox()

        for provider in fileProviders {
            group.enter()
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                defer { group.leave() }
                if let data = item as? Data,
                   let url = URL(dataRepresentation: data, relativeTo: nil) {
                    box.append(url)
                } else if let url = item as? URL {
                    box.append(url)
                }
            }
        }

        group.notify(queue: .main) {
            let urls = box.snapshot()
            guard !urls.isEmpty else { return }
            MainActor.assumeIsolated {
                onURLs(urls)
            }
        }
        return true
    }
}
