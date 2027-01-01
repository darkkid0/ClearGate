import Foundation

/// Safely copies `.app` bundles from read-only volumes (e.g. mounted DMGs) into `/Applications`
/// with unprivileged `0700` staging, fail-closed SUID/SGID & bundle safety validation, and kernel-level
/// atomic `renamex_np` installation.
enum ReadOnlyAppInstaller {
    static func copyReadOnlyAppToApplications(
        from sourceURL: URL,
        allowReplaceExisting: Bool,
        destinationDirectory: String = "/Applications",
        requireReadOnlySource: Bool = true
    ) async -> (url: URL?, error: String?) {
        let fm = FileManager.default
        let inputStd = sourceURL.standardizedFileURL

        guard fm.fileExists(atPath: inputStd.path) else {
            return (nil, L("engine.err_missing_target", inputStd.path))
        }
        guard !ShellHelper.isSymbolicLink(at: inputStd) else {
            return (nil, L("engine.err_symlink_rejected", inputStd.lastPathComponent))
        }
        guard ShellHelper.isRegularOrDirectory(at: inputStd) else {
            return (nil, L("engine.err_special_file", inputStd.lastPathComponent))
        }
        guard let canonicalSrc = ShellHelper.realPath(of: inputStd),
              !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonicalSrc),
              ShellHelper.realPath(ofPath: canonicalSrc) == canonicalSrc else {
            return (nil, L("engine.err_symlink_rejected", inputStd.lastPathComponent))
        }
        let canonicalSrcURL = URL(fileURLWithPath: canonicalSrc)
        guard !ShellHelper.isProtectedSystemPath(inputStd),
              !ShellHelper.isProtectedSystemPath(canonicalSrcURL) else {
            return (nil, L("engine.err_protected_path", inputStd.path))
        }
        if requireReadOnlySource && !ShellHelper.isOnReadOnlyVolume(at: canonicalSrcURL) {
            return (nil, L("engine.err_not_readonly_source"))
        }
        guard SecurityInspector.classify(url: canonicalSrcURL) == .appBundle else {
            return (nil, L("engine.err_copy_only_app"))
        }
        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }
        if let violation = BundleSafetyValidator.firstBundleSafetyViolation(
            in: canonicalSrcURL,
            containmentRoot: canonicalSrc,
            checkSymlinks: true,
            checkPlists: true
        ) {
            if Task.isCancelled {
                return (nil, L("banner.operation_cancelled"))
            }
            switch violation {
            case .specialFile(let p):
                return (nil, L("engine.err_special_file", URL(fileURLWithPath: p).lastPathComponent))
            case .unsafeSymlink(let p), .unreadableDirectory(let p):
                return (nil, L("engine.err_symlink_rejected", URL(fileURLWithPath: p).lastPathComponent))
            case .unsafePlist(let p):
                return (nil, L("engine.err_unsafe_plist", URL(fileURLWithPath: p).lastPathComponent))
            }
        }
        if let suidPath = BundleSafetyValidator.firstSetuidOrSetgidFile(in: canonicalSrcURL) {
            return (nil, L("engine.err_special_file", URL(fileURLWithPath: suidPath).lastPathComponent))
        }
        if SecurityInspector.hasUnsafeDeclaredExecutable(
            at: canonicalSrcURL,
            fileKind: .appBundle,
            infoExecutable: SecurityInspector.readDeclaredExecutableName(at: canonicalSrcURL)
        ) {
            return (nil, L("engine.err_unsafe_plist", canonicalSrcURL.lastPathComponent))
        }

        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }
        let appName = canonicalSrcURL.lastPathComponent
        guard !appName.isEmpty,
              appName != ".",
              appName != "..",
              appName.utf8.first != 0x2E, // Reject hidden dot-prefixed bundles
              !ShellHelper.containsPOSIXSlashOrNul(appName),
              !appName.utf8.contains(0x0A),
              !appName.utf8.contains(0x0D),
              appName.lowercased().hasSuffix(".app"),
              appName.count > 4 else {
            return (nil, L("engine.err_copy_only_app"))
        }

        let normDestDir = ShellHelper.normalizeTrailingSlash(destinationDirectory)
        guard ShellHelper.isAbsolutePOSIXPath(normDestDir),
              normDestDir != "/",
              !ShellHelper.isSymbolicLink(at: URL(fileURLWithPath: normDestDir)),
              let canonicalDestDir = ShellHelper.realPath(ofPath: normDestDir),
              !BundleSafetyValidator.hasAnySymlinkComponent(atPath: canonicalDestDir) else {
            return (nil, L("engine.err_symlink_rejected", normDestDir))
        }
        var stDestDir = stat()
        guard lstat(canonicalDestDir, &stDestDir) == 0,
              (stDestDir.st_mode & S_IFMT) == S_IFDIR else {
            return (nil, L("engine.err_missing_target", canonicalDestDir))
        }

        let destPath = canonicalDestDir + "/" + appName
        guard ShellHelper.pathIsInside(destPath, root: canonicalDestDir, allowEqual: false) else {
            return (nil, L("engine.err_symlink_rejected", appName))
        }
        let destURL = URL(fileURLWithPath: destPath)
        guard !ShellHelper.isProtectedSystemPath(destURL) else {
            return (nil, L("engine.err_protected_path", destPath))
        }

        var stDest = stat()
        let destExists = (lstat(destPath, &stDest) == 0)
        if destExists {
            let modeType = stDest.st_mode & S_IFMT
            if modeType == S_IFLNK {
                return (nil, L("engine.err_symlink_rejected", appName))
            }
            if modeType != S_IFDIR && modeType != S_IFREG {
                return (nil, L("engine.err_special_file", appName))
            }
            if !allowReplaceExisting {
                return (nil, L("engine.err_app_already_exists", appName))
            }
        }

        // Step 1: Copy UNPRIVILEGED into a private `0700` staging directory owned by the current user.
        guard let canonicalTmpRoot = ShellHelper.realPath(of: fm.temporaryDirectory) else {
            return (nil, L("engine.err_missing_target", fm.temporaryDirectory.path))
        }
        let userStageRootPath = canonicalTmpRoot + "/ClearGate-copy-\(UUID().uuidString)"
        do {
            try fm.createDirectory(
                atPath: userStageRootPath,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            _ = chmod(userStageRootPath, 0o700)
        } catch {
            return (nil, error.localizedDescription)
        }
        defer {
            _ = ShellHelper.runSyncNoThrow(executable: "/usr/bin/chflags", arguments: ["-RP", "--", "nouchg,nouappnd", userStageRootPath])
            try? fm.removeItem(atPath: userStageRootPath)
        }

        let userStageAppPath = userStageRootPath + "/" + appName
        let dittoOut = await ShellHelper.run(
            executable: "/usr/bin/ditto",
            arguments: ["--", canonicalSrc, userStageAppPath],
            timeoutSeconds: 180.0
        )
        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }
        guard dittoOut.succeeded else {
            return (nil, dittoOut.combined.isEmpty ? L("engine.err_exit_code", dittoOut.exitCode) : dittoOut.combined)
        }

        // Fail-closed sanitization of the unprivileged staged copy before installing or handing to root
        let unflagOut = await ShellHelper.run(
            executable: "/usr/bin/chflags",
            arguments: ["-RP", "--", "nouchg,nouappnd", userStageAppPath],
            timeoutSeconds: 60.0
        )
        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }
        guard unflagOut.succeeded else {
            return (nil, unflagOut.combined.isEmpty ? L("engine.err_exit_code", unflagOut.exitCode) : unflagOut.combined)
        }
        let stripSuidOut = await ShellHelper.run(
            executable: "/bin/chmod",
            arguments: ["-RP", "--", "a-s", userStageAppPath],
            timeoutSeconds: 60.0
        )
        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }
        guard stripSuidOut.succeeded else {
            return (nil, stripSuidOut.combined.isEmpty ? L("engine.err_exit_code", stripSuidOut.exitCode) : stripSuidOut.combined)
        }

        let userStageAppURL = URL(fileURLWithPath: userStageAppPath)
        guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: userStageAppPath),
              ShellHelper.realPath(ofPath: userStageAppPath) == userStageAppPath,
              BundleSafetyValidator.firstBundleSafetyViolation(in: userStageAppURL, containmentRoot: userStageAppPath, checkSymlinks: true, checkPlists: true) == nil,
              BundleSafetyValidator.firstSetuidOrSetgidFile(in: userStageAppURL) == nil,
              !SecurityInspector.hasUnsafeDeclaredExecutable(
                  at: userStageAppURL,
                  fileKind: .appBundle,
                  infoExecutable: SecurityInspector.readDeclaredExecutableName(at: userStageAppURL)
              ) else {
            return (nil, Task.isCancelled ? L("banner.operation_cancelled") : L("engine.err_symlink_rejected", appName))
        }
        if Task.isCancelled {
            return (nil, L("banner.operation_cancelled"))
        }

        // Step 2: Try unprivileged atomic install into `canonicalDestDir` via `renamex_np(RENAME_EXCL)` + reversible Trash.
        let canTryUnprivileged = fm.isWritableFile(atPath: canonicalDestDir) && (!destExists || fm.isWritableFile(atPath: destPath))
        var shouldEscalate = !canTryUnprivileged

        if canTryUnprivileged {
            var stStageDir = stat()
            let sameVolume = (lstat(userStageRootPath, &stStageDir) == 0 && stStageDir.st_dev == stDestDir.st_dev)

            var installSourcePath = userStageAppPath
            var crossVolStageDir: String?
            if !sameVolume {
                let cvDir = canonicalDestDir + "/.ClearGate-stage-\(UUID().uuidString)"
                do {
                    try fm.createDirectory(atPath: cvDir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                    _ = chmod(cvDir, 0o700)
                    crossVolStageDir = cvDir
                    let cvApp = cvDir + "/" + appName
                    let cvDitto = await ShellHelper.run(
                        executable: "/usr/bin/ditto",
                        arguments: ["--", userStageAppPath, cvApp],
                        timeoutSeconds: 180.0
                    )
                    if Task.isCancelled {
                        try? fm.removeItem(atPath: cvDir)
                        return (nil, L("banner.operation_cancelled"))
                    }
                    guard cvDitto.succeeded else {
                        try? fm.removeItem(atPath: cvDir)
                        return (nil, cvDitto.combined.isEmpty ? L("engine.err_exit_code", cvDitto.exitCode) : cvDitto.combined)
                    }
                    installSourcePath = cvApp
                } catch {
                    shouldEscalate = true
                }
            }
            defer {
                if let cvDir = crossVolStageDir {
                    try? fm.removeItem(atPath: cvDir)
                }
            }

            if Task.isCancelled {
                return (nil, L("banner.operation_cancelled"))
            }

            if !shouldEscalate {
                var trashedBackupPath: String?
                var stNow = stat()
                if lstat(destPath, &stNow) == 0 {
                    if (stNow.st_mode & S_IFMT) == S_IFLNK {
                        return (nil, L("engine.err_symlink_rejected", appName))
                    }
                    if !allowReplaceExisting {
                        return (nil, L("engine.err_app_already_exists", appName))
                    }
                    if Task.isCancelled {
                        return (nil, L("banner.operation_cancelled"))
                    }
                    do {
                        var resultingURL: NSURL?
                        try fm.trashItem(at: destURL, resultingItemURL: &resultingURL)
                        trashedBackupPath = resultingURL?.path
                    } catch {
                        let nsErr = error as NSError
                        if (nsErr.domain == NSCocoaErrorDomain && (nsErr.code == NSFileWriteNoPermissionError || nsErr.code == NSFileNoSuchFileError))
                            || (nsErr.domain == NSPOSIXErrorDomain && (nsErr.code == Int(EACCES) || nsErr.code == Int(EPERM))) {
                            shouldEscalate = true
                        } else {
                            return (nil, error.localizedDescription)
                        }
                    }
                }

                // Once an existing destination has been moved to Trash, commit the microsecond synchronous
                // `renamex_np` immediately (do NOT abort between trash and install leaving the user without an app).
                if !shouldEscalate {
                    if trashedBackupPath == nil && Task.isCancelled {
                        return (nil, L("banner.operation_cancelled"))
                    }
                    if renamex_np(installSourcePath, destPath, UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY)) == 0 {
                        guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: destPath),
                              ShellHelper.realPath(ofPath: destPath) == destPath else {
                            return (nil, L("engine.err_symlink_rejected", appName))
                        }
                        return (destURL, nil)
                    } else {
                        let errCode = errno
                        if let backupPath = trashedBackupPath {
                            _ = renamex_np(backupPath, destPath, UInt32(RENAME_EXCL | RENAME_NOFOLLOW_ANY))
                        }
                        if errCode == EACCES || errCode == EPERM {
                            shouldEscalate = true
                        } else if errCode == EEXIST {
                            return (nil, L("engine.err_app_already_exists", appName))
                        } else {
                            return (nil, String(cString: strerror(errCode)))
                        }
                    }
                }
            }
        }

        // Step 3: Hardened Privileged Install Fallback
        if shouldEscalate {
            if Task.isCancelled {
                return (nil, L("banner.operation_cancelled"))
            }
            let script = PrivilegedScriptBuilder.buildPrivilegedCopyScript(
                userStageAppPath: userStageAppPath,
                destDirPath: canonicalDestDir,
                destPath: destPath,
                allowReplaceExisting: allowReplaceExisting,
                ownerUID: getuid(),
                ownerGID: getgid()
            )

            let out = await ShellHelper.runPrivilegedShell(
                script,
                prompt: L("engine.copy_apps_prompt", appName)
            )
            if Task.isCancelled {
                return (nil, L("banner.operation_cancelled"))
            }
            if !out.succeeded {
                let text = out.combined
                if text.contains("__CG_SYMLINK__") {
                    return (nil, L("engine.err_symlink_rejected", appName))
                }
                if text.contains("__CG_SPECIAL__") {
                    return (nil, L("engine.err_special_file", appName))
                }
                if text.contains("__CG_PLIST__") {
                    return (nil, L("engine.err_unsafe_plist", appName))
                }
                if text.contains("__CG_EXISTS__") {
                    return (nil, L("engine.err_app_already_exists", appName))
                }
                if text.contains("__CG_CROSS_VOLUME__") {
                    return (nil, L("engine.err_cross_volume"))
                }
                if text.contains("__CG_SWAP_FAILED__") {
                    return (nil, L("engine.err_swap_failed"))
                }
                return (nil, text.isEmpty ? L("engine.err_auth_cancelled") : text)
            }
            if Task.isCancelled {
                return (nil, L("banner.operation_cancelled"))
            }
            guard !BundleSafetyValidator.hasAnySymlinkComponent(atPath: destPath),
                  ShellHelper.realPath(ofPath: destPath) == destPath,
                  BundleSafetyValidator.firstBundleSafetyViolation(in: destURL, containmentRoot: destPath, checkSymlinks: true, checkPlists: true) == nil,
                  BundleSafetyValidator.firstSetuidOrSetgidFile(in: destURL) == nil else {
                return (nil, Task.isCancelled ? L("banner.operation_cancelled") : L("engine.err_symlink_rejected", appName))
            }
            return (destURL, nil)
        }

        return (nil, L("engine.err_copy_only_app"))
    }
}
