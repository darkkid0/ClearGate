import Foundation

/// Single source of truth for generating and parsing privileged POSIX shell scripts
/// (both batched repair commands and atomic read-only DMG copy-to-Applications installs).
/// Centralizes all root-side TOCTOU security helper functions so batch and copy scripts never drift.
enum PrivilegedScriptBuilder {
    struct PrivilegedBatchOp: Sendable {
        let title: String
        let command: String
        let displayCommand: String
        let ignoreMissingAttr: Bool
        let ignoreAlreadyUnsigned: Bool
        let infoNote: String
        let isNonFatal: Bool
        let checkSpecialFiles: Bool
        let targetRoot: String?
        let nestedSymlinkContainmentRoot: String?
        let guardedPaths: [String]
        let entitlementsBase64: String?
        let localEntitlementsPath: String?

        init(
            title: String,
            command: String,
            displayCommand: String? = nil,
            ignoreMissingAttr: Bool,
            ignoreAlreadyUnsigned: Bool = false,
            infoNote: String,
            isNonFatal: Bool,
            checkSpecialFiles: Bool = false,
            targetRoot: String? = nil,
            nestedSymlinkContainmentRoot: String? = nil,
            guardedPaths: [String] = [],
            entitlementsBase64: String? = nil,
            localEntitlementsPath: String? = nil
        ) {
            self.title = title
            self.command = command
            self.displayCommand = displayCommand ?? command
            self.ignoreMissingAttr = ignoreMissingAttr
            self.ignoreAlreadyUnsigned = ignoreAlreadyUnsigned
            self.infoNote = infoNote
            self.isNonFatal = isNonFatal
            self.checkSpecialFiles = checkSpecialFiles
            self.targetRoot = targetRoot
            self.nestedSymlinkContainmentRoot = nestedSymlinkContainmentRoot
            self.guardedPaths = guardedPaths
            self.entitlementsBase64 = entitlementsBase64
            self.localEntitlementsPath = localEntitlementsPath
        }
    }

    static let symlinkAbortPrefix = "__CLEARGATE_SYMLINK_ABORT__:"
    static let specialFileAbortPrefix = "__CLEARGATE_SPECIAL_FILE_ABORT__:"
    static let plistAbortPrefix = "__CLEARGATE_PLIST_ABORT__:"

    static func generateMarkerNonce() -> String {
        UUID().uuidString.replacingOccurrences(of: "-", with: "")
    }

    // MARK: - Shared POSIX Root-Side Security Helpers (Single Source of Truth)

    /// Walks leaf -> parent -> ... -> root checking `[ -L ]` on EVERY component (defeats ancestor symlink swaps)
    /// using pure POSIX parameter stripping (immune to spaces, globbing, quotes, newlines, and CR).
    static let posixHasSymlinkFunction = """
    __cg_has_symlink() {
      __cg_p_chk="$1"
      while [ -n "$__cg_p_chk" ] && [ "$__cg_p_chk" != "/" ]; do
        if [ -L "$__cg_p_chk" ]; then return 0; fi
        __cg_parent="${__cg_p_chk%/*}"
        if [ "$__cg_parent" = "$__cg_p_chk" ]; then break; fi
        __cg_p_chk="$__cg_parent"
      done
      return 1
    }
    """

    /// Downward root-side bundle symlink validator using `find -P ... -exec ... {} +` plus the OS kernel
    /// `lstat` oracle (`[ -L "$__cg_dir/..." ]`), immune to APFS Unicode case-folding (`U+017F` `ſ`, `U+FB05` `ﬅ`, `U+FB06` `ﬆ`),
    /// HFS+ ignorable characters, spaces, trailing newlines via `&& printf x`, escaping symlinks, and external-excursion
    /// dangling symlinks (monotonic containment checked at every segment) — while properly allowing legitimate internal
    /// dangling symlinks (such as Sparkle.framework's `XPCServices -> Versions/Current/XPCServices`).
    static let posixFindUnsafeSymlinkFunction = """
    __cg_find_unsafe_symlink() {
      /usr/bin/find -P "$1" -type l -exec /bin/sh -c '
        __cg_root="$1"; shift
        for __cg_l in "$@"; do
          __cg_bn="${__cg_l##*/}"
          __cg_dir="${__cg_l%/*}"
          if [ -L "$__cg_dir/Contents" ] || [ -L "$__cg_dir/MacOS" ] || [ -L "$__cg_dir/_CodeSignature" ] || [ -L "$__cg_dir/CodeResources" ] || [ -L "$__cg_dir/Info.plist" ] || [ -L "$__cg_dir/Info-macos.plist" ] || [ -L "$__cg_dir/Info-macos~mac.plist" ] || [ -L "$__cg_dir/Info~mac.plist" ] || [ -L "$__cg_dir/Versions" ]; then
            printf "%s" "$__cg_l"; exit 1
          fi
          case "$__cg_bn" in
            [Cc][Oo][Nn][Tt][Ee][Nn][Tt][Ss]|[Mm][Aa][Cc][Oo][Ss]|_[Cc][Oo][Dd][Ee][Ss][Ii][Gg][Nn][Aa][Tt][Uu][Rr][Ee]|[Cc][Oo][Dd][Ee][Rr][Ee][Ss][Oo][Uu][Rr][Cc][Ee][Ss]|[Ii][Nn][Ff][Oo].[Pp][Ll][Ii]*|[Ii][Nn][Ff][Oo]-*.[Pp][Ll][Ii]*|[Ii][Nn][Ff][Oo]~*.[Pp][Ll][Ii]*|[Vv][Ee][Rr][Ss][Ii][Oo][Nn][Ss])
              printf "%s" "$__cg_l"; exit 1 ;;
          esac
          if __cg_res_x=$(/bin/realpath -q "$__cg_l" 2>/dev/null && printf x); then
            __cg_res="${__cg_res_x%x}"
            __cg_res="${__cg_res%?}"
            case "$__cg_res" in
              "$__cg_root"|"$__cg_root"/*) ;;
              *) printf "%s" "$__cg_l"; exit 1 ;;
            esac
          else
            __cg_tgt_x=$(/usr/bin/readlink "$__cg_l" 2>/dev/null && printf x) || { printf "%s" "$__cg_l"; exit 1; }
            __cg_tgt="${__cg_tgt_x%x}"
            __cg_tgt="${__cg_tgt%?}"
            [ -n "$__cg_tgt" ] || { printf "%s" "$__cg_l"; exit 1; }
            case "$__cg_tgt" in
              /*)
                case "$__cg_tgt" in
                  "$__cg_root")
                    __cg_acc="$__cg_root"
                    __cg_walk=""
                    ;;
                  "$__cg_root"/*)
                    __cg_acc="$__cg_root"
                    __cg_walk="${__cg_tgt#"$__cg_root"/}"
                    ;;
                  *)
                    printf "%s" "$__cg_l"; exit 1
                    ;;
                esac
                ;;
              *)
                __cg_acc="$__cg_dir"
                case "$__cg_acc" in
                  "$__cg_root"|"$__cg_root"/*) ;;
                  *) printf "%s" "$__cg_l"; exit 1 ;;
                esac
                __cg_walk="$__cg_tgt"
                ;;
            esac
            set -f
            __cg_old_ifs="$IFS"
            IFS="/"
            for __cg_seg in $__cg_walk; do
              case "$__cg_seg" in
                ""|".") ;;
                "..")
                  __cg_acc="${__cg_acc%/*}"
                  [ -n "$__cg_acc" ] || __cg_acc="/"
                  case "$__cg_acc" in
                    "$__cg_root"|"$__cg_root"/*) ;;
                    *) IFS="$__cg_old_ifs"; set +f; printf "%s" "$__cg_l"; exit 1 ;;
                  esac
                  ;;
                *)
                  if [ "$__cg_acc" = "/" ]; then
                    __cg_acc="/${__cg_seg}"
                  else
                    __cg_acc="${__cg_acc}/${__cg_seg}"
                  fi
                  if [ -L "$__cg_acc" ]; then
                    if ! __cg_acc_x=$(/bin/realpath -q "$__cg_acc" 2>/dev/null && printf x); then
                      IFS="$__cg_old_ifs"; set +f; printf "%s" "$__cg_l"; exit 1
                    fi
                    __cg_acc="${__cg_acc_x%x}"
                    __cg_acc="${__cg_acc%?}"
                    case "$__cg_acc" in
                      "$__cg_root"|"$__cg_root"/*) ;;
                      *) IFS="$__cg_old_ifs"; set +f; printf "%s" "$__cg_l"; exit 1 ;;
                    esac
                  fi
                  ;;
              esac
            done
            IFS="$__cg_old_ifs"
            set +f
            case "$__cg_acc" in
              "$__cg_root"|"$__cg_root"/*) ;;
              *) printf "%s" "$__cg_l"; exit 1 ;;
            esac
          fi
        done
      ' _ "$2" {} +
    }
    """

    /// Downward root-side `Info*.plist` validator checking >4 MB cap, NUL-bearing binary/OpenStep fail-closed,
    /// `CFBundleExecutable`/`NSExecutable` (and platform-qualified variants) type/traversal, and layout-aware
    /// sibling executable symlink checks across `Contents/`, `Resources/`, and flat bundles.
    static func posixFindUnsafePlistFunction(allowEmptyExecutable: Bool, checkSiblingSymlink: Bool) -> String {
        let disallowedCasePattern = allowEmptyExecutable ? "\".\"|\"..\"" : "\"\"|\".\"|\"..\""
        let siblingCheckBlock = checkSiblingSymlink
            ? """
                        if [ -n "$__cg_ex" ]; then
                          __cg_pl_dir="${__cg_pl%/*}"
                          __cg_pl_grand="${__cg_pl_dir%/*}"
                          __cg_sib=""
                          if [ "$__cg_pl_dir" -ef "$__cg_pl_grand/Contents" ]; then
                            __cg_sib="$__cg_pl_dir/MacOS/$__cg_ex"
                          elif [ "$__cg_pl_dir" -ef "$__cg_pl_grand/Resources" ]; then
                            __cg_sib="$__cg_pl_grand/$__cg_ex"
                          else
                            case "${__cg_pl_dir##*/}" in
                              *.[Ff][Rr][Aa][Mm][Ee][Ww][Oo][Rr][Kk]) ;;
                              *) __cg_sib="$__cg_pl_dir/$__cg_ex" ;;
                            esac
                          fi
                          if [ -n "$__cg_sib" ]; then
                            if [ -L "$__cg_sib" ] || { [ -e "$__cg_sib" ] && [ ! -f "$__cg_sib" ]; }; then
                              printf "%s" "$__cg_pl"; exit 1
                            fi
                          fi
                        fi
            """
            : ""

        return """
        __cg_find_unsafe_plist() {
          /usr/bin/find -P "$1" -type d -exec /bin/sh -c '
            __cg_check_one() {
              __cg_pl="$1"
              if [ -L "$__cg_pl" ]; then printf "%s" "$__cg_pl"; exit 1; fi
              [ -f "$__cg_pl" ] || return 0
              __cg_sz=$(/usr/bin/stat -f %z "$__cg_pl" 2>/dev/null || echo 99999999)
              if [ "$__cg_sz" -gt 4194304 ]; then printf "%s" "$__cg_pl"; exit 1; fi
              if ! __cg_xml=$(/usr/bin/plutil -convert xml1 -o - -- "$__cg_pl" 2>/dev/null); then
                if /usr/bin/plutil -lint -s -- "$__cg_pl" >/dev/null 2>&1; then
                  printf "%s" "$__cg_pl"; exit 1
                fi
                return 0
              fi
              case "$__cg_xml" in
                *CFBundleExecutable*|*NSExecutable*)
                  __cg_keys=$(printf "%s\\n" "$__cg_xml" | /usr/bin/sed -nE "s#^[[:space:]]<key>((CFBundleExecutable|NSExecutable)([-~][^<]*)?)</key>\\$#\\1#p")
                  while IFS= read -r __cg_k; do
                    [ -n "$__cg_k" ] || continue
                    if [ "$(/usr/bin/plutil -type "$__cg_k" -- "$__cg_pl" 2>/dev/null)" != "string" ]; then
                      printf "%s" "$__cg_pl"; exit 1
                    fi
                    if ! __cg_ex_x=$(/usr/bin/plutil -extract "$__cg_k" raw -o - -- "$__cg_pl" 2>/dev/null && printf x); then
                      printf "%s" "$__cg_pl"; exit 1
                    fi
                    __cg_ex="${__cg_ex_x%x}"
                    __cg_ex="${__cg_ex%?}"
                    case "$__cg_ex" in
                      */*) printf "%s" "$__cg_pl"; exit 1 ;;
                    esac
                    __cg_ex_trim=$(printf "%s" "$__cg_ex" | /usr/bin/tr -d " \\t\\r\\n")
                    if [ -n "$__cg_ex" ] && [ -z "$__cg_ex_trim" ]; then printf "%s" "$__cg_pl"; exit 1; fi
                    case "$__cg_ex_trim" in
                      \(disallowedCasePattern)) printf "%s" "$__cg_pl"; exit 1 ;;
                    esac
        \(siblingCheckBlock)
                  done <<__CG_KEYS_EOF__
        $__cg_keys
        __CG_KEYS_EOF__
                  ;;
              esac
            }
            for __cg_d in "$@"; do
              __cg_check_one "$__cg_d/Info.plist"
              __cg_check_one "$__cg_d/Info-macos.plist"
              __cg_check_one "$__cg_d/Info-macos~mac.plist"
              __cg_check_one "$__cg_d/Info~mac.plist"
              for __cg_extra in "$__cg_d"/[Ii][Nn][Ff][Oo]-*.[Pp][Ll][Ii]* "$__cg_d"/[Ii][Nn][Ff][Oo]~*.[Pp][Ll][Ii]*; do
                if [ -L "$__cg_extra" ] || [ -f "$__cg_extra" ]; then
                  __cg_check_one "$__cg_extra"
                fi
              done
            done
          ' _ {} +
        }
        """
    }

    static let posixAllMissingXattrFunction = """
    __cg_all_missing_xattr() {
      __cg_all_lower=$(printf '%s' "$1" | /usr/bin/tr '[:upper:]' '[:lower:]')
      case "$__cg_all_lower" in
        *'permission denied'*|*'operation not permitted'*|*'not permitted'*|*'read-only'*|*'eacces'*|*'eperm'*|*'__cleargate_symlink_abort__'*|*'__cleargate_special_file_abort__'*|*'__cleargate_plist_abort__'*) return 1 ;;
      esac
      __cg_line_count=0
      __cg_bad=0
      while IFS= read -r __cg_line || [ -n "$__cg_line" ]; do
        __cg_trimmed=$(printf '%s' "$__cg_line" | /usr/bin/tr -d ' \\t\\r')
        if [ -z "$__cg_trimmed" ]; then continue; fi
        __cg_line_count=$((__cg_line_count + 1))
        case "$__cg_line" in
          *'no such xattr:'*|*'attribute not found:'*) ;;
          *) __cg_bad=1; break ;;
        esac
      done <<__CG_XATTR_EOF__
    $__cg_all_lower
    __CG_XATTR_EOF__
      if [ "$__cg_line_count" -gt 0 ] && [ "$__cg_bad" -eq 0 ]; then return 0; fi
      return 1
    }
    """

    // MARK: - Privileged Repair Batch Script Builder & Parser

    static func buildPrivilegedBatchScript(
        ops: [PrivilegedBatchOp],
        markerNonce: String = generateMarkerNonce()
    ) -> String {
        let markerPrefix = "__CLEARGATE_\(markerNonce)_STEP_"
        let hasInlineEntitlements = ops.contains { $0.entitlementsBase64 != nil && $0.localEntitlementsPath != nil }
        let hasGuardedPaths = ops.contains { !$0.guardedPaths.isEmpty }
        let hasNestedSymlinkCheck = ops.contains { $0.nestedSymlinkContainmentRoot != nil && !$0.guardedPaths.isEmpty }
        let hasMissingAttrCheck = ops.contains { $0.ignoreMissingAttr && !$0.isNonFatal }

        var scriptLines: [String] = ["__cg_aborted=0"]

        if hasGuardedPaths {
            scriptLines.append(posixHasSymlinkFunction)
        }
        if hasNestedSymlinkCheck {
            scriptLines.append(posixFindUnsafeSymlinkFunction)
            scriptLines.append(posixFindUnsafePlistFunction(allowEmptyExecutable: true, checkSiblingSymlink: true))
        }
        if hasMissingAttrCheck {
            scriptLines.append(posixAllMissingXattrFunction)
        }

        if hasInlineEntitlements {
            scriptLines.append("__cg_root_tmp=$(umask 077 && /usr/bin/mktemp -d /tmp/cleargate-root.XXXXXX) || exit 1")
            scriptLines.append("trap '/bin/rm -rf \"$__cg_root_tmp\"' EXIT")
        }

        for (i, op) in ops.enumerated() {
            var effectiveCmd = op.command
            if op.entitlementsBase64 != nil, let localPath = op.localEntitlementsPath {
                let rootEntVar = "\"$__cg_root_tmp/ent_\(i).plist\""
                let escapedLocal = ShellHelper.escape(localPath)
                effectiveCmd = effectiveCmd.replacingOccurrences(of: escapedLocal, with: rootEntVar, options: .literal)
            }

            scriptLines.append("if [ $__cg_aborted -eq 0 ]; then")
            scriptLines.append("  echo '\(markerPrefix)START_\(i)__'")

            if let b64 = op.entitlementsBase64, op.localEntitlementsPath != nil {
                scriptLines.append("  printf '%s' '\(b64)' | /usr/bin/base64 -D > \"$__cg_root_tmp/ent_\(i).plist\"")
            }

            scriptLines.append("  __cg_symlink_hit=''")
            scriptLines.append("  __cg_special_hit=''")
            scriptLines.append("  __cg_plist_hit=''")
            if !op.guardedPaths.isEmpty {
                let effectiveTargetRoot = op.targetRoot ?? op.nestedSymlinkContainmentRoot
                if let targetRoot = effectiveTargetRoot {
                    let escapedRoot = ShellHelper.escape(targetRoot)
                    scriptLines.append("  __cg_target_root=\(escapedRoot)")
                    scriptLines.append("  if __cg_has_symlink \"$__cg_target_root\"; then __cg_symlink_hit=\"$__cg_target_root\"; fi")
                }
                let pathsList = op.guardedPaths.map { ShellHelper.escape($0) }.joined(separator: " ")
                scriptLines.append("  if [ -z \"$__cg_symlink_hit\" ]; then")
                scriptLines.append("    for __cg_p in \(pathsList); do")
                if effectiveTargetRoot != nil {
                    scriptLines.append("      case \"$__cg_p\" in \"$__cg_target_root\"|\"$__cg_target_root\"/*) ;; *) __cg_symlink_hit=\"$__cg_p\"; break ;; esac")
                }
                scriptLines.append("      if __cg_has_symlink \"$__cg_p\"; then __cg_symlink_hit=\"$__cg_p\"; break; fi")
                scriptLines.append("      if [ -p \"$__cg_p\" ] || [ -c \"$__cg_p\" ] || [ -b \"$__cg_p\" ] || [ -S \"$__cg_p\" ]; then __cg_special_hit=\"$__cg_p\"; break; fi")
                if op.checkSpecialFiles || op.nestedSymlinkContainmentRoot != nil {
                    // Only invoke downward `find -P` on directories; standalone regular files were already checked above.
                    // Fail closed whenever `find -P` or any validator exits non-zero (even with empty stdout).
                    scriptLines.append("      if [ -d \"$__cg_p\" ]; then")
                    if op.checkSpecialFiles {
                        scriptLines.append("        __cg_special_hit=$(/usr/bin/find -P \"$__cg_p\" \\( -type p -o -type c -o -type b -o -type s \\) -print -quit 2>/dev/null)")
                        scriptLines.append("        __cg_find_rc=$?")
                        scriptLines.append("        if [ -n \"$__cg_special_hit\" ] || [ $__cg_find_rc -ne 0 ]; then")
                        scriptLines.append("          [ -n \"$__cg_special_hit\" ] || __cg_special_hit=\"$__cg_p\"")
                        scriptLines.append("          break")
                        scriptLines.append("        fi")
                    }
                    if let containmentRoot = op.nestedSymlinkContainmentRoot {
                        let escapedRoot = ShellHelper.escape(containmentRoot)
                        scriptLines.append("        __cg_symlink_hit=$(__cg_find_unsafe_symlink \"$__cg_p\" \(escapedRoot) 2>/dev/null)")
                        scriptLines.append("        __cg_find_rc=$?")
                        scriptLines.append("        if [ -n \"$__cg_symlink_hit\" ] || [ $__cg_find_rc -ne 0 ]; then")
                        scriptLines.append("          [ -n \"$__cg_symlink_hit\" ] || __cg_symlink_hit=\"$__cg_p\"")
                        scriptLines.append("          break")
                        scriptLines.append("        fi")
                        scriptLines.append("        __cg_plist_hit=$(__cg_find_unsafe_plist \"$__cg_p\" 2>/dev/null)")
                        scriptLines.append("        __cg_find_rc=$?")
                        scriptLines.append("        if [ -n \"$__cg_plist_hit\" ] || [ $__cg_find_rc -ne 0 ]; then")
                        scriptLines.append("          [ -n \"$__cg_plist_hit\" ] || __cg_plist_hit=\"$__cg_p\"")
                        scriptLines.append("          break")
                        scriptLines.append("        fi")
                    }
                    scriptLines.append("      fi")
                }
                scriptLines.append("    done")
                scriptLines.append("  fi")
            }

            scriptLines.append("  if [ -n \"$__cg_symlink_hit\" ]; then")
            scriptLines.append("    __cg_out=\"\(symlinkAbortPrefix)$__cg_symlink_hit\"")
            scriptLines.append("    __cg_rc=1")
            scriptLines.append("    __cg_aborted=1")
            scriptLines.append("  elif [ -n \"$__cg_special_hit\" ]; then")
            scriptLines.append("    __cg_out=\"\(specialFileAbortPrefix)$__cg_special_hit\"")
            scriptLines.append("    __cg_rc=1")
            scriptLines.append("    __cg_aborted=1")
            scriptLines.append("  elif [ -n \"$__cg_plist_hit\" ]; then")
            scriptLines.append("    __cg_out=\"\(plistAbortPrefix)$__cg_plist_hit\"")
            scriptLines.append("    __cg_rc=1")
            scriptLines.append("    __cg_aborted=1")
            scriptLines.append("  else")
            scriptLines.append("    __cg_out=$( ( \(effectiveCmd) ) 2>&1 )")
            scriptLines.append("    __cg_rc=$?")
            scriptLines.append("  fi")

            scriptLines.append("  if [ -n \"$__cg_out\" ]; then printf '%s\\n' \"$__cg_out\"; fi")
            scriptLines.append("  echo '\(markerPrefix)END_\(i)_RC_'\"$__cg_rc\"'__'")

            if !op.isNonFatal {
                scriptLines.append("  if [ $__cg_aborted -eq 0 ] && [ $__cg_rc -ne 0 ]; then")
                if op.ignoreMissingAttr {
                    scriptLines.append("    if ! __cg_all_missing_xattr \"$__cg_out\"; then __cg_aborted=1; fi")
                } else if op.ignoreAlreadyUnsigned {
                    scriptLines.append("    __cg_lower=$(printf '%s' \"$__cg_out\" | /usr/bin/tr '[:upper:]' '[:lower:]')")
                    scriptLines.append("    case \"$__cg_lower\" in")
                    scriptLines.append("      *'permission denied'*|*'operation not permitted'*|*'not permitted'*|*'read-only'*|*'eacces'*|*'eperm'*|*'__cleargate_symlink_abort__'*|*'__cleargate_special_file_abort__'*|*'__cleargate_plist_abort__'*) __cg_aborted=1 ;;")
                    scriptLines.append("      *': code object is not signed at all'*) ;;")
                    scriptLines.append("      *) __cg_aborted=1 ;;")
                    scriptLines.append("    esac")
                } else {
                    scriptLines.append("    __cg_aborted=1")
                }
                scriptLines.append("  fi")
            }
            scriptLines.append("fi")
        }

        scriptLines.append("exit 0")
        return scriptLines.joined(separator: "\n")
    }

    static func parsePrivilegedBatchOutput(
        output: ProcessOutput,
        ops: [PrivilegedBatchOp],
        pendingSteps: [CommandExecutionStep],
        totalMs: Int,
        markerNonce: String = ""
    ) -> (succeeded: Bool, error: String, steps: [CommandExecutionStep]) {
        let markerPrefix = markerNonce.isEmpty
            ? "__CLEARGATE_STEP_"
            : "__CLEARGATE_\(markerNonce)_STEP_"
        let start0 = "\(markerPrefix)START_0__"
        let markerSource = output.stdout.contains(start0)
            ? output.stdout
            : (output.stderr.contains(start0) ? output.stderr : "")

        if markerSource.isEmpty {
            let errMsg = output.combined.isEmpty ? L("engine.err_auth_cancelled") : output.combined
            let failedSteps = pendingSteps.map { step -> CommandExecutionStep in
                var failed = step
                failed.isRunning = false
                failed.exitCode = output.exitCode == 0 ? 1 : output.exitCode
                failed.stderr = errMsg
                failed.durationMs = totalMs
                return failed
            }
            return (false, errMsg, failedSteps)
        }

        // Split strictly on LF (`\n`), NOT `.newlines`, so macOS custom-icon `Icon\r` filenames stay intact on one line
        let lines = markerSource.components(separatedBy: "\n")
        var stepOutputs: [Int: (output: String, rc: Int32)] = [:]
        var currentIdx: Int?
        var buffer: [String] = []

        for line in lines {
            let startPrefix = "\(markerPrefix)START_"
            if line.hasPrefix(startPrefix) && line.hasSuffix("__") {
                let inner = line.dropFirst(startPrefix.count).dropLast(2)
                if let parsedIdx = Int(inner), parsedIdx >= 0 && parsedIdx < ops.count {
                    currentIdx = parsedIdx
                    buffer = []
                    continue
                }
            }

            if let idx = currentIdx {
                let expectedEndPrefix = "\(markerPrefix)END_\(idx)_RC_"
                if line.hasPrefix(expectedEndPrefix) && line.hasSuffix("__") {
                    let rcSlice = line.dropFirst(expectedEndPrefix.count).dropLast(2)
                    if let rc = Int32(rcSlice) {
                        stepOutputs[idx] = (buffer.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines), rc)
                        currentIdx = nil
                        buffer = []
                        continue
                    }
                }
                buffer.append(line)
            }
        }

        var batchSucceeded = true
        var lastError = ""
        let avgMs = max(1, totalMs / max(1, ops.count))
        var resolvedSteps: [CommandExecutionStep] = []

        for (i, op) in ops.enumerated() {
            var step = pendingSteps[i]
            step.isRunning = false
            step.durationMs = avgMs

            if let parsed = stepOutputs[i] {
                if parsed.output.utf8.starts(with: symlinkAbortPrefix.utf8) {
                    let badPath = String(decoding: parsed.output.utf8.dropFirst(symlinkAbortPrefix.utf8.count), as: UTF8.self)
                    let localizedErr = L("engine.err_symlink_rejected", URL(fileURLWithPath: badPath).lastPathComponent)
                    step.exitCode = parsed.rc == 0 ? 1 : parsed.rc
                    step.stdout = op.infoNote
                    step.stderr = localizedErr
                    batchSucceeded = false
                    lastError = localizedErr
                } else if parsed.output.utf8.starts(with: specialFileAbortPrefix.utf8) {
                    let badPath = String(decoding: parsed.output.utf8.dropFirst(specialFileAbortPrefix.utf8.count), as: UTF8.self)
                    let localizedErr = L("engine.err_special_file", URL(fileURLWithPath: badPath).lastPathComponent)
                    step.exitCode = parsed.rc == 0 ? 1 : parsed.rc
                    step.stdout = op.infoNote
                    step.stderr = localizedErr
                    batchSucceeded = false
                    lastError = localizedErr
                } else if parsed.output.utf8.starts(with: plistAbortPrefix.utf8) {
                    let badPath = String(decoding: parsed.output.utf8.dropFirst(plistAbortPrefix.utf8.count), as: UTF8.self)
                    let localizedErr = L("engine.err_unsafe_plist", URL(fileURLWithPath: badPath).lastPathComponent)
                    step.exitCode = parsed.rc == 0 ? 1 : parsed.rc
                    step.stdout = op.infoNote
                    step.stderr = localizedErr
                    batchSucceeded = false
                    lastError = localizedErr
                } else {
                    let missingAttrOK = parsed.rc != 0 && op.ignoreMissingAttr && isMissingXattrText(parsed.output)
                    let alreadyUnsignedOK = parsed.rc != 0 && op.ignoreAlreadyUnsigned && isAlreadyUnsignedText(parsed.output)

                    if parsed.rc == 0 || missingAttrOK || alreadyUnsignedOK {
                        step.exitCode = 0
                        let note: String
                        if missingAttrOK {
                            note = L("engine.note_attr_skipped")
                        } else if alreadyUnsignedOK {
                            note = L("engine.note_unsigned_skipped")
                        } else {
                            note = op.infoNote
                        }
                        step.stdout = joinNotes(note, parsed.rc == 0 ? parsed.output : "")
                        step.stderr = ""
                    } else {
                        step.exitCode = parsed.rc
                        step.stdout = op.infoNote
                        step.stderr = parsed.output
                        if !op.isNonFatal {
                            batchSucceeded = false
                            lastError = parsed.output.isEmpty ? L("engine.err_exit_code", parsed.rc) : parsed.output
                        }
                    }
                }
            } else {
                step.exitCode = -1
                step.stderr = L("engine.err_prev_step_failed")
                if !op.isNonFatal {
                    batchSucceeded = false
                    if lastError.isEmpty {
                        lastError = L("engine.err_prev_step_failed")
                    }
                }
            }
            resolvedSteps.append(step)
        }

        return (batchSucceeded, lastError, resolvedSteps)
    }

    // MARK: - Privileged Atomic Copy-to-Applications Script Builder

    /// Builds the self-contained privileged install script used when `/Applications` or an existing app requires admin privileges.
    /// Shares the exact same `posixHasSymlinkFunction`, `posixFindUnsafeSymlinkFunction` (supporting legitimate Sparkle dangling
    /// internal symlinks), and `posixFindUnsafePlistFunction` helpers as `buildPrivilegedBatchScript`.
    static func buildPrivilegedCopyScript(
        userStageAppPath: String,
        destDirPath: String,
        destPath: String,
        allowReplaceExisting: Bool,
        ownerUID: uid_t,
        ownerGID: gid_t
    ) -> String {
        let escDestDir = ShellHelper.escape(destDirPath)
        let escUserStage = ShellHelper.escape(userStageAppPath)
        let escDest = ShellHelper.escape(destPath)

        let jxaRenameScript = """
        ObjC.import("stdio");
        function run(argv) {
          var rc = $.renamex_np(argv[0], argv[1], parseInt(argv[2], 10));
          return String(rc);
        }
        """
        let escJXA = ShellHelper.escape(jxaRenameScript)

        let plistHelper = posixFindUnsafePlistFunction(allowEmptyExecutable: false, checkSiblingSymlink: true)

        return """
        umask 077
        \(posixHasSymlinkFunction)
        \(posixFindUnsafeSymlinkFunction)
        \(plistHelper)
        __cg_renamex() {
          __cg_rrc=$(/usr/bin/osascript -l JavaScript -e \(escJXA) -- "$1" "$2" "$3" 2>/dev/null)
          [ "$__cg_rrc" = "0" ]
        }

        if [ "$(/usr/bin/stat -f '%d' /private/tmp)" != "$(/usr/bin/stat -f '%d' \(escDestDir))" ]; then
          echo '__CG_CROSS_VOLUME__'; exit 1
        fi

        __cg_priv_dir=$(/usr/bin/mktemp -d /private/tmp/.ClearGate-install.XXXXXXXXXX) || exit 1
        /bin/chmod 0700 "$__cg_priv_dir" || { /bin/rm -rf -- "$__cg_priv_dir"; exit 1; }
        trap '/usr/bin/chflags -RP -- nouchg,nouappnd "$__cg_priv_dir" 2>/dev/null || true; /bin/rm -rf -- "$__cg_priv_dir"' EXIT

        if __cg_has_symlink \(escDestDir) || __cg_has_symlink \(escUserStage); then
          echo '__CG_SYMLINK__'; exit 1
        fi
        if [ ! -d \(escUserStage) ] || [ -L \(escUserStage) ]; then
          echo '__CG_SYMLINK__'; exit 1
        fi
        if [ -L \(escDest) ]; then
          echo '__CG_SYMLINK__'; exit 1
        fi

        __cg_stage="$__cg_priv_dir/app.app"
        /bin/cp -PRp -- \(escUserStage) "$__cg_stage" || exit 1
        if __cg_has_symlink \(escUserStage) || [ ! -d "$__cg_stage" ] || [ -L "$__cg_stage" ]; then
          echo '__CG_SYMLINK__'; exit 1
        fi

        # Verify every copied entry belonged to the invoking user (fail closed on find error or foreign entry)
        __cg_foreign=$(/usr/bin/find -P "$__cg_stage" ! -user \(ownerUID) -print -quit 2>/dev/null)
        __cg_rc=$?
        if [ -n "$__cg_foreign" ] || [ $__cg_rc -ne 0 ]; then echo '__CG_SYMLINK__'; exit 1; fi

        # Verify top-level .app bundle metadata exists as a regular non-symlink plist
        if [ -L "$__cg_stage/Contents" ] || [ ! -d "$__cg_stage/Contents" ]; then echo '__CG_PLIST__'; exit 1; fi
        if { [ -L "$__cg_stage/Contents/Info.plist" ] || [ ! -f "$__cg_stage/Contents/Info.plist" ]; } && { [ -L "$__cg_stage/Contents/Info-macos.plist" ] || [ ! -f "$__cg_stage/Contents/Info-macos.plist" ]; }; then
          echo '__CG_PLIST__'; exit 1
        fi

        /usr/bin/chflags -RP -- nouchg,nouappnd "$__cg_stage" || exit 1
        /bin/chmod -RP -- a-s "$__cg_stage" || exit 1

        __cg_suid=$(/usr/bin/find -P "$__cg_stage" \\( -perm -4000 -o -perm -2000 \\) -print -quit 2>/dev/null)
        __cg_rc=$?
        if [ -n "$__cg_suid" ] || [ $__cg_rc -ne 0 ]; then echo '__CG_SPECIAL__'; exit 1; fi
        __cg_spec=$(/usr/bin/find -P "$__cg_stage" ! -type f ! -type d ! -type l -print -quit 2>/dev/null)
        __cg_rc=$?
        if [ -n "$__cg_spec" ] || [ $__cg_rc -ne 0 ]; then echo '__CG_SPECIAL__'; exit 1; fi
        __cg_bad_sym=$(__cg_find_unsafe_symlink "$__cg_stage" "$__cg_stage" 2>/dev/null)
        __cg_rc=$?
        if [ -n "$__cg_bad_sym" ] || [ $__cg_rc -ne 0 ]; then echo '__CG_SYMLINK__'; exit 1; fi
        __cg_bad_plist=$(__cg_find_unsafe_plist "$__cg_stage" 2>/dev/null)
        __cg_rc=$?
        if [ -n "$__cg_bad_plist" ] || [ $__cg_rc -ne 0 ]; then echo '__CG_PLIST__'; exit 1; fi

        /usr/sbin/chown -hRPn -- \(ownerUID):\(ownerGID) "$__cg_stage" || exit 1

        # 18 = RENAME_SWAP (2) | RENAME_NOFOLLOW_ANY (16); 20 = RENAME_EXCL (4) | RENAME_NOFOLLOW_ANY (16)
        \(allowReplaceExisting ? """
        if [ -L \(escDest) ]; then echo '__CG_SYMLINK__'; exit 1; fi
        if [ -e \(escDest) ]; then
          if __cg_renamex "$__cg_stage" \(escDest) 18; then
            if [ -L "$__cg_stage" ]; then
              __cg_renamex "$__cg_stage" \(escDest) 18 || true
              echo '__CG_SYMLINK__'; exit 1
            fi
          else
            if ! __cg_renamex "$__cg_stage" \(escDest) 20; then
              echo '__CG_SWAP_FAILED__'; exit 1
            fi
          fi
        else
          if ! __cg_renamex "$__cg_stage" \(escDest) 20; then
            if [ -L \(escDest) ]; then echo '__CG_SYMLINK__'; exit 1; fi
            if __cg_renamex "$__cg_stage" \(escDest) 18; then
              if [ -L "$__cg_stage" ]; then
                __cg_renamex "$__cg_stage" \(escDest) 18 || true
                echo '__CG_SYMLINK__'; exit 1
              fi
            else
              echo '__CG_SWAP_FAILED__'; exit 1
            fi
          fi
        fi
        """ : """
        if ! __cg_renamex "$__cg_stage" \(escDest) 20; then
          echo '__CG_EXISTS__'; exit 1
        fi
        """)
        """
    }

    // MARK: - Strict Diagnostic Classifiers

    /// Strict per-line check: returns `true` ONLY when non-empty output contains NO permission/read-only/symlink-abort errors
    /// and EVERY non-empty diagnostic line has an anchored missing-xattr diagnostic suffix.
    static func isMissingXattrText(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let lowerAll = trimmed.lowercased()
        let forbidden = [
            "permission denied", "operation not permitted", "not permitted",
            "read-only", "eacces", "eperm", "__cleargate_symlink_abort__",
            "__cleargate_special_file_abort__", "__cleargate_plist_abort__",
            "refusing to modify symbolic link"
        ]
        if forbidden.contains(where: { lowerAll.contains($0) }) {
            return false
        }
        let lineTrimSet = CharacterSet(charactersIn: " \t\r")
        let nonEmptyLines = trimmed
            .components(separatedBy: "\n")
            .map { $0.trimmingCharacters(in: lineTrimSet).lowercased() }
            .filter { !$0.isEmpty }
        guard !nonEmptyLines.isEmpty else { return false }
        return nonEmptyLines.allSatisfy { line in
            line.contains("no such xattr:") || line.contains("attribute not found:")
        }
    }

    static func isMissingXattrMessage(_ out: ProcessOutput) -> Bool {
        isMissingXattrText(out.combined)
    }

    static func isAlreadyUnsignedText(_ text: String) -> Bool {
        let lower = text.lowercased()
        let forbidden = [
            "permission denied", "operation not permitted", "not permitted",
            "read-only", "eacces", "eperm", "__cleargate_symlink_abort__",
            "__cleargate_special_file_abort__", "__cleargate_plist_abort__",
            "refusing to modify symbolic link"
        ]
        if forbidden.contains(where: { lower.contains($0) }) {
            return false
        }
        return lower.contains(": code object is not signed at all")
    }

    static func joinNotes(_ note: String, _ stdout: String) -> String {
        let a = note.trimmingCharacters(in: .whitespacesAndNewlines)
        let b = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if a.isEmpty { return b }
        if b.isEmpty { return a }
        return "\(a)\n\(b)"
    }
}
