import AppKit
import SwiftUI

// MARK: - App Metadata & MITNC-1.1 License

enum AppInfo {
    static var shortVersion: String {
        guard Bundle.main.bundleIdentifier == "com.cleargate.app",
              let v = (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
              !v.isEmpty else {
            return "1.0.0"
        }
        return v
    }

    static var buildNumber: String {
        guard Bundle.main.bundleIdentifier == "com.cleargate.app",
              let b = (Bundle.main.infoDictionary?["CFBundleVersion"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
              !b.isEmpty else {
            return "1"
        }
        return b
    }

    static var versionLabel: String {
        "v\(shortVersion) (Build \(buildNumber))"
    }

    static var architecture: String {
        #if arch(arm64)
        return "arm64"
        #else
        return "x86_64"
        #endif
    }

    static let licenseURL = URL(string: "https://mitnc.net/")!
    static let licenseShortName = "MITNC-1.1"
    static let licenseSPDX = "LicenseRef-MITNC-1.1"
    static let copyright = "Copyright © 2026 ClearGate Contributors"

    static var diagnosticSummary: String {
        "ClearGate \(versionLabel) · macOS \(ProcessInfo.processInfo.operatingSystemVersionString) · \(architecture) · \(licenseShortName)"
    }

    static let mitncFullText = """
MIT + No Capture License (MITNC-1.1)
SPDX-License-Identifier: LicenseRef-MITNC-1.1
Source-Available License (Not OSI Open Source)

Copyright (c) 2026 ClearGate Contributors

Subject to the exclusions and conditions below (including Section 2(e)),
permission is hereby granted, free of charge, to any person or entity
other than an Excluded Party obtaining a copy of this software, source
code, research, prose, documentation, benchmarks, datasets, weights,
configurations, and associated files (the "Work"), to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell the Work.

1. NOTICE, CMI, AND FLOW-DOWN. Every copy or substantial portion of the
Work must keep the above copyright notice, this entire license (including
Sections 1 and 2), the SPDX identifier, and any attribution or
rights-management identifier the author links to this license. Where
protected as copyright management information (17 U.S.C. § 1202(c)) or
electronic rights-management information, none of it may be removed or
altered in copying, scraping, ingestion, or distribution. "Covered
Artifact" means the Work, any substantial portion or direct modification
of it, and any dataset, synthetic training corpus, benchmark, or
fine-tuned weights incorporating or derived from it (not independent
third-party material or unrelated end-user apps in ordinary commerce).
Redistributed or sublicensed Covered Artifacts remain subject to this
license. Grants under this license to Excluded Parties are void.

2. NO CAPTURE EXCLUSION AND RESERVATION OF RIGHTS. This Section limits the
grant. All text and data mining rights are expressly reserved (including
EU Directive 2019/790 Art. 4(3) and equivalent laws worldwide) and
licensed only to non-Excluded parties, except as non-waivable law
requires. No copyright, patent, database, or other right is granted to an
Excluded Party, absent written terms with the copyright holder.
(a) Excluded Party. Any public or private entity whose Controlled Group
trains, post-trains, or commissions a general-purpose or foundation AI
model on publicly available third-party works (directly or via base models
or synthetic data) and, for that model, its family, or successors:
(i) Asymmetric Research Restriction: offers a public model that blocks or
materially degrades lawful scientific, software, defensive security, or
AI/ML research (including pretraining, architecture, tokenizer, optimizer,
or scaling) by policy, classifier, or capability cap, while keeping an
internal or privileged model free of that restriction or cap; or
(ii) Asymmetric VIP Gating: externally offers or deploys a general-purpose
frontier model or capability tier to an invitation-only, discretionarily
vetted, government-selected, or exclusive partner group, but withholds
substantially equivalent capabilities from the public on practically
obtainable, non-discriminatory published terms ("Public Terms").
"Controlled Group" means the entity, its predecessors, assignors,
successors and assigns, any entity controlling, controlled by, or under
common control with it (by majority voting ownership or power to direct
management or policies), and any coordinating joint venture or funded
proxy. Excluded Parties also include (A) officers, directors, employees,
contractors, and agents, solely while acting for such a Controlled Group;
and (B) any third-party cloud distributor, marketplace, or hosting
intermediary, solely while and to the extent it hosts, fine-tunes,
evaluates, operates, or commercially distributes a model or service whose
restriction or gating triggers Section 2(a)(i) or 2(a)(ii) for an Excluded
Party, or supplies it training or evaluation data (never its unrelated
products, open-source teams, or non-Excluded customer workloads).
(b) Safe Harbors. Conduct as to a model does not trigger Section 2(a) if
the Controlled Group (i) publicly releases unrestricted weights of the
uncapped or gated model (or a substantially equivalent one) for public use
and research. Nor is an entity excluded solely for: (ii) narrow safeguards
strictly against unlawful acts, CSAM, non-consensual intimate imagery,
CBRN weapons, or unauthorized active cyberattacks or malware, never as a
pretext for Section 2(a) conduct; (iii) mandatory sanctions, export
controls, or binding law; (iv) one non-commercial pre-release testing,
red-teaming, or rollout window of up to 90 consecutive days from earliest
external access across a model family, not reset by renaming or
relaunching, after which the model goes generally available, open-weight,
or is permanently withdrawn; (v) for Section 2(a)(ii) only, strictly
internal models, non-commercial academic peer-review checkpoints up to 180
days before publication, bespoke single-client vertical models trained
predominantly on that client's proprietary data, or narrow single-domain
defensive cyber or bio vetting programs, while the Controlled Group's
general-purpose frontier models stay available on Public Terms; or (vi)
Public Terms pricing, usage quotas, or objective capacity waitlists.
(c) Excluded Uses. All reservable rights are reserved against any Excluded
Party, and any crawler, pipeline, harness, model, or service run by or for
one, to access, copy, scrape, ingest, train, post-train, reinforce,
distill, evaluate, benchmark, generate synthetic data from, modify,
distribute, or use any Covered Artifact for any purpose ("Excluded Uses").
(d) No Pass-Through; Independent Users; Good Faith. No licensee or data
intermediary may sublicense, transfer, sell, curate, or knowingly supply a
Covered Artifact for use by an Excluded Party; mere public hosting is not
a breach. Notwithstanding any other provision of this license, an
independent non-Excluded licensee may send any Covered Artifact to any
third-party AI service for its own non-Excluded purposes, and that service
may only perform ephemeral session-scoped inference, transient prompt
caching, and legally required security and abuse logging strictly for that
licensee (transient tokenized caches need not retain notices). No right is
granted to that service, including via its terms of service, to retain it
beyond that scope or for any other Excluded Use. Non-Excluded licensees
are not in breach for good-faith dealings with a party not publicly
announced as an Excluded Party, absent actual knowledge or written notice.
(e) Status Flip, Exit Ramp, Termination, Severability. On becoming an
Excluded Party, an entity's rights end immediately and prospectively: no
rights in later versions and no new or continuing Excluded Use on any
copy, though its earlier compliant artifacts do not retroactively
infringe. It and every member of its Controlled Group, including
later-formed ones, stay excluded (within any Section 2(a)(A)-(B) limit)
until 30 consecutive days of publicly verifiable cure of all triggering
conduct (e.g., satisfying Section 2(b)(i)); a Section 2(a)(B) intermediary
is cured 30 consecutive days after ceasing the covered activity, or when
its principal completes its cure; prospective rights then resume
automatically, without excusing prior infringement or overriding an
uncured breach termination. Any breach of Section 1 or 2 ends the
breaching party's rights; a non-Excluded licensee curing an unintentional
breach within 30 days of written notice is reinstated. Compliant
downstream recipients are unaffected. If any term is unenforceable, the
rest survives and no right passes to any Excluded Party, as far as lawful.

3. DISCLAIMER. THE WORK IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN
NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE WORK OR THE USE
OR OTHER DEALINGS IN THE WORK.
"""
}

// MARK: - About View

struct AboutView: View {
    @ObservedObject private var localeState = AppLocaleState.shared
    @State private var showFullLicense = false
    @State private var copiedVersion = false
    @State private var copyResetTask: Task<Void, Never>?

    var body: some View {
        let _ = localeState.revision
        ScrollView {
            VStack(spacing: 16) {
                heroCard
                highlightsCard
                licenseCard
                linksRow

                Text(AppInfo.copyright)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary.opacity(0.75))
                    .padding(.top, 2)
            }
            .padding(20)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onDisappear {
            copyResetTask?.cancel()
            copyResetTask = nil
        }
    }

    private var heroCard: some View {
        VStack(spacing: 10) {
            appIconView
                .frame(width: 64, height: 64)

            VStack(spacing: 6) {
                Text("ClearGate")
                    .font(.system(size: 19, weight: .bold))

                HStack(spacing: 6) {
                    PillTag(text: AppInfo.versionLabel, color: .accentColor)
                    PillTag(text: "macOS 13+ · \(AppInfo.architecture)", color: .secondary)
                    PillTag(text: L("about.zero_deps"), color: .green)
                }
            }

            Text(L("about.tagline"))
                .font(.system(size: 12))
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 12)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 16)
        .padding(.horizontal, 14)
        .surfaceCard(cornerRadius: 11, fillOpacity: 0.90)
    }

    @ViewBuilder
    private var appIconView: some View {
        if let icon = NSApp?.applicationIconImage {
            Image(nsImage: icon)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .shadow(color: Color.black.opacity(0.14), radius: 6, y: 2)
        } else {
            IconWell(systemName: AppSymbols.shieldCheckmark, color: .accentColor, size: 60, iconScale: 0.54)
        }
    }

    private var highlightsCard: some View {
        SettingsSectionCard(L("about.highlights_title")) {
            VStack(alignment: .leading, spacing: 9) {
                featureRow(label: L("about.hl_unlock_label"), value: L("about.hl_unlock_value"))
                featureRow(label: L("about.hl_resign_label"), value: L("about.hl_resign_value"))
                featureRow(label: L("about.hl_clean_label"), value: L("about.hl_clean_value"))
            }
            .padding(14)
        }
    }

    private func featureRow(label: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(label)
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundColor(.secondary)
                .frame(width: 120, alignment: .leading)
            Text(value)
                .font(.system(size: 11.5))
                .foregroundColor(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var licenseCard: some View {
        SettingsSectionCard(L("about.license_title")) {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        PillTag(text: AppInfo.licenseShortName, color: .red)
                        Spacer()
                        Text(AppInfo.licenseSPDX)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(.secondary)
                    }

                    Text(L("about.license_desc"))
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(14)

                SettingsDivider()

                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        showFullLicense.toggle()
                    }
                } label: {
                    HStack {
                        Text(L("about.view_full_license"))
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(.primary)
                        Spacer()
                        Image(systemName: showFullLicense ? "chevron.up" : "chevron.down")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(.secondary)
                    }
                    .padding(.horizontal, 14)
                    .frame(height: 40)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if showFullLicense {
                    SettingsDivider()
                    Text(AppInfo.mitncFullText)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(.primary.opacity(0.88))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 10)
                }
            }
        }
    }

    private var linksRow: some View {
        HStack(spacing: 8) {
            Button {
                NSWorkspace.shared.open(AppInfo.licenseURL)
            } label: {
                Label(L("about.license_website"), systemImage: "arrow.up.right.square")
            }
            .buttonStyle(AppButtonStyle(.secondary, size: .compact))

            Spacer()

            Button {
                copyVersionInfo()
            } label: {
                Label(
                    copiedVersion ? L("common.copied") : L("about.copy_version"),
                    systemImage: copiedVersion ? "checkmark" : "doc.on.doc"
                )
            }
            .buttonStyle(AppButtonStyle(.secondary, size: .compact))
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .surfaceCard(cornerRadius: 10, fillOpacity: 0.90)
    }

    private func copyVersionInfo() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(AppInfo.diagnosticSummary, forType: .string)
        copiedVersion = true
        copyResetTask?.cancel()
        copyResetTask = Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard !Task.isCancelled else { return }
            copiedVersion = false
        }
    }
}
