import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum AppSymbols {
    /// SF Symbol `"shield.lefthalf.filled.badge.checkmark"` requires macOS 14 (SF Symbols 5);
    /// falls back cleanly to macOS 13 Ventura's `"checkmark.shield"`.
    static var shieldCheckmark: String {
        if #available(macOS 14, *) {
            return "shield.lefthalf.filled.badge.checkmark"
        }
        return "checkmark.shield"
    }
}

enum FileIconHelper {
    /// Returns the file's real icon when present on disk, falling back cleanly to its `UTType` icon
    /// (e.g. macOS `.app` bundle icon instead of a blank page for unmounted/missing targets).
    static func icon(for url: URL) -> NSImage {
        if FileManager.default.fileExists(atPath: url.path) {
            return NSWorkspace.shared.icon(forFile: url.path)
        }
        if !url.pathExtension.isEmpty, let type = UTType(filenameExtension: url.pathExtension) {
            return NSWorkspace.shared.icon(for: type)
        }
        return NSWorkspace.shared.icon(for: .item)
    }
}

// MARK: - Badges & Pills

struct PillTag: View {
    let text: String
    var color: Color = .secondary
    var icon: String? = nil
    var filled: Bool = false
    var allowTruncation: Bool = false

    var body: some View {
        let base = HStack(spacing: 3.5) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 9, weight: .semibold))
            }
            Text(text)
                .font(.system(size: 10.5, weight: .semibold))
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .foregroundColor(filled ? .white : color)
        .padding(.horizontal, 7)
        .padding(.vertical, 2.5)
        .background(
            Capsule(style: .continuous)
                .fill(filled ? color : color.opacity(0.12))
        )
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(filled ? Color.clear : color.opacity(0.20), lineWidth: 0.5)
        )

        if allowTruncation {
            base.help(text)
        } else {
            base.fixedSize(horizontal: true, vertical: false)
        }
    }
}

struct IconWell: View {
    let systemName: String
    var color: Color = .accentColor
    var size: CGFloat = 34
    var iconScale: CGFloat = 0.48

    var body: some View {
        RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
            .fill(
                LinearGradient(
                    colors: [color.opacity(0.20), color.opacity(0.10)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .overlay(
                RoundedRectangle(cornerRadius: size * 0.26, style: .continuous)
                    .strokeBorder(color.opacity(0.28), lineWidth: 0.75)
            )
            .overlay(
                Image(systemName: systemName)
                    .font(.system(size: size * iconScale, weight: .semibold))
                    .foregroundColor(color)
            )
            .frame(width: size, height: size)
    }
}

// MARK: - Surface Cards

struct SurfaceCardModifier: ViewModifier {
    var cornerRadius: CGFloat = 11
    var fillOpacity: Double = 0.88
    var tint: Color? = nil
    var borderColor: Color = Color.primary.opacity(0.08)
    var borderWidth: CGFloat = 0.75
    var elevated: Bool = false

    func body(content: Content) -> some View {
        content
            .background(
                ZStack {
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor).opacity(fillOpacity))
                    if let tint {
                        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                            .fill(tint)
                    }
                }
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: borderWidth)
            )
            .shadow(
                color: elevated ? Color.black.opacity(0.06) : Color.black.opacity(0.025),
                radius: elevated ? 5 : 2,
                x: 0,
                y: elevated ? 2 : 1
            )
    }
}

extension View {
    func surfaceCard(
        cornerRadius: CGFloat = 11,
        fillOpacity: Double = 0.88,
        tint: Color? = nil,
        borderColor: Color = Color.primary.opacity(0.08),
        borderWidth: CGFloat = 0.75,
        elevated: Bool = false
    ) -> some View {
        modifier(SurfaceCardModifier(
            cornerRadius: cornerRadius,
            fillOpacity: fillOpacity,
            tint: tint,
            borderColor: borderColor,
            borderWidth: borderWidth,
            elevated: elevated
        ))
    }
}

// MARK: - Banners

enum BannerStyle {
    case info
    case success
    case warning
    case error

    var color: Color {
        switch self {
        case .info: return .accentColor
        case .success: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }

    var icon: String {
        switch self {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }
}

struct BannerCard<Trailing: View>: View {
    let style: BannerStyle
    let title: String?
    let message: String
    var selectable: Bool = true
    var lineLimit: Int? = nil
    @ViewBuilder var trailing: () -> Trailing

    init(
        style: BannerStyle,
        title: String? = nil,
        message: String,
        selectable: Bool = true,
        lineLimit: Int? = nil,
        @ViewBuilder trailing: @escaping () -> Trailing = { EmptyView() }
    ) {
        self.style = style
        self.title = title
        self.message = message
        self.selectable = selectable
        self.lineLimit = lineLimit
        self.trailing = trailing
    }

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: style.icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(style.color)

            VStack(alignment: .leading, spacing: 2) {
                if let title {
                    Text(title)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(style.color)
                }
                if !message.isEmpty {
                    if selectable {
                        Text(message)
                            .font(.system(size: 11.5))
                            .foregroundColor(style == .error ? .primary : .secondary)
                            .lineLimit(lineLimit)
                            .truncationMode(.tail)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(message)
                            .font(.system(size: 11.5))
                            .foregroundColor(style == .error ? .primary : .secondary)
                            .lineLimit(lineLimit)
                            .truncationMode(.tail)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            Spacer(minLength: 4)
            trailing()
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(style.color.opacity(0.09))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(style.color.opacity(0.24), lineWidth: 0.75)
        )
    }
}

// MARK: - Unified macOS Controls (Aligned Sizing & Proportions)

struct AppButtonStyle: ButtonStyle {
    enum Variant {
        case primary
        case secondary
        case destructive
        case subtle
    }

    enum Size {
        case large    // 36pt height — hero primary CTA
        case regular  // 30pt height — standard form & footer actions
        case compact  // 28pt height — inline card & settings row actions
        case mini     // 24pt height — compact utility bar & chips

        var height: CGFloat {
            switch self {
            case .large: return 36
            case .regular: return 30
            case .compact: return 28
            case .mini: return 24
            }
        }

        var horizontalPadding: CGFloat {
            switch self {
            case .large: return 16
            case .regular: return 14
            case .compact: return 11
            case .mini: return 8.5
            }
        }

        var minWidth: CGFloat {
            switch self {
            case .large: return 88
            case .regular: return 68
            case .compact: return 60
            case .mini: return 0
            }
        }

        var fontSize: CGFloat {
            switch self {
            case .large: return 13.5
            case .regular: return 12.5
            case .compact: return 12
            case .mini: return 11.5
            }
        }

        var cornerRadius: CGFloat {
            switch self {
            case .large: return 8.5
            case .regular: return 7.5
            case .compact: return 6.5
            case .mini: return 6
            }
        }
    }

    let variant: Variant
    var size: Size = .regular
    var fullWidth: Bool = false
    var accent: Color = .accentColor

    init(
        _ variant: Variant = .secondary,
        size: Size = .regular,
        fullWidth: Bool = false,
        accent: Color = .accentColor
    ) {
        self.variant = variant
        self.size = size
        self.fullWidth = fullWidth
        self.accent = accent
    }

    func makeBody(configuration: Configuration) -> some View {
        AppButtonBody(
            configuration: configuration,
            variant: variant,
            size: size,
            fullWidth: fullWidth,
            accent: accent
        )
    }

    private struct AppButtonBody: View {
        let configuration: Configuration
        let variant: Variant
        let size: Size
        let fullWidth: Bool
        let accent: Color

        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .font(.system(size: size.fontSize, weight: variant == .primary ? .semibold : .medium))
                .lineLimit(1)
                .foregroundColor(foregroundColor)
                .padding(.horizontal, size.horizontalPadding)
                .frame(minWidth: fullWidth ? nil : size.minWidth, maxWidth: fullWidth ? .infinity : nil)
                .frame(height: size.height)
                .fixedSize(horizontal: !fullWidth, vertical: false)
                .background(backgroundView)
                .overlay(borderOverlay)
                .shadow(color: shadowColor, radius: variant == .primary ? 2.5 : 1, x: 0, y: 0.75)
                .opacity(isEnabled ? 1.0 : 0.45)
                .scaleEffect(configuration.isPressed && isEnabled ? 0.985 : 1.0)
                .contentShape(RoundedRectangle(cornerRadius: size.cornerRadius, style: .continuous))
                .animation(.easeOut(duration: 0.12), value: isHovered)
                .animation(.easeOut(duration: 0.08), value: configuration.isPressed)
                .onHover { hovering in
                    isHovered = hovering
                }
        }

        private var foregroundColor: Color {
            switch variant {
            case .primary:
                return .white
            case .secondary:
                return .primary
            case .destructive:
                return .red
            case .subtle:
                return isHovered ? .primary : .secondary
            }
        }

        @ViewBuilder
        private var backgroundView: some View {
            let shape = RoundedRectangle(cornerRadius: size.cornerRadius, style: .continuous)
            switch variant {
            case .primary:
                shape.fill(
                    LinearGradient(
                        colors: [
                            accent.opacity(configuration.isPressed ? 0.85 : (isHovered ? 1.0 : 0.96)),
                            accent.opacity(configuration.isPressed ? 0.78 : (isHovered ? 0.92 : 0.86))
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
            case .secondary:
                shape.fill(
                    Color(nsColor: .controlBackgroundColor)
                        .opacity(configuration.isPressed ? 0.7 : 1.0)
                )
                .overlay(
                    shape.fill(
                        configuration.isPressed
                            ? Color.primary.opacity(0.08)
                            : (isHovered && isEnabled ? Color.primary.opacity(0.045) : Color.clear)
                    )
                )
            case .destructive:
                shape.fill(
                    Color.red.opacity(configuration.isPressed ? 0.20 : (isHovered && isEnabled ? 0.15 : 0.09))
                )
            case .subtle:
                shape.fill(
                    configuration.isPressed
                        ? Color.primary.opacity(0.10)
                        : (isHovered && isEnabled ? Color.primary.opacity(0.065) : Color.clear)
                )
            }
        }

        @ViewBuilder
        private var borderOverlay: some View {
            let shape = RoundedRectangle(cornerRadius: size.cornerRadius, style: .continuous)
            switch variant {
            case .primary:
                shape.strokeBorder(Color.white.opacity(0.20), lineWidth: 0.75)
            case .secondary:
                shape.strokeBorder(
                    Color.primary.opacity(isHovered && isEnabled ? 0.22 : 0.14),
                    lineWidth: 0.75
                )
            case .destructive:
                shape.strokeBorder(Color.red.opacity(0.28), lineWidth: 0.75)
            case .subtle:
                EmptyView()
            }
        }

        private var shadowColor: Color {
            guard isEnabled else { return .clear }
            switch variant {
            case .primary: return accent.opacity(0.22)
            case .secondary: return Color.black.opacity(0.05)
            case .destructive, .subtle: return .clear
            }
        }
    }
}

struct ToolbarIconButton: View {
    let systemName: String
    let help: String
    var tint: Color = .secondary
    var hoverTint: Color = .primary
    var size: CGFloat = 26
    var isActive: Bool = false
    var isDisabled: Bool = false
    let action: () -> Void

    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            Image(systemName: systemName)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundColor(foregroundColor)
                .frame(width: size, height: size)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(backgroundFill)
                )
                .contentShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
        .help(help)
        .accessibilityLabel(help)
        .onHover { hovering in
            withAnimation(.easeOut(duration: 0.12)) {
                isHovered = hovering
            }
        }
    }

    private var foregroundColor: Color {
        if isDisabled { return .secondary.opacity(0.45) }
        if isActive { return .accentColor }
        return isHovered ? hoverTint : tint
    }

    private var backgroundFill: Color {
        if isActive { return Color.accentColor.opacity(0.14) }
        if isHovered && !isDisabled { return Color.primary.opacity(0.08) }
        return .clear
    }
}

struct AppSwitchStyle: ToggleStyle {
    var compact: Bool = false
    var expand: Bool = true
    var hideLabel: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        AppSwitchBody(configuration: configuration, compact: compact, expand: expand, hideLabel: hideLabel)
    }

    private struct AppSwitchBody: View {
        let configuration: Configuration
        let compact: Bool
        let expand: Bool
        let hideLabel: Bool

        @Environment(\.isEnabled) private var isEnabled
        @ObservedObject private var localeState = AppLocaleState.shared

        var body: some View {
            let _ = localeState.revision
            Button {
                guard isEnabled else { return }
                withAnimation(.spring(response: 0.22, dampingFraction: 0.82)) {
                    configuration.isOn.toggle()
                }
            } label: {
                if hideLabel {
                    switchTrack(isOn: configuration.isOn)
                        .contentShape(Rectangle())
                } else {
                    HStack(alignment: .center, spacing: compact ? 6 : 10) {
                        configuration.label
                            .font(.system(size: compact ? 11.5 : 12.5, weight: .medium))
                            .foregroundColor(isEnabled ? .primary : .secondary)
                        if expand {
                            Spacer(minLength: 8)
                        }
                        switchTrack(isOn: configuration.isOn)
                    }
                    .contentShape(Rectangle())
                }
            }
            .buttonStyle(.plain)
            .disabled(!isEnabled)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isButton)
            .accessibilityValue(configuration.isOn ? L("common.on") : L("common.off"))
        }

        private func switchTrack(isOn: Bool) -> some View {
            let trackW: CGFloat = compact ? 30 : 34
            let trackH: CGFloat = compact ? 17 : 19
            let thumbD: CGFloat = compact ? 13 : 15
            return ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule(style: .continuous)
                    .fill(isOn ? Color.accentColor : Color.primary.opacity(0.15))
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(
                                isOn ? Color.accentColor.opacity(0.25) : Color.primary.opacity(0.14),
                                lineWidth: 0.75
                            )
                    )
                    .frame(width: trackW, height: trackH)

                Circle()
                    .fill(Color.white)
                    .shadow(color: Color.black.opacity(0.18), radius: 1.5, x: 0, y: 0.75)
                    .frame(width: thumbD, height: thumbD)
                    .padding(2)
            }
            .opacity(isEnabled ? 1.0 : 0.45)
        }
    }
}

struct AppTextField: View {
    let placeholder: String
    @Binding var text: String
    var leadingIcon: String? = nil
    var showClearButton: Bool = false
    var height: CGFloat = 30

    @Environment(\.isEnabled) private var isEnabled
    @ObservedObject private var localeState = AppLocaleState.shared
    @FocusState private var isFocused: Bool

    var body: some View {
        let _ = localeState.revision
        HStack(spacing: 6) {
            if let leadingIcon {
                Image(systemName: leadingIcon)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.secondary)
            }
            TextField(placeholder, text: $text, prompt: Text(placeholder))
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.system(size: 12.5))
                .focused($isFocused)
            if showClearButton && !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 11.5))
                        .foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
                .help(L("common.clear"))
                .accessibilityLabel(L("common.clear"))
            }
        }
        .padding(.horizontal, 10)
        .frame(height: height)
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(Color(nsColor: .textBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(
                    isFocused ? Color.accentColor.opacity(0.80) : Color.primary.opacity(0.15),
                    lineWidth: isFocused ? 1.4 : 0.75
                )
        )
        .shadow(
            color: isFocused ? Color.accentColor.opacity(0.14) : Color.black.opacity(0.03),
            radius: isFocused ? 2.5 : 0.8,
            x: 0,
            y: 0.5
        )
        .opacity(isEnabled ? 1.0 : 0.55)
        .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .onTapGesture {
            if isEnabled && !isFocused { isFocused = true }
        }
    }
}

struct AppSegmentedControl<T: Hashable>: View {
    struct Option: Identifiable {
        let value: T
        let label: String
        var icon: String? = nil
        var tint: Color? = nil
        var id: T { value }
    }

    @Binding var selection: T
    let options: [Option]
    var height: CGFloat = 30
    var compact: Bool = false

    @Environment(\.isEnabled) private var isEnabled
    @State private var hoveredValue: T?

    var body: some View {
        HStack(spacing: 2) {
            ForEach(options) { opt in
                segmentButton(opt)
            }
        }
        .padding(3)
        .frame(height: height)
        .fixedSize(horizontal: true, vertical: false)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.065))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.6)
        )
        .opacity(isEnabled ? 1.0 : 0.48)
    }

    private func segmentButton(_ opt: Option) -> some View {
        let isSelected = selection == opt.value
        let isHovered = hoveredValue == opt.value
        let activeTint = opt.tint ?? Color.accentColor
        let innerHeight = max(20, height - 6)

        return Button {
            guard isEnabled else { return }
            withAnimation(.spring(response: 0.22, dampingFraction: 0.85)) {
                selection = opt.value
            }
        } label: {
            HStack(spacing: compact ? 4 : 5) {
                if let icon = opt.icon {
                    Image(systemName: icon)
                        .font(.system(size: compact ? 10 : 11, weight: .semibold))
                        .foregroundColor(isSelected ? activeTint : (opt.tint?.opacity(0.70) ?? .secondary))
                }
                Text(opt.label)
                    .font(.system(size: compact ? 11.5 : 12, weight: isSelected ? .semibold : .medium))
                    .foregroundColor(isSelected ? .primary : .secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, compact ? 9 : 11)
            .frame(height: innerHeight)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(
                        isSelected
                            ? Color(nsColor: .controlBackgroundColor)
                            : (isHovered && isEnabled ? Color.primary.opacity(0.045) : Color.clear)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(isSelected ? Color.primary.opacity(0.11) : Color.clear, lineWidth: 0.6)
            )
            .shadow(
                color: isSelected ? Color.black.opacity(0.09) : Color.clear,
                radius: isSelected ? 2 : 0,
                x: 0,
                y: isSelected ? 0.8 : 0
            )
            .contentShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(!isEnabled)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .onHover { hovering in
            hoveredValue = hovering ? opt.value : (hoveredValue == opt.value ? nil : hoveredValue)
        }
    }
}

private final class MenuAnchorBox: ObservableObject {
    weak var view: NSView?
}

private struct MenuAnchorRepresentable: NSViewRepresentable {
    let box: MenuAnchorBox

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        box.view = view
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        box.view = nsView
    }
}

private final class ClosureMenuTarget: NSObject {
    let action: () -> Void
    init(_ action: @escaping () -> Void) { self.action = action }
    @objc func invoke() { action() }
}

/// Native `NSMenu`-backed dropdown picker with crisp bordered SwiftUI chrome.
struct AppMenuPicker<T: Hashable>: View {
    struct Option: Identifiable {
        let value: T
        let label: String
        var id: T { value }
    }

    @Binding var selection: T
    let options: [Option]
    var prefix: String? = nil
    var icon: String? = nil
    var width: CGFloat? = nil
    var height: CGFloat = 28
    var subtle: Bool = false
    var fallbackLabel: ((T) -> String)? = nil

    @Environment(\.isEnabled) private var isEnabled
    @StateObject private var anchorBox = MenuAnchorBox()
    @State private var isHovered = false

    private var selectedLabel: String {
        let base = options.first(where: { $0.value == selection })?.label
            ?? fallbackLabel?(selection)
            ?? String(describing: selection)
        if let prefix { return "\(prefix)\(base)" }
        return base
    }

    var body: some View {
        Button {
            presentMenu()
        } label: {
            HStack(spacing: 5) {
                if let icon {
                    Image(systemName: icon)
                        .font(.system(size: subtle ? 10.5 : 11, weight: .medium))
                        .foregroundColor(.secondary)
                }
                Text(selectedLabel)
                    .font(.system(size: subtle ? 11.5 : 12, weight: .medium))
                    .foregroundColor(subtle ? (isHovered ? .primary : .secondary) : .primary)
                    .lineLimit(1)
                if width != nil {
                    Spacer(minLength: 4)
                }
                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundColor(.secondary)
            }
            .padding(.horizontal, subtle ? 8 : 10)
            .frame(width: width, height: height)
            .background(
                RoundedRectangle(cornerRadius: subtle ? 6 : 7, style: .continuous)
                    .fill(
                        subtle
                            ? (isHovered && isEnabled ? Color.primary.opacity(0.065) : Color.clear)
                            : Color(nsColor: .controlBackgroundColor)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: subtle ? 6 : 7, style: .continuous)
                            .fill(!subtle && isHovered && isEnabled ? Color.primary.opacity(0.045) : Color.clear)
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: subtle ? 6 : 7, style: .continuous)
                    .strokeBorder(
                        subtle ? Color.clear : Color.primary.opacity(isHovered && isEnabled ? 0.22 : 0.14),
                        lineWidth: 0.75
                    )
            )
            .shadow(color: subtle ? .clear : Color.black.opacity(0.045), radius: 1, x: 0, y: 0.5)
            .contentShape(RoundedRectangle(cornerRadius: subtle ? 6 : 7, style: .continuous))
        }
        .buttonStyle(.plain)
        .background(MenuAnchorRepresentable(box: anchorBox))
        .help(selectedLabel)
        .opacity(isEnabled ? 1.0 : 0.45)
        .onHover { hovering in
            isHovered = hovering
        }
    }

    private func presentMenu() {
        guard isEnabled, !options.isEmpty, let anchorView = anchorBox.view, anchorView.window != nil else { return }
        let menu = NSMenu()
        menu.minimumWidth = max(anchorView.bounds.width, 140)
        var targets: [ClosureMenuTarget] = []
        for opt in options {
            let target = ClosureMenuTarget {
                // Defer binding mutation to next main runloop turn so `NSMenu.popUp` finishes unwinding
                // cleanly before side effects (such as rebuilding `NSApp.mainMenu` on language switch).
                DispatchQueue.main.async {
                    if selection != opt.value {
                        selection = opt.value
                    }
                }
            }
            targets.append(target)
            let item = NSMenuItem(title: opt.label, action: #selector(ClosureMenuTarget.invoke), keyEquivalent: "")
            item.target = target
            if opt.value == selection {
                item.state = .on
            }
            menu.addItem(item)
        }

        let origin = NSPoint(x: 0, y: anchorView.isFlipped ? anchorView.bounds.height + 4 : -4)
        withExtendedLifetime(targets) {
            _ = menu.popUp(positioning: nil, at: origin, in: anchorView)
        }
        isHovered = false
    }
}

// MARK: - Settings Layout Primitives (Exact Vertical & Trailing Alignment)

struct SettingsSectionCard<Content: View>: View {
    let title: String?
    let footer: String?
    @ViewBuilder let content: () -> Content

    init(
        _ title: String? = nil,
        footer: String? = nil,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.footer = footer
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            if let title {
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(.secondary)
                    .padding(.leading, 4)
            }
            VStack(alignment: .leading, spacing: 0) {
                content()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .surfaceCard(cornerRadius: 10, fillOpacity: 0.90)

            if let footer, !footer.isEmpty {
                Text(footer)
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 4)
            }
        }
    }
}

struct SettingsRow<Trailing: View>: View {
    let title: String
    var badgeText: String? = nil
    var badgeColor: Color = .secondary
    var subtitle: String? = nil
    var subtitleColor: Color = .secondary
    @ViewBuilder let trailing: () -> Trailing

    init(
        _ title: String,
        badgeText: String? = nil,
        badgeColor: Color = .secondary,
        subtitle: String? = nil,
        subtitleColor: Color = .secondary,
        @ViewBuilder trailing: @escaping () -> Trailing
    ) {
        self.title = title
        self.badgeText = badgeText
        self.badgeColor = badgeColor
        self.subtitle = subtitle
        self.subtitleColor = subtitleColor
        self.trailing = trailing
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(title)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundColor(.primary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                    if let badgeText {
                        PillTag(text: badgeText, color: badgeColor)
                    }
                }
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundColor(subtitleColor)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 10)
            trailing()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(minHeight: 46)
    }
}

struct SettingsDivider: View {
    var body: some View {
        Divider()
            .padding(.leading, 14)
    }
}
