import SwiftUI
import UIKit

// MARK: - Color Tokens

public enum SiroccoPalette {
    public static let bgWindowTop = Color(red: 31 / 255, green: 28 / 255, blue: 27 / 255)
    public static let bgWindowBottom = Color(red: 22 / 255, green: 19 / 255, blue: 18 / 255)
    public static let bgChrome = Color(red: 26 / 255, green: 23 / 255, blue: 22 / 255)
    public static let bgCardTop = Color(red: 28 / 255, green: 24 / 255, blue: 23 / 255)
    public static let bgCardBottom = Color(red: 21 / 255, green: 18 / 255, blue: 17 / 255)
    public static let bgInput = Color(red: 37 / 255, green: 33 / 255, blue: 31 / 255)
    public static let bgTerminal = Color(red: 16 / 255, green: 14 / 255, blue: 13 / 255)

    public static let borderSubtle = Color(red: 46 / 255, green: 41 / 255, blue: 39 / 255)
    public static let borderInput = Color(red: 62 / 255, green: 55 / 255, blue: 52 / 255)

    public static let gold = Color(red: 242 / 255, green: 192 / 255, blue: 99 / 255)
    public static let goldBright = Color(red: 250 / 255, green: 206 / 255, blue: 120 / 255)
    public static let cream = Color(red: 237 / 255, green: 224 / 255, blue: 200 / 255)
    public static let checkboxCream = Color(red: 240 / 255, green: 236 / 255, blue: 230 / 255)

    public static let textPrimary = Color(red: 236 / 255, green: 231 / 255, blue: 225 / 255)
    public static let textValue = Color(red: 206 / 255, green: 200 / 255, blue: 194 / 255)
    public static let textSecondary = Color(red: 138 / 255, green: 130 / 255, blue: 124 / 255)
    public static let textOnGold = Color(red: 26 / 255, green: 23 / 255, blue: 22 / 255)

    public static let success = Color(red: 95 / 255, green: 211 / 255, blue: 141 / 255)
    public static let danger = Color(red: 240 / 255, green: 100 / 255, blue: 100 / 255)
}

// MARK: - Haptics

@MainActor
public enum SiroccoHaptics {
    public static func light() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }

    public static func medium() {
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
    }

    public static func success() {
        UINotificationFeedbackGenerator().notificationOccurred(.success)
    }

    public static func error() {
        UINotificationFeedbackGenerator().notificationOccurred(.error)
    }
}

// MARK: - Background & Brand Mark

public struct SiroccoBackground: View {
    public init() {}

    public var body: some View {
        ZStack {
            LinearGradient(
                colors: [SiroccoPalette.bgWindowTop, SiroccoPalette.bgWindowBottom],
                startPoint: .top,
                endPoint: .bottom
            )

            RadialGradient(
                colors: [SiroccoPalette.gold.opacity(0.09), .clear],
                center: UnitPoint(x: 0.92, y: 0.04),
                startRadius: 12,
                endRadius: 340
            )
        }
        .ignoresSafeArea()
    }
}

public struct SiroccoLogoMark: View {
    public var size: CGFloat = 32

    public init(size: CGFloat = 32) {
        self.size = size
    }

    public var body: some View {
        Canvas { context, canvasSize in
            let w = canvasSize.width
            let h = canvasSize.height
            let rect = CGRect(x: 0, y: 0, width: w, height: h)
            let circle = Path(ellipseIn: rect)

            context.drawLayer { layer in
                layer.clip(to: circle)

                layer.fill(
                    circle,
                    with: .linearGradient(
                        Gradient(colors: [SiroccoPalette.cream, SiroccoPalette.gold]),
                        startPoint: CGPoint(x: w * 0.25, y: 0),
                        endPoint: CGPoint(x: w * 0.75, y: h)
                    )
                )

                var wave = Path()
                wave.move(to: CGPoint(x: -w * 0.08, y: h * 0.56))
                wave.addCurve(
                    to: CGPoint(x: w * 1.08, y: h * 0.50),
                    control1: CGPoint(x: w * 0.28, y: h * 0.74),
                    control2: CGPoint(x: w * 0.68, y: h * 0.34)
                )
                wave.addLine(to: CGPoint(x: w * 1.08, y: h * 0.67))
                wave.addCurve(
                    to: CGPoint(x: -w * 0.08, y: h * 0.73),
                    control1: CGPoint(x: w * 0.68, y: h * 0.51),
                    control2: CGPoint(x: w * 0.28, y: h * 0.91)
                )
                wave.closeSubpath()

                layer.fill(wave, with: .color(SiroccoPalette.bgChrome))
            }

            context.stroke(
                Path(ellipseIn: rect.insetBy(dx: 0.5, dy: 0.5)),
                with: .color(SiroccoPalette.goldBright.opacity(0.32)),
                lineWidth: 1
            )
        }
        .frame(width: size, height: size)
        .shadow(color: SiroccoPalette.gold.opacity(0.18), radius: size * 0.22, x: 0, y: 2)
    }
}

// MARK: - Cards

public struct SiroccoCard<Accessory: View, Content: View>: View {
    public let title: String
    public let subtitle: String?
    public let isHighlighted: Bool
    @ViewBuilder public let accessory: () -> Accessory
    @ViewBuilder public let content: () -> Content

    public init(
        title: String,
        subtitle: String? = nil,
        isHighlighted: Bool = false,
        @ViewBuilder accessory: @escaping () -> Accessory,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.title = title
        self.subtitle = subtitle
        self.isHighlighted = isHighlighted
        self.accessory = accessory
        self.content = content
    }

    public init(
        title: String,
        subtitle: String? = nil,
        isHighlighted: Bool = false,
        @ViewBuilder content: @escaping () -> Content
    ) where Accessory == EmptyView {
        self.init(
            title: title,
            subtitle: subtitle,
            isHighlighted: isHighlighted,
            accessory: { EmptyView() },
            content: content
        )
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(title)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.textPrimary)
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.system(size: 12))
                            .foregroundStyle(SiroccoPalette.textSecondary)
                    }
                }
                Spacer(minLength: 8)
                accessory()
            }

            Rectangle()
                .fill(SiroccoPalette.borderSubtle.opacity(0.9))
                .frame(height: 1)

            content()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            LinearGradient(
                colors: [SiroccoPalette.bgCardTop, SiroccoPalette.bgCardBottom],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        )
        .overlay(
            shape.stroke(
                isHighlighted ? SiroccoPalette.gold.opacity(0.45) : SiroccoPalette.borderSubtle,
                lineWidth: 1
            )
        )
        .clipShape(shape)
        .shadow(color: .black.opacity(0.28), radius: 12, x: 0, y: 6)
    }
}

// MARK: - Bespoke Controls

public struct SiroccoToggle: View {
    @Binding public var isOn: Bool

    public init(isOn: Binding<Bool>) {
        self._isOn = isOn
    }

    public var body: some View {
        Button {
            SiroccoHaptics.light()
            withAnimation(.spring(response: 0.26, dampingFraction: 0.78)) {
                isOn.toggle()
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule(style: .continuous)
                    .fill(isOn ? SiroccoPalette.gold : SiroccoPalette.borderSubtle)
                    .overlay(
                        Capsule(style: .continuous)
                            .stroke(
                                isOn ? SiroccoPalette.goldBright.opacity(0.6) : SiroccoPalette.borderInput,
                                lineWidth: 1
                            )
                    )
                    .frame(width: 48, height: 28)

                Circle()
                    .fill(Color(red: 245 / 255, green: 242 / 255, blue: 238 / 255))
                    .frame(width: 22, height: 22)
                    .shadow(color: .black.opacity(0.25), radius: 2, x: 0, y: 1)
                    .padding(3)
            }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(.isToggle)
        .accessibilityValue(isOn ? "Включено" : "Выключено")
    }
}

public struct SiroccoSlider: View {
    public let title: String
    @Binding public var value: Double
    public let range: ClosedRange<Double>
    public let step: Double
    public let valueFormatter: (Double) -> String

    @State private var isDragging = false

    public init(
        title: String,
        value: Binding<Double>,
        range: ClosedRange<Double>,
        step: Double = 1,
        valueFormatter: @escaping (Double) -> String
    ) {
        self.title = title
        self._value = value
        self.range = range
        self.step = step
        self.valueFormatter = valueFormatter
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(SiroccoPalette.textSecondary)
                Spacer()
                Text(valueFormatter(value))
                    .font(.system(size: 13, weight: .semibold).monospacedDigit())
                    .foregroundStyle(SiroccoPalette.textValue)
            }

            GeometryReader { geo in
                let width = max(geo.size.width, 1)
                let span = max(range.upperBound - range.lowerBound, 0.0001)
                let normalized = min(max((value - range.lowerBound) / span, 0), 1)
                let knobDiameter: CGFloat = 18
                let usableWidth = max(width - knobDiameter, 1)
                let knobOffset = usableWidth * normalized

                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(SiroccoPalette.borderSubtle)
                        .frame(height: 4)

                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [SiroccoPalette.gold, SiroccoPalette.goldBright],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: max(knobOffset + knobDiameter * 0.5, 4), height: 4)

                    Circle()
                        .fill(SiroccoPalette.bgChrome)
                        .overlay(
                            Circle()
                                .stroke(SiroccoPalette.checkboxCream, lineWidth: 3)
                        )
                        .frame(width: knobDiameter, height: knobDiameter)
                        .scaleEffect(isDragging ? 1.12 : 1.0)
                        .shadow(color: SiroccoPalette.gold.opacity(isDragging ? 0.35 : 0.12), radius: 4, x: 0, y: 1)
                        .offset(x: knobOffset)
                }
                .frame(height: 28)
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 0)
                        .onChanged { drag in
                            isDragging = true
                            let clampedX = min(max(drag.location.x - knobDiameter * 0.5, 0), usableWidth)
                            let ratio = clampedX / usableWidth
                            let raw = range.lowerBound + ratio * span
                            let snapped: Double
                            if step > 0 {
                                snapped = (raw / step).rounded() * step
                            } else {
                                snapped = raw
                            }
                            let next = min(max(snapped, range.lowerBound), range.upperBound)
                            if next != value {
                                value = next
                                SiroccoHaptics.light()
                            }
                        }
                        .onEnded { _ in
                            isDragging = false
                        }
                )
            }
            .frame(height: 28)
        }
    }
}

public struct SiroccoCheckboxRow: View {
    public let title: String
    @Binding public var isChecked: Bool

    public init(title: String, isChecked: Binding<Bool>) {
        self.title = title
        self._isChecked = isChecked
    }

    public var body: some View {
        Button {
            SiroccoHaptics.light()
            withAnimation(.easeOut(duration: 0.16)) {
                isChecked.toggle()
            }
        } label: {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(isChecked ? SiroccoPalette.checkboxCream : SiroccoPalette.bgInput)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .stroke(
                                    isChecked ? SiroccoPalette.checkboxCream : SiroccoPalette.borderInput,
                                    lineWidth: 1.2
                                )
                        )
                        .frame(width: 20, height: 20)

                    if isChecked {
                        Image(systemName: "checkmark")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(SiroccoPalette.textOnGold)
                    }
                }

                Text(title)
                    .font(.system(size: 13))
                    .foregroundStyle(isChecked ? SiroccoPalette.textPrimary : SiroccoPalette.textSecondary)

                Spacer()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Button Styles

public struct SiroccoPrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        configuration.label
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(SiroccoPalette.textOnGold)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(
                LinearGradient(
                    colors: configuration.isPressed
                        ? [SiroccoPalette.gold, SiroccoPalette.gold]
                        : [SiroccoPalette.goldBright, SiroccoPalette.gold],
                    startPoint: .top,
                    endPoint: .bottom
                )
            )
            .clipShape(shape)
            .shadow(
                color: SiroccoPalette.gold.opacity(isEnabled ? (configuration.isPressed ? 0.12 : 0.24) : 0),
                radius: 10,
                x: 0,
                y: 4
            )
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.45)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

public struct SiroccoSecondaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled
    public var isSelected: Bool

    public init(isSelected: Bool = false) {
        self.isSelected = isSelected
    }

    public func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        configuration.label
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(isSelected ? SiroccoPalette.gold : SiroccoPalette.textPrimary)
            .padding(.horizontal, 14)
            .padding(.vertical, 11)
            .background(
                configuration.isPressed
                    ? SiroccoPalette.borderSubtle
                    : (isSelected ? SiroccoPalette.gold.opacity(0.12) : SiroccoPalette.bgInput)
            )
            .overlay(
                shape.stroke(
                    isSelected ? SiroccoPalette.gold.opacity(0.65) : SiroccoPalette.borderInput,
                    lineWidth: 1
                )
            )
            .clipShape(shape)
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.45)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

public struct SiroccoDangerButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundStyle(SiroccoPalette.danger)
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(SiroccoPalette.danger.opacity(configuration.isPressed ? 0.20 : 0.11))
            .overlay(
                shape.stroke(SiroccoPalette.danger.opacity(0.45), lineWidth: 1)
            )
            .clipShape(shape)
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.45)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

// MARK: - Status Pill, Progress & Toast

public struct SiroccoStatusPill: View {
    public let title: String
    public let color: Color
    public let isPulsing: Bool

    @State private var pulse = false

    public init(title: String, color: Color, isPulsing: Bool = false) {
        self.title = title
        self.color = color
        self.isPulsing = isPulsing
    }

    public var body: some View {
        HStack(spacing: 6) {
            ZStack {
                if isPulsing {
                    Circle()
                        .fill(color.opacity(0.35))
                        .frame(width: 14, height: 14)
                        .scaleEffect(pulse ? 1.45 : 0.85)
                        .opacity(pulse ? 0.0 : 0.8)
                        .onAppear {
                            withAnimation(.easeOut(duration: 1.5).repeatForever(autoreverses: false)) {
                                pulse = true
                            }
                        }
                }
                Circle()
                    .fill(color)
                    .frame(width: 7, height: 7)
            }

            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(SiroccoPalette.textPrimary)
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(SiroccoPalette.bgInput)
        .overlay(
            Capsule(style: .continuous)
                .stroke(color.opacity(0.4), lineWidth: 1)
        )
        .clipShape(Capsule(style: .continuous))
    }
}

public struct SiroccoProgressBanner: View {
    public let fraction: Double
    public let detail: String?

    public init(fraction: Double, detail: String?) {
        self.fraction = min(max(fraction, 0), 1)
        self.detail = detail
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text(detail ?? "Передача данных…")
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
                    .foregroundStyle(SiroccoPalette.textPrimary)
                    .lineLimit(1)
                Spacer()
                Text("\(Int((fraction * 100).rounded()))%")
                    .font(.system(size: 12, weight: .bold).monospacedDigit())
                    .foregroundStyle(SiroccoPalette.gold)
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(SiroccoPalette.borderSubtle)
                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [SiroccoPalette.gold, SiroccoPalette.goldBright],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: max(geo.size.width * fraction, 6))
                        .animation(.easeOut(duration: 0.18), value: fraction)
                }
            }
            .frame(height: 6)
        }
        .padding(12)
        .background(SiroccoPalette.bgInput)
        .overlay(shape.stroke(SiroccoPalette.gold.opacity(0.4), lineWidth: 1))
        .clipShape(shape)
    }
}

public struct SiroccoToastView: View {
    public let ok: Bool
    public let text: String
    public let onDismiss: () -> Void

    public init(ok: Bool, text: String, onDismiss: @escaping () -> Void) {
        self.ok = ok
        self.text = text
        self.onDismiss = onDismiss
    }

    public var body: some View {
        let accent = ok ? SiroccoPalette.success : SiroccoPalette.danger
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        HStack(spacing: 10) {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(accent)

            Text(text)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(SiroccoPalette.textPrimary)
                .lineLimit(2)
                .frame(maxWidth: .infinity, alignment: .leading)

            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(SiroccoPalette.textSecondary)
                    .padding(6)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(SiroccoPalette.bgChrome.opacity(0.96))
        .overlay(shape.stroke(accent.opacity(0.45), lineWidth: 1))
        .clipShape(shape)
        .shadow(color: .black.opacity(0.4), radius: 12, x: 0, y: 6)
    }
}

// MARK: - Floating Navigation Dock

public enum SiroccoTabItem: String, CaseIterable, Identifiable {
    case send
    case inbox
    case devices

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .send: return "Отправить"
        case .inbox: return "Входящие"
        case .devices: return "Устройства"
        }
    }

    public var subtitle: String {
        switch self {
        case .send: return "Файлы, фото, видео и текст на ПК"
        case .inbox: return "Полученные файлы и сообщения"
        case .devices: return "QR-подключение и настройки"
        }
    }

    public var symbol: String {
        switch self {
        case .send: return "paperplane.fill"
        case .inbox: return "tray.and.arrow.down.fill"
        case .devices: return "qrcode"
        }
    }
}

public struct SiroccoFloatingTabBar: View {
    @Binding public var selection: SiroccoTabItem
    public var isListenerActive: Bool
    public var inboxCount: Int
    public var nearbyPeersCount: Int

    @Namespace private var highlightNamespace

    public init(
        selection: Binding<SiroccoTabItem>,
        isListenerActive: Bool,
        inboxCount: Int = 0,
        nearbyPeersCount: Int = 0
    ) {
        self._selection = selection
        self.isListenerActive = isListenerActive
        self.inboxCount = inboxCount
        self.nearbyPeersCount = nearbyPeersCount
    }

    public var body: some View {
        let barShape = RoundedRectangle(cornerRadius: 22, style: .continuous)
        HStack(spacing: 6) {
            ForEach(SiroccoTabItem.allCases) { tab in
                let isSelected = selection == tab
                Button {
                    SiroccoHaptics.light()
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.8)) {
                        selection = tab
                    }
                } label: {
                    VStack(spacing: 4) {
                        ZStack(alignment: .topTrailing) {
                            ZStack {
                                if isSelected {
                                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                                        .fill(SiroccoPalette.gold)
                                        .matchedGeometryEffect(id: "ActiveTabHighlight", in: highlightNamespace)
                                        .shadow(color: SiroccoPalette.gold.opacity(0.32), radius: 8, x: 0, y: 3)
                                }
                                Image(systemName: tab.symbol)
                                    .font(.system(size: 16, weight: .semibold))
                                    .foregroundStyle(isSelected ? SiroccoPalette.textOnGold : SiroccoPalette.textSecondary)
                            }
                            .frame(width: 48, height: 32)

                            if tab == .inbox && inboxCount > 0 {
                                Text("\(min(inboxCount, 99))")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(SiroccoPalette.textOnGold)
                                    .padding(.horizontal, 4)
                                    .frame(minWidth: 15, height: 15)
                                    .background(SiroccoPalette.goldBright)
                                    .clipShape(Capsule())
                                    .overlay(Capsule().stroke(SiroccoPalette.bgChrome, lineWidth: 1.5))
                                    .offset(x: 4, y: -3)
                            } else if tab == .inbox && isListenerActive {
                                Circle()
                                    .fill(SiroccoPalette.success)
                                    .overlay(Circle().stroke(SiroccoPalette.bgChrome, lineWidth: 1.5))
                                    .frame(width: 9, height: 9)
                                    .offset(x: 2, y: -2)
                            } else if tab == .devices && nearbyPeersCount > 0 {
                                Text("\(min(nearbyPeersCount, 9))")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(SiroccoPalette.textOnGold)
                                    .frame(width: 15, height: 15)
                                    .background(SiroccoPalette.goldBright)
                                    .clipShape(Circle())
                                    .overlay(Circle().stroke(SiroccoPalette.bgChrome, lineWidth: 1.5))
                                    .offset(x: 4, y: -3)
                            }
                        }

                        Text(tab.title)
                            .font(.system(size: 10.5, weight: isSelected ? .semibold : .medium))
                            .foregroundStyle(isSelected ? SiroccoPalette.gold : SiroccoPalette.textSecondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(SiroccoPalette.bgChrome.opacity(0.96))
        .overlay(barShape.stroke(SiroccoPalette.borderSubtle, lineWidth: 1))
        .clipShape(barShape)
        .shadow(color: .black.opacity(0.45), radius: 18, x: 0, y: 8)
        .padding(.horizontal, 16)
        .padding(.bottom, 6)
    }
}
