import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

public struct ContentView: View {
    @EnvironmentObject private var state: AppState
    @State private var selectedTab: SiroccoTabItem = .transfer

    public init() {}

    public var body: some View {
        ZStack {
            SiroccoBackground()

            VStack(spacing: 0) {
                SiroccoTopHeader(selectedTab: $selectedTab)

                ZStack(alignment: .top) {
                    activeScreen
                        .frame(maxWidth: .infinity, maxHeight: .infinity)

                    if let banner = state.statusBanner {
                        SiroccoToastView(
                            ok: banner.ok,
                            text: banner.text,
                            onDismiss: {
                                withAnimation(.easeOut(duration: 0.2)) {
                                    state.dismissBanner()
                                }
                            }
                        )
                        .padding(.horizontal, 16)
                        .padding(.top, 10)
                        .transition(.move(edge: .top).combined(with: .opacity))
                        .zIndex(10)
                    }
                }
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            SiroccoFloatingTabBar(
                selection: $selectedTab,
                isListenerActive: state.isListenerActive,
                nearbyPeersCount: state.bonjourBrowser.peers.count
            )
        }
        .animation(.spring(response: 0.28, dampingFraction: 0.85), value: state.statusBanner?.text)
        .onChange(of: state.statusBanner?.text) { _, newValue in
            guard newValue != nil, let banner = state.statusBanner else { return }
            if banner.ok {
                SiroccoHaptics.success()
            } else {
                SiroccoHaptics.error()
            }
        }
        .preferredColorScheme(.dark)
    }

    @ViewBuilder
    private var activeScreen: some View {
        switch selectedTab {
        case .transfer:
            TransferScreen()
        case .receive:
            ReceiveScreen()
        case .devices:
            DevicesScreen(onUseDevice: {
                withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                    selectedTab = .transfer
                }
            })
        case .security:
            SecurityScreen()
        }
    }
}

// MARK: - Top Header

private struct SiroccoTopHeader: View {
    @EnvironmentObject private var state: AppState
    @Binding var selectedTab: SiroccoTabItem

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                SiroccoLogoMark(size: 34)

                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 0) {
                        Text("lan")
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(SiroccoPalette.textPrimary)
                        Text("bridge")
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(SiroccoPalette.gold)
                    }

                    Text(selectedTab.subtitle)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(SiroccoPalette.textSecondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                statusBadgeButton
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .background(SiroccoPalette.bgChrome.opacity(0.92))

            Rectangle()
                .fill(SiroccoPalette.borderSubtle)
                .frame(height: 1)
        }
    }

    @ViewBuilder
    private var statusBadgeButton: some View {
        if state.isListenerActive {
            Button {
                SiroccoHaptics.light()
                withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                    selectedTab = .receive
                }
            } label: {
                SiroccoStatusPill(
                    title: "Порт \(state.listenerPort)",
                    color: SiroccoPalette.success,
                    isPulsing: true
                )
            }
            .buttonStyle(.plain)
        } else if !state.bonjourBrowser.peers.isEmpty {
            Button {
                SiroccoHaptics.light()
                withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                    selectedTab = .devices
                }
            } label: {
                SiroccoStatusPill(
                    title: "\(state.bonjourBrowser.peers.count) в Wi-Fi",
                    color: SiroccoPalette.gold,
                    isPulsing: true
                )
            }
            .buttonStyle(.plain)
        } else {
            SiroccoStatusPill(
                title: "E2EE v1",
                color: SiroccoPalette.textSecondary,
                isPulsing: false
            )
        }
    }
}

// MARK: - Transfer Tab

private struct TransferScreen: View {
    @EnvironmentObject private var state: AppState
    @State private var textDraft = ""
    @State private var showFileImporter = false
    @State private var selectedPhotoItem: PhotosPickerItem?

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                targetCard
                filesCard
                textCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.item],
            allowsMultipleSelection: false
        ) { result in
            handleFileImport(result)
        }
        .onChange(of: selectedPhotoItem) { _, item in
            handlePhotoSelection(item)
        }
    }

    private var targetCard: some View {
        SiroccoCard(
            title: "Подключение к ПК",
            subtitle: "Выберите узел Bonjour (_drop._tcp) или введите IP:порт"
        ) {
            if !state.bonjourBrowser.peers.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(state.bonjourBrowser.peers) { peer in
                            bonjourPeerChip(peer)
                        }
                    }
                }
            } else {
                HStack(spacing: 8) {
                    Circle()
                        .fill(SiroccoPalette.gold.opacity(0.8))
                        .frame(width: 7, height: 7)
                    Text("Поиск ПК в Wi-Fi (_drop._tcp)…")
                        .font(.system(size: 12))
                        .foregroundStyle(SiroccoPalette.textSecondary)
                    Spacer()
                    Button {
                        SiroccoHaptics.light()
                        state.restartDiscovery()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)
                            .padding(6)
                            .background(SiroccoPalette.bgInput)
                            .clipShape(Circle())
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(SiroccoPalette.bgInput.opacity(0.7))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            HStack(spacing: 8) {
                SiroccoInputField(
                    placeholder: "IP-адрес ПК",
                    text: $state.targetHost,
                    keyboard: .numbersAndPunctuation
                )
                .onChange(of: state.targetHost) { _, _ in
                    state.selectedBonjourPeer = nil
                }

                SiroccoInputField(
                    placeholder: "Порт",
                    text: $state.targetPortText,
                    keyboard: .numberPad
                )
                .frame(width: 82)
            }

            HStack(spacing: 10) {
                Button {
                    SiroccoHaptics.light()
                    state.sendPing()
                } label: {
                    Label("Ping", systemImage: "wave.3.right")
                }
                .buttonStyle(SiroccoSecondaryButtonStyle())
                .disabled(state.isBusy)

                if let rtt = state.lastPingRTT {
                    HStack(spacing: 4) {
                        Image(systemName: "bolt.fill")
                            .font(.system(size: 10))
                        Text(rtt)
                            .font(.system(size: 12, weight: .semibold).monospacedDigit())
                    }
                    .foregroundStyle(SiroccoPalette.gold)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(SiroccoPalette.gold.opacity(0.12))
                    .overlay(Capsule().stroke(SiroccoPalette.gold.opacity(0.35), lineWidth: 1))
                    .clipShape(Capsule())
                }

                Spacer()

                Text("Доверено: \(state.trustedDevices.count)")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(SiroccoPalette.textSecondary)
            }
        }
    }

    private func bonjourPeerChip(_ peer: DiscoveredBonjourPeer) -> some View {
        let isSelected = state.selectedBonjourPeer?.id == peer.id
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        return Button {
            SiroccoHaptics.light()
            state.selectBonjourPeer(peer)
        } label: {
            HStack(spacing: 8) {
                Circle()
                    .fill(isSelected ? SiroccoPalette.textOnGold : SiroccoPalette.success)
                    .frame(width: 7, height: 7)

                VStack(alignment: .leading, spacing: 1) {
                    Text(peer.name)
                        .font(.system(size: 13, weight: .semibold))
                        .lineLimit(1)
                    Text(peer.fingerprint)
                        .font(.system(size: 10).monospaced())
                        .opacity(0.8)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(isSelected ? SiroccoPalette.gold : SiroccoPalette.bgInput)
            .foregroundStyle(isSelected ? SiroccoPalette.textOnGold : SiroccoPalette.textPrimary)
            .overlay(
                shape.stroke(
                    isSelected ? SiroccoPalette.goldBright : SiroccoPalette.borderInput,
                    lineWidth: 1
                )
            )
            .clipShape(shape)
        }
        .buttonStyle(.plain)
    }

    private var filesCard: some View {
        SiroccoCard(
            title: "Файлы и медиа",
            subtitle: "Чанки с проверкой SHA-256 и докачкой"
        ) {
            if let frac = state.progressFraction {
                SiroccoProgressBanner(fraction: frac, detail: state.progressDetail)
            }

            HStack(spacing: 10) {
                Button {
                    SiroccoHaptics.light()
                    showFileImporter = true
                } label: {
                    let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
                    VStack(spacing: 8) {
                        ZStack {
                            Circle()
                                .fill(SiroccoPalette.textOnGold.opacity(0.14))
                                .frame(width: 40, height: 40)
                            Image(systemName: "doc.badge.arrow.up.fill")
                                .font(.system(size: 18, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textOnGold)
                        }
                        VStack(spacing: 2) {
                            Text("Выбрать файл")
                                .font(.system(size: 14, weight: .bold))
                                .foregroundStyle(SiroccoPalette.textOnGold)
                            Text("Файлы iOS")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(SiroccoPalette.textOnGold.opacity(0.72))
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .frame(height: 104)
                    .background(
                        LinearGradient(
                            colors: [SiroccoPalette.goldBright, SiroccoPalette.gold],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .clipShape(shape)
                    .shadow(color: SiroccoPalette.gold.opacity(0.22), radius: 10, x: 0, y: 4)
                }
                .buttonStyle(.plain)
                .disabled(state.isBusy)
                .opacity(state.isBusy ? 0.5 : 1)

                PhotosPicker(selection: $selectedPhotoItem, matching: .any(of: [.images, .videos])) {
                    let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
                    VStack(spacing: 8) {
                        ZStack {
                            Circle()
                                .fill(SiroccoPalette.gold.opacity(0.14))
                                .frame(width: 40, height: 40)
                            Image(systemName: "photo.on.rectangle.angled")
                                .font(.system(size: 18, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.gold)
                        }
                        VStack(spacing: 2) {
                            Text("Фото / Видео")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textPrimary)
                            Text("Медиатека")
                                .font(.system(size: 11))
                                .foregroundStyle(SiroccoPalette.textSecondary)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .frame(height: 104)
                    .background(SiroccoPalette.bgInput)
                    .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
                    .clipShape(shape)
                }
                .buttonStyle(.plain)
                .disabled(state.isBusy)
                .opacity(state.isBusy ? 0.5 : 1)
            }

            SiroccoSlider(
                title: "Размер чанка",
                value: $state.chunkSizeKB,
                range: 64...1024,
                step: 64,
                valueFormatter: { "\(Int($0)) КБ" }
            )

            SiroccoCheckboxRow(
                title: "Не выключать экран при передаче",
                isChecked: $state.keepScreenAwake
            )
        }
    }

    private var textCard: some View {
        SiroccoCard(
            title: "Текст и буфер",
            subtitle: "Отправка заметки или содержимого буфера обмена"
        ) {
            let editorShape = RoundedRectangle(cornerRadius: 12, style: .continuous)
            ZStack(alignment: .topLeading) {
                TextEditor(text: $textDraft)
                    .scrollContentBackground(.hidden)
                    .font(.system(size: 14))
                    .foregroundStyle(SiroccoPalette.textPrimary)
                    .frame(minHeight: 88, maxHeight: 150)
                    .padding(10)

                if textDraft.isEmpty {
                    Text("Введите текст, ссылку или заметку…")
                        .font(.system(size: 14))
                        .foregroundStyle(SiroccoPalette.textSecondary.opacity(0.75))
                        .padding(.horizontal, 15)
                        .padding(.vertical, 18)
                        .allowsHitTesting(false)
                }
            }
            .background(SiroccoPalette.bgInput)
            .overlay(editorShape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
            .clipShape(editorShape)

            HStack(spacing: 8) {
                Button {
                    SiroccoHaptics.light()
                    if let clip = UIPasteboard.general.string, !clip.isEmpty {
                        textDraft = clip
                    } else {
                        state.showBanner(ok: false, text: "Буфер обмена пуст")
                    }
                } label: {
                    Label("Вставить", systemImage: "doc.on.clipboard")
                }
                .buttonStyle(SiroccoSecondaryButtonStyle())

                Button {
                    SiroccoHaptics.light()
                    if let clip = UIPasteboard.general.string,
                       !clip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        state.sendText(clip) {}
                    } else {
                        state.showBanner(ok: false, text: "Буфер обмена пуст")
                    }
                } label: {
                    Label("Буфер", systemImage: "bolt.horizontal.fill")
                }
                .buttonStyle(SiroccoSecondaryButtonStyle())
                .disabled(state.isBusy)

                Spacer()

                Button {
                    SiroccoHaptics.light()
                    state.sendText(textDraft) {
                        if state.clearTextAfterSend {
                            textDraft = ""
                        }
                    }
                } label: {
                    Label("Отправить", systemImage: "paperplane.fill")
                }
                .buttonStyle(SiroccoPrimaryButtonStyle())
                .disabled(state.isBusy)
            }

            SiroccoCheckboxRow(
                title: "Очищать поле после отправки",
                isChecked: $state.clearTextAfterSend
            )
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        if case .success(let urls) = result, let url = urls.first {
            guard url.startAccessingSecurityScopedResource() else { return }
            let tempCopy = FileManager.default.temporaryDirectory
                .appendingPathComponent(url.lastPathComponent)
            try? FileManager.default.removeItem(at: tempCopy)
            do {
                try FileManager.default.copyItem(at: url, to: tempCopy)
                url.stopAccessingSecurityScopedResource()
                state.sendFile(url: tempCopy, deleteTempAfter: true)
            } catch {
                url.stopAccessingSecurityScopedResource()
                state.showBanner(ok: false, text: error.localizedDescription)
            }
        }
    }

    private func handlePhotoSelection(_ item: PhotosPickerItem?) {
        guard let item else { return }
        Task {
            if let data = try? await item.loadTransferable(type: Data.self) {
                let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "bin"
                let name = "iphone_media_\(Int(Date().timeIntervalSince1970)).\(ext)"
                let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent(name)
                try? data.write(to: tempURL)
                await MainActor.run {
                    state.sendFile(url: tempURL, deleteTempAfter: true)
                    selectedPhotoItem = nil
                }
            } else {
                await MainActor.run {
                    selectedPhotoItem = nil
                }
            }
        }
    }
}

// MARK: - Receive Tab

private struct ReceiveScreen: View {
    @EnvironmentObject private var state: AppState
    @State private var radarPulse = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                listenerCard
                incomingTextsCard
                receivedFilesCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
    }

    private var listenerCard: some View {
        SiroccoCard(
            title: "Сервер приёма",
            subtitle: "Публикация в Wi-Fi через Bonjour (_drop._tcp)",
            isHighlighted: state.isListenerActive,
            accessory: {
                SiroccoToggle(
                    isOn: Binding(
                        get: { state.isListenerActive },
                        set: { newValue in
                            if newValue {
                                state.startListener()
                            } else {
                                state.stopListener()
                            }
                        }
                    )
                )
            }
        ) {
            let statusShape = RoundedRectangle(cornerRadius: 12, style: .continuous)
            HStack(spacing: 14) {
                ZStack {
                    if state.isListenerActive {
                        Circle()
                            .stroke(SiroccoPalette.success.opacity(0.35), lineWidth: 1.5)
                            .frame(width: 48, height: 48)
                            .scaleEffect(radarPulse ? 1.35 : 0.9)
                            .opacity(radarPulse ? 0.0 : 0.9)
                            .onAppear {
                                withAnimation(.easeOut(duration: 1.8).repeatForever(autoreverses: false)) {
                                    radarPulse = true
                                }
                            }
                    }

                    Circle()
                        .fill(
                            state.isListenerActive
                                ? SiroccoPalette.success.opacity(0.14)
                                : SiroccoPalette.bgInput
                        )
                        .frame(width: 44, height: 44)

                    Image(systemName: "antenna.radiowaves.left.and.right")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(
                            state.isListenerActive ? SiroccoPalette.success : SiroccoPalette.textSecondary
                        )
                }
                .onChange(of: state.isListenerActive) { _, active in
                    radarPulse = false
                    if active {
                        withAnimation(.easeOut(duration: 1.8).repeatForever(autoreverses: false)) {
                            radarPulse = true
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(
                        state.isListenerActive
                            ? "Ожидание подключений"
                            : "Сервер остановлен"
                    )
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(SiroccoPalette.textPrimary)

                    Text(
                        state.isListenerActive
                            ? "TCP :\(state.listenerPort) • виден на ПК в сети Wi-Fi"
                            : "Включите тумблер для приёма файлов и текста с ПК"
                    )
                    .font(.system(size: 12))
                    .foregroundStyle(SiroccoPalette.textSecondary)
                }

                Spacer()
            }
            .padding(12)
            .background(SiroccoPalette.bgInput.opacity(0.75))
            .overlay(
                statusShape.stroke(
                    state.isListenerActive ? SiroccoPalette.success.opacity(0.32) : SiroccoPalette.borderInput,
                    lineWidth: 1
                )
            )
            .clipShape(statusShape)

            if let frac = state.progressFraction {
                SiroccoProgressBanner(fraction: frac, detail: state.progressDetail)
            }
        }
    }

    private var incomingTextsCard: some View {
        SiroccoCard(
            title: "Входящий текст",
            subtitle: "Сообщения с ПК"
        ) {
            if state.receivedTexts.isEmpty {
                emptyPlaceholder(
                    icon: "text.bubble",
                    text: "Входящих сообщений пока нет"
                )
            } else {
                VStack(spacing: 10) {
                    ForEach(state.receivedTexts) { item in
                        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("\(item.time) • \(item.peerFingerprint)")
                                    .font(.system(size: 11, weight: .medium).monospaced())
                                    .foregroundStyle(SiroccoPalette.textSecondary)
                                Spacer()
                                Button {
                                    SiroccoHaptics.light()
                                    UIPasteboard.general.string = item.text
                                    state.showBanner(ok: true, text: "Скопировано в буфер")
                                } label: {
                                    Label("Копировать", systemImage: "doc.on.doc")
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundStyle(SiroccoPalette.gold)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(SiroccoPalette.gold.opacity(0.12))
                                        .clipShape(Capsule())
                                }
                                .buttonStyle(.plain)
                            }

                            Text(item.text)
                                .font(.system(size: 14))
                                .foregroundStyle(SiroccoPalette.textPrimary)
                                .textSelection(.enabled)
                        }
                        .padding(12)
                        .background(SiroccoPalette.bgInput)
                        .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
                        .clipShape(shape)
                    }
                }
            }
        }
    }

    private var receivedFilesCard: some View {
        SiroccoCard(
            title: "Принятые файлы",
            subtitle: "Сохраняются в «Файлы → LAN Bridge»"
        ) {
            if state.receivedFiles.isEmpty {
                emptyPlaceholder(
                    icon: "tray.and.arrow.down",
                    text: "Принятых файлов пока нет"
                )
            } else {
                VStack(spacing: 10) {
                    ForEach(state.receivedFiles) { file in
                        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                        HStack(spacing: 12) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .fill(SiroccoPalette.gold.opacity(0.12))
                                    .frame(width: 40, height: 40)
                                Image(systemName: iconForFilename(file.name))
                                    .font(.system(size: 17, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.gold)
                            }

                            VStack(alignment: .leading, spacing: 3) {
                                Text(file.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.textPrimary)
                                    .lineLimit(1)

                                HStack(spacing: 6) {
                                    Text("\(file.time) • \(AppState.formatBytes(file.size))")
                                        .font(.system(size: 11))
                                        .foregroundStyle(SiroccoPalette.textSecondary)

                                    HStack(spacing: 3) {
                                        Image(systemName: "checkmark.shield.fill")
                                            .font(.system(size: 9))
                                        Text(file.sha256Short)
                                            .font(.system(size: 10).monospaced())
                                    }
                                    .foregroundStyle(SiroccoPalette.success)
                                }
                            }

                            Spacer(minLength: 4)

                            ShareLink(item: file.url) {
                                Image(systemName: "square.and.arrow.up")
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.gold)
                                    .frame(width: 34, height: 34)
                                    .background(SiroccoPalette.bgCardTop)
                                    .overlay(Circle().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                                    .clipShape(Circle())
                            }
                        }
                        .padding(11)
                        .background(SiroccoPalette.bgInput)
                        .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
                        .clipShape(shape)
                    }
                }
            }
        }
    }

    private func iconForFilename(_ name: String) -> String {
        let ext = (name as NSString).pathExtension.lowercased()
        switch ext {
        case "jpg", "jpeg", "png", "heic", "webp", "gif":
            return "photo.fill"
        case "mp4", "mov", "mkv", "avi":
            return "film.fill"
        case "mp3", "wav", "m4a", "flac":
            return "music.note"
        case "zip", "rar", "7z", "tar", "gz":
            return "archivebox.fill"
        case "pdf", "txt", "md", "json":
            return "doc.text.fill"
        default:
            return "doc.fill"
        }
    }
}

// MARK: - Devices Tab

private struct DevicesScreen: View {
    @EnvironmentObject private var state: AppState
    let onUseDevice: () -> Void

    @State private var showScanner = false
    @State private var showManualForm = false
    @State private var manualName = ""
    @State private var manualInput = ""
    @State private var deviceToDelete: TrustedDevice?

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                cameraPairingCard
                bonjourRadarCard
                trustedDevicesCard
                manualPairingCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .fullScreenCover(isPresented: $showScanner) {
            QRScannerView { scanned in
                state.addPairedInput(scanned)
            }
        }
        .alert(
            "Удалить устройство?",
            isPresented: Binding(
                get: { deviceToDelete != nil },
                set: { if !$0 { deviceToDelete = nil } }
            ),
            presenting: deviceToDelete
        ) { dev in
            Button("Удалить", role: .destructive) {
                if let idx = state.trustedDevices.firstIndex(where: { $0.id == dev.id }) {
                    state.removeTrustedDevice(at: IndexSet(integer: idx))
                }
                deviceToDelete = nil
            }
            Button("Отмена", role: .cancel) {
                deviceToDelete = nil
            }
        } message: { dev in
            Text("Ключ устройства «\(dev.name)» (\(dev.fingerprintHex)) будет удалён из Keychain.")
        }
    }

    private var cameraPairingCard: some View {
        SiroccoCard(
            title: "Сопряжение с ПК камерой",
            subtitle: "Быстрый обмен ключом Ed25519 по QR-коду",
            isHighlighted: true
        ) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(SiroccoPalette.gold.opacity(0.14))
                        .frame(width: 46, height: 46)
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.gold)
                }

                Text("Откройте QR-код в LAN Bridge на Windows — IP, порт и публичный ключ добавятся автоматически.")
                    .font(.system(size: 12))
                    .foregroundStyle(SiroccoPalette.textSecondary)
            }

            Button {
                SiroccoHaptics.light()
                showScanner = true
            } label: {
                Label("Сканировать QR-код ПК", systemImage: "camera.fill")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(SiroccoPrimaryButtonStyle())
        }
    }

    private var bonjourRadarCard: some View {
        SiroccoCard(
            title: "Найдены в Wi-Fi (_drop._tcp)",
            subtitle: "Автообнаружение Bonjour рядом",
            accessory: {
                Button {
                    SiroccoHaptics.light()
                    state.restartDiscovery()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.gold)
                        .frame(width: 30, height: 30)
                        .background(SiroccoPalette.bgInput)
                        .overlay(Circle().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
        ) {
            if state.bonjourBrowser.peers.isEmpty {
                emptyPlaceholder(
                    icon: "wifi",
                    text: "Устройства рядом не найдены. Убедитесь, что ПК и iPhone в одной сети Wi-Fi."
                )
            } else {
                VStack(spacing: 8) {
                    ForEach(state.bonjourBrowser.peers) { peer in
                        let isSelected = state.selectedBonjourPeer?.id == peer.id
                        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                        HStack(spacing: 12) {
                            Circle()
                                .fill(SiroccoPalette.success)
                                .frame(width: 8, height: 8)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(peer.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.textPrimary)
                                Text("fp: \(peer.fingerprint)")
                                    .font(.system(size: 11).monospaced())
                                    .foregroundStyle(SiroccoPalette.textSecondary)
                            }

                            Spacer()

                            Button(isSelected ? "Выбран" : "Выбрать") {
                                SiroccoHaptics.light()
                                state.selectBonjourPeer(peer)
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle(isSelected: isSelected))
                        }
                        .padding(11)
                        .background(SiroccoPalette.bgInput)
                        .overlay(
                            shape.stroke(
                                isSelected ? SiroccoPalette.gold.opacity(0.6) : SiroccoPalette.borderInput,
                                lineWidth: 1
                            )
                        )
                        .clipShape(shape)
                    }
                }
            }
        }
    }

    private var trustedDevicesCard: some View {
        SiroccoCard(
            title: "Доверенные устройства",
            subtitle: "Ключи хранятся в iOS Keychain"
        ) {
            if state.trustedDevices.isEmpty {
                emptyPlaceholder(
                    icon: "laptopcomputer.and.iphone",
                    text: "Пока нет сопряжённых ПК"
                )
            } else {
                VStack(spacing: 8) {
                    ForEach(state.trustedDevices) { dev in
                        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
                        HStack(spacing: 12) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(SiroccoPalette.bgCardTop)
                                    .frame(width: 36, height: 36)
                                Image(systemName: "desktopcomputer")
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.gold)
                            }

                            VStack(alignment: .leading, spacing: 3) {
                                Text(dev.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.textPrimary)

                                HStack(spacing: 6) {
                                    if let h = dev.lastHost, !h.isEmpty {
                                        Text("\(h):\(dev.lastPort ?? 7878)")
                                            .font(.system(size: 10, weight: .medium).monospaced())
                                            .foregroundStyle(SiroccoPalette.gold)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(SiroccoPalette.gold.opacity(0.12))
                                            .clipShape(Capsule())
                                    }
                                    Text("fp: \(dev.fingerprintHex)")
                                        .font(.system(size: 11).monospaced())
                                        .foregroundStyle(SiroccoPalette.textSecondary)
                                        .lineLimit(1)
                                }
                            }

                            Spacer(minLength: 4)

                            Button("Выбрать") {
                                SiroccoHaptics.light()
                                state.selectTrustedDevice(dev)
                                onUseDevice()
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle())

                            Button {
                                SiroccoHaptics.light()
                                deviceToDelete = dev
                            } label: {
                                Image(systemName: "trash")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(SiroccoPalette.danger)
                                    .frame(width: 34, height: 34)
                                    .background(SiroccoPalette.danger.opacity(0.10))
                                    .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(11)
                        .background(SiroccoPalette.bgInput)
                        .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
                        .clipShape(shape)
                    }
                }
            }
        }
    }

    private var manualPairingCard: some View {
        SiroccoCard(
            title: "Добавить вручную",
            subtitle: "URI lanbridge://pair?... или 64-символьный hex",
            accessory: {
                Button {
                    SiroccoHaptics.light()
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.82)) {
                        showManualForm.toggle()
                    }
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(SiroccoPalette.gold)
                        .rotationEffect(.degrees(showManualForm ? 180 : 0))
                        .frame(width: 30, height: 30)
                        .background(SiroccoPalette.bgInput)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
        ) {
            if showManualForm {
                VStack(spacing: 10) {
                    SiroccoInputField(
                        placeholder: "Имя устройства (необязательно)",
                        text: $manualName
                    )

                    SiroccoInputField(
                        placeholder: "URI или hex публичного ключа",
                        text: $manualInput,
                        disableAutocapitalization: true
                    )

                    HStack(spacing: 8) {
                        Button {
                            SiroccoHaptics.light()
                            if let clip = UIPasteboard.general.string {
                                manualInput = clip
                            }
                        } label: {
                            Label("Вставить", systemImage: "doc.on.clipboard")
                        }
                        .buttonStyle(SiroccoSecondaryButtonStyle())

                        Spacer()

                        Button {
                            SiroccoHaptics.light()
                            state.addPairedInput(manualInput, customName: manualName)
                            manualName = ""
                            manualInput = ""
                        } label: {
                            Label("Добавить", systemImage: "plus")
                        }
                        .buttonStyle(SiroccoPrimaryButtonStyle())
                    }
                }
            } else {
                Button {
                    SiroccoHaptics.light()
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.82)) {
                        showManualForm = true
                    }
                } label: {
                    HStack {
                        Text("Раскрыть форму ручного ввода")
                            .font(.system(size: 13))
                            .foregroundStyle(SiroccoPalette.textSecondary)
                        Spacer()
                        Text("Открыть")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }
}

// MARK: - Security Tab

private struct SecurityScreen: View {
    @EnvironmentObject private var state: AppState
    @State private var confirmRegenerate = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                identityCard
                protocolSpecsCard
                logsCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
        .alert("Перевыпустить ключ?", isPresented: $confirmRegenerate) {
            Button("Перевыпустить", role: .destructive) {
                state.regenerateIdentity()
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Старый публичный ключ Ed25519 перестанет быть доверенным на ПК. Нужно будет заново отсканировать QR.")
        }
    }

    private var identityCard: some View {
        SiroccoCard(
            title: "Ключ этого iPhone",
            subtitle: "Ed25519 (CryptoKit + Keychain)"
        ) {
            VStack(spacing: 14) {
                QRCodeImageView(payload: state.localPairingURI)
                    .frame(maxWidth: 204)

                VStack(spacing: 6) {
                    Text(state.deviceName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.textPrimary)

                    Button {
                        SiroccoHaptics.light()
                        UIPasteboard.general.string = state.identity.fingerprintHex
                        state.showBanner(ok: true, text: "Отпечаток скопирован")
                    } label: {
                        HStack(spacing: 6) {
                            Text("fp: \(state.identity.fingerprintHex)")
                                .font(.system(size: 12, weight: .semibold).monospaced())
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 11))
                        }
                        .foregroundStyle(SiroccoPalette.gold)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(SiroccoPalette.gold.opacity(0.12))
                        .overlay(Capsule().stroke(SiroccoPalette.gold.opacity(0.35), lineWidth: 1))
                        .clipShape(Capsule())
                    }
                    .buttonStyle(.plain)
                }

                HStack(spacing: 10) {
                    Button {
                        SiroccoHaptics.light()
                        UIPasteboard.general.string = state.localPairingURI
                        state.showBanner(ok: true, text: "URI сопряжения скопирован")
                    } label: {
                        Label("URI", systemImage: "link")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(SiroccoSecondaryButtonStyle())

                    Button {
                        SiroccoHaptics.light()
                        UIPasteboard.general.string = state.identity.publicKeyBytes.hexString
                        state.showBanner(ok: true, text: "Hex-ключ скопирован")
                    } label: {
                        Label("Hex", systemImage: "number")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(SiroccoSecondaryButtonStyle())
                }

                Button {
                    SiroccoHaptics.light()
                    confirmRegenerate = true
                } label: {
                    Label("Перевыпустить ключ", systemImage: "arrow.triangle.2.circlepath")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(SiroccoDangerButtonStyle())
            }
            .frame(maxWidth: .infinity)
        }
    }

    private var protocolSpecsCard: some View {
        SiroccoCard(
            title: "Защита канала LBR1",
            subtitle: "Сквозное шифрование без промежуточных серверов"
        ) {
            LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                specBadge(icon: "key.fill", title: "Рукопожатие", value: "X25519 + Ed25519")
                specBadge(icon: "arrow.triangle.branch", title: "Вывод ключей", value: "HKDF-SHA256")
                specBadge(icon: "lock.fill", title: "Шифр кадров", value: "ChaCha20-Poly1305")
                specBadge(icon: "checkmark.seal.fill", title: "Целостность", value: "SHA-256 + Докачка")
            }
        }
    }

    private func specBadge(icon: String, title: String, value: String) -> some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(SiroccoPalette.gold)
                Text(title)
                    .font(.system(size: 11))
                    .foregroundStyle(SiroccoPalette.textSecondary)
            }
            Text(value)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(SiroccoPalette.textPrimary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(SiroccoPalette.bgInput)
        .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
        .clipShape(shape)
    }

    private var logsCard: some View {
        SiroccoCard(
            title: "Журнал событий",
            subtitle: "Последние 30 записей",
            accessory: {
                HStack(spacing: 6) {
                    Button {
                        SiroccoHaptics.light()
                        UIPasteboard.general.string = state.logs.joined(separator: "\n")
                        state.showBanner(ok: true, text: "Журнал скопирован")
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)
                            .frame(width: 28, height: 28)
                            .background(SiroccoPalette.bgInput)
                            .clipShape(Circle())
                    }
                    .buttonStyle(.plain)

                    Button {
                        SiroccoHaptics.light()
                        state.clearLogs()
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.textSecondary)
                            .frame(width: 28, height: 28)
                            .background(SiroccoPalette.bgInput)
                            .clipShape(Circle())
                    }
                    .buttonStyle(.plain)
                }
            }
        ) {
            let consoleShape = RoundedRectangle(cornerRadius: 12, style: .continuous)
            VStack(alignment: .leading, spacing: 5) {
                if state.logs.isEmpty {
                    Text("Записей пока нет")
                        .font(.system(size: 12).monospaced())
                        .foregroundStyle(SiroccoPalette.textSecondary)
                } else {
                    ForEach(Array(state.logs.suffix(30).reversed().enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(size: 11).monospaced())
                            .foregroundStyle(SiroccoPalette.textValue)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(SiroccoPalette.bgTerminal)
            .overlay(consoleShape.stroke(SiroccoPalette.borderSubtle, lineWidth: 1))
            .clipShape(consoleShape)
        }
    }
}

// MARK: - Shared Helpers

private struct SiroccoInputField: View {
    let placeholder: String
    @Binding var text: String
    var keyboard: UIKeyboardType = .default
    var disableAutocapitalization: Bool = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        TextField(
            "",
            text: $text,
            prompt: Text(placeholder).foregroundStyle(SiroccoPalette.textSecondary)
        )
        .font(.system(size: 14))
        .foregroundStyle(SiroccoPalette.textPrimary)
        .tint(SiroccoPalette.gold)
        .keyboardType(keyboard)
        .textInputAutocapitalization(disableAutocapitalization ? .never : .sentences)
        .autocorrectionDisabled(disableAutocapitalization)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(SiroccoPalette.bgInput)
        .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
        .clipShape(shape)
    }
}

private func emptyPlaceholder(icon: String, text: String) -> some View {
    HStack(spacing: 10) {
        Image(systemName: icon)
            .font(.system(size: 16))
            .foregroundStyle(SiroccoPalette.textSecondary)
        Text(text)
            .font(.system(size: 13))
            .foregroundStyle(SiroccoPalette.textSecondary)
        Spacer()
    }
    .padding(12)
    .background(SiroccoPalette.bgInput.opacity(0.55))
    .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
}
