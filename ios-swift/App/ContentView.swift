import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

public struct ContentView: View {
    @EnvironmentObject private var state: AppState
    @State private var selectedTab: SiroccoTabItem = .send
    @State private var showScanner = false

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
                chatCount: state.chatMessages.count,
                inboxCount: state.receivedFiles.count + state.receivedTexts.count,
                nearbyPeersCount: state.bonjourBrowser.peers.count
            )
        }
        .fullScreenCover(isPresented: $showScanner) {
            QRScannerView { scanned in
                state.pairFromQR(scanned)
            }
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
        case .send:
            SendScreen(
                onOpenScanner: { showScanner = true },
                onOpenChat: {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        selectedTab = .chat
                    }
                }
            )
        case .chat:
            ChatScreen()
        case .inbox:
            InboxScreen()
        case .devices:
            DevicesScreen(
                onOpenScanner: { showScanner = true },
                onSelectPC: {
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                        selectedTab = .send
                    }
                }
            )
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
        if state.isPairing {
            SiroccoStatusPill(
                title: "Подключение…",
                color: SiroccoPalette.gold,
                isPulsing: true
            )
        } else if let pcName = state.primaryDeviceName {
            Button {
                SiroccoHaptics.light()
                withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                    selectedTab = .devices
                }
            } label: {
                SiroccoStatusPill(
                    title: pcName,
                    color: SiroccoPalette.success,
                    isPulsing: false
                )
            }
            .buttonStyle(.plain)
        } else {
            Button {
                SiroccoHaptics.light()
                withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
                    selectedTab = .devices
                }
            } label: {
                SiroccoStatusPill(
                    title: "Не подключено",
                    color: SiroccoPalette.gold,
                    isPulsing: true
                )
            }
            .buttonStyle(.plain)
        }
    }
}

// MARK: - Media Transferable Helper

private struct PickedMediaFile: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .item) { received in
            let originalName = received.file.lastPathComponent
            let cleanName = originalName.isEmpty
                ? "iphone_media_\(Int(Date().timeIntervalSince1970)).bin"
                : originalName
            let dest = FileManager.default.temporaryDirectory.appendingPathComponent(cleanName)
            if FileManager.default.fileExists(atPath: dest.path) {
                try? FileManager.default.removeItem(at: dest)
            }
            try FileManager.default.copyItem(at: received.file, to: dest)
            return Self(url: dest)
        }
    }
}

// MARK: - Tab 1: Send Screen

private struct SendScreen: View {
    @EnvironmentObject private var state: AppState
    let onOpenScanner: () -> Void
    let onOpenChat: () -> Void

    @State private var textDraft = ""
    @State private var showFileImporter = false
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var isPreparingMedia = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                connectionCard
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

    @ViewBuilder
    private var connectionCard: some View {
        if state.trustedDevices.isEmpty {
            SiroccoCard(
                title: "Подключите компьютер",
                subtitle: "Обычный сканер QR-кода — настройка займёт 5 секунд",
                isHighlighted: true
            ) {
                VStack(alignment: .leading, spacing: 8) {
                    stepRow(num: "1", text: "Откройте LAN Bridge на компьютере (Windows)")
                    stepRow(num: "2", text: "Отсканируйте QR-код с экрана ПК")
                }

                Button {
                    SiroccoHaptics.light()
                    onOpenScanner()
                } label: {
                    Label("Сканировать QR на ПК", systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(SiroccoPrimaryButtonStyle())
            }
        } else {
            let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .fill(SiroccoPalette.success.opacity(0.14))
                        .frame(width: 40, height: 40)
                    Image(systemName: "desktopcomputer")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.success)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(state.primaryDeviceName ?? "Компьютер")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.textPrimary)

                    let subtitle = state.selectedBonjourPeer != nil
                        ? "Найден рядом в Wi-Fi"
                        : (state.targetHost.isEmpty ? "Укажите адрес во вкладке «Устройства»" : "Wi-Fi • \(state.targetHost):\(state.targetPortText)")
                    Text(subtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(SiroccoPalette.textSecondary)
                }

                Spacer()

                Button {
                    SiroccoHaptics.light()
                    onOpenScanner()
                } label: {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.gold)
                        .frame(width: 36, height: 36)
                        .background(SiroccoPalette.bgInput)
                        .overlay(Circle().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
            .padding(14)
            .background(
                LinearGradient(
                    colors: [SiroccoPalette.bgCardTop, SiroccoPalette.bgCardBottom],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .overlay(shape.stroke(SiroccoPalette.borderSubtle, lineWidth: 1))
            .clipShape(shape)
        }
    }

    private func stepRow(num: String, text: String) -> some View {
        HStack(spacing: 10) {
            Text(num)
                .font(.system(size: 11, weight: .bold))
                .foregroundStyle(SiroccoPalette.textOnGold)
                .frame(width: 20, height: 20)
                .background(SiroccoPalette.gold)
                .clipShape(Circle())
            Text(text)
                .font(.system(size: 13))
                .foregroundStyle(SiroccoPalette.textPrimary)
        }
    }

    private var filesCard: some View {
        SiroccoCard(
            title: "Отправить на ПК",
            subtitle: "Любые файлы, фото и видео напрямую по Wi-Fi"
        ) {
            if isPreparingMedia {
                SiroccoProgressBanner(fraction: 0.12, detail: "Подготовка фото/видео из медиатеки…")
            } else if let frac = state.progressFraction {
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
                                .frame(width: 42, height: 42)
                            Image(systemName: "doc.badge.arrow.up.fill")
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textOnGold)
                        }
                        VStack(spacing: 2) {
                            Text("Выбрать файл")
                                .font(.system(size: 14, weight: .bold))
                                .foregroundStyle(SiroccoPalette.textOnGold)
                            Text("Файлы iPhone")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(SiroccoPalette.textOnGold.opacity(0.72))
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .frame(height: 110)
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
                .disabled(state.isBusy || isPreparingMedia)
                .opacity((state.isBusy || isPreparingMedia) ? 0.5 : 1)

                PhotosPicker(selection: $selectedPhotoItem, matching: .any(of: [.images, .videos])) {
                    let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)
                    VStack(spacing: 8) {
                        ZStack {
                            Circle()
                                .fill(SiroccoPalette.gold.opacity(0.14))
                                .frame(width: 42, height: 42)
                            Image(systemName: "photo.on.rectangle.angled")
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.gold)
                        }
                        VStack(spacing: 2) {
                            Text("Фото / Видео")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textPrimary)
                            Text("Галерея")
                                .font(.system(size: 11))
                                .foregroundStyle(SiroccoPalette.textSecondary)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .frame(height: 110)
                    .background(SiroccoPalette.bgInput)
                    .overlay(shape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
                    .clipShape(shape)
                }
                .buttonStyle(.plain)
                .disabled(state.isBusy || isPreparingMedia)
                .opacity((state.isBusy || isPreparingMedia) ? 0.5 : 1)
            }
        }
    }

    private var textCard: some View {
        SiroccoCard(
            title: "Быстрый текст (в общий чат)",
            subtitle: "Сохраняется и синхронизируется с ПК"
        ) {
            let editorShape = RoundedRectangle(cornerRadius: 12, style: .continuous)
            ZStack(alignment: .topLeading) {
                TextEditor(text: $textDraft)
                    .scrollContentBackground(.hidden)
                    .font(.system(size: 14))
                    .foregroundStyle(SiroccoPalette.textPrimary)
                    .frame(minHeight: 84, maxHeight: 140)
                    .padding(10)

                if textDraft.isEmpty {
                    Text("Введите текст или вставьте из буфера…")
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

                Button("Чат") {
                    SiroccoHaptics.light()
                    onOpenChat()
                }
                .buttonStyle(SiroccoSecondaryButtonStyle())

                Spacer()

                Button {
                    SiroccoHaptics.light()
                    state.sendChatMessage(textDraft) {
                        if state.clearTextAfterSend {
                            textDraft = ""
                        }
                    }
                } label: {
                    Label("Отправить", systemImage: "paperplane.fill")
                }
                .buttonStyle(SiroccoPrimaryButtonStyle())
            }
        }
    }

    private func handleFileImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            let didAccess = url.startAccessingSecurityScopedResource()
            defer {
                if didAccess {
                    url.stopAccessingSecurityScopedResource()
                }
            }
            let tempCopy = FileManager.default.temporaryDirectory
                .appendingPathComponent(url.lastPathComponent)
            try? FileManager.default.removeItem(at: tempCopy)
            do {
                try FileManager.default.copyItem(at: url, to: tempCopy)
                state.sendFile(url: tempCopy, deleteTempAfter: true)
            } catch {
                state.showBanner(ok: false, text: "Не удалось прочитать файл: \(error.localizedDescription)")
            }
        case .failure(let error):
            state.showBanner(ok: false, text: error.localizedDescription)
        }
    }

    private func handlePhotoSelection(_ item: PhotosPickerItem?) {
        guard let item else { return }
        isPreparingMedia = true
        Task {
            do {
                if let picked = try await item.loadTransferable(type: PickedMediaFile.self) {
                    await MainActor.run {
                        self.isPreparingMedia = false
                        self.selectedPhotoItem = nil
                        self.state.sendFile(url: picked.url, deleteTempAfter: true)
                    }
                } else {
                    await MainActor.run {
                        self.isPreparingMedia = false
                        self.selectedPhotoItem = nil
                        self.state.showBanner(ok: false, text: "Не удалось загрузить выбранное фото или видео")
                    }
                }
            } catch {
                await MainActor.run {
                    self.isPreparingMedia = false
                    self.selectedPhotoItem = nil
                    self.state.showBanner(ok: false, text: "Ошибка медиатеки: \(error.localizedDescription)")
                }
            }
        }
    }
}

// MARK: - Tab 2: Synchronized Chat Screen

private struct ChatScreen: View {
    @EnvironmentObject private var state: AppState
    @State private var draft = ""
    @State private var confirmClear = false

    private static let hmFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f
    }()

    var body: some View {
        VStack(spacing: 0) {
            chatTopBar
            chatFeed
            chatComposer
        }
        .onAppear {
            if !state.trustedDevices.isEmpty {
                state.syncChat(silent: true)
            }
        }
        .alert("Очистить общий чат?", isPresented: $confirmClear) {
            Button("Очистить", role: .destructive) {
                state.clearChat()
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("История сообщений очистится на iPhone и синхронизируется с ПК.")
        }
    }

    private var chatTopBar: some View {
        HStack(spacing: 10) {
            SiroccoStatusPill(
                title: state.isSyncingChat
                    ? "Синхронизация…"
                    : "Сообщений: \(state.chatMessages.count)",
                color: state.isSyncingChat ? SiroccoPalette.gold : SiroccoPalette.success,
                isPulsing: state.isSyncingChat
            )

            Spacer()

            Button {
                SiroccoHaptics.light()
                state.syncChat(silent: false)
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                    Text("Обновить")
                }
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(SiroccoPalette.gold)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(SiroccoPalette.bgInput)
                .overlay(Capsule().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                .clipShape(Capsule())
            }
            .buttonStyle(.plain)
            .disabled(state.isSyncingChat)

            if !state.chatMessages.isEmpty {
                Button {
                    SiroccoHaptics.light()
                    confirmClear = true
                } label: {
                    Image(systemName: "trash")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(SiroccoPalette.danger)
                        .frame(width: 30, height: 30)
                        .background(SiroccoPalette.danger.opacity(0.12))
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var chatFeed: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 10) {
                    if state.chatMessages.isEmpty {
                        VStack(spacing: 10) {
                            Image(systemName: "bubble.left.and.bubble.right")
                                .font(.system(size: 30))
                                .foregroundStyle(SiroccoPalette.gold.opacity(0.75))
                            Text("Чат пока пуст")
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textPrimary)
                            Text("Напишите текст или вставьте ссылку — переписка сохранится и синхронизируется с ПК.")
                                .font(.system(size: 12.5))
                                .foregroundStyle(SiroccoPalette.textSecondary)
                                .multilineTextAlignment(.center)
                        }
                        .padding(24)
                        .frame(maxWidth: .infinity)
                        .background(SiroccoPalette.bgCardTop.opacity(0.75))
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .stroke(SiroccoPalette.borderSubtle, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .padding(.top, 24)
                    } else {
                        ForEach(state.chatMessages) { msg in
                            chatBubble(msg)
                                .id(msg.id)
                        }
                    }

                    Color.clear
                        .frame(height: 1)
                        .id("CHAT_BOTTOM")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
            }
            .scrollDismissesKeyboard(.interactively)
            .onAppear {
                proxy.scrollTo("CHAT_BOTTOM", anchor: .bottom)
            }
            .onChange(of: state.chatMessages.count) { _, _ in
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo("CHAT_BOTTOM", anchor: .bottom)
                }
            }
        }
    }

    private func chatBubble(_ msg: ChatMessage) -> some View {
        let isMine = msg.sender_fp == state.identity.fingerprintHex
        let timeStr = Self.hmFormatter.string(
            from: Date(timeIntervalSince1970: TimeInterval(msg.ts_ms) / 1000.0)
        )
        let shape = RoundedRectangle(cornerRadius: 14, style: .continuous)

        return HStack {
            if isMine { Spacer(minLength: 44) }

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text(msg.sender_name)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(isMine ? SiroccoPalette.gold : SiroccoPalette.textSecondary)

                    Text(timeStr)
                        .font(.system(size: 10.5))
                        .foregroundStyle(SiroccoPalette.textSecondary)

                    Spacer(minLength: 6)

                    Button {
                        SiroccoHaptics.light()
                        UIPasteboard.general.string = msg.text
                        state.showBanner(ok: true, text: "Скопировано в буфер")
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)
                    }
                    .buttonStyle(.plain)
                }

                Text(msg.text)
                    .font(.system(size: 14))
                    .foregroundStyle(SiroccoPalette.textPrimary)
                    .textSelection(.enabled)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                isMine
                    ? Color(red: 44 / 255, green: 37 / 255, blue: 25 / 255)
                    : SiroccoPalette.bgInput
            )
            .overlay(
                shape.stroke(
                    isMine ? SiroccoPalette.gold.opacity(0.45) : SiroccoPalette.borderInput,
                    lineWidth: 1
                )
            )
            .clipShape(shape)

            if !isMine { Spacer(minLength: 44) }
        }
    }

    private var chatComposer: some View {
        let fieldShape = RoundedRectangle(cornerRadius: 14, style: .continuous)
        return HStack(alignment: .bottom, spacing: 8) {
            Button {
                SiroccoHaptics.light()
                if let clip = UIPasteboard.general.string, !clip.isEmpty {
                    draft = draft.isEmpty ? clip : "\(draft)\n\(clip)"
                } else {
                    state.showBanner(ok: false, text: "Буфер обмена пуст")
                }
            } label: {
                Image(systemName: "doc.on.clipboard")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(SiroccoPalette.gold)
                    .frame(width: 38, height: 38)
                    .background(SiroccoPalette.bgInput)
                    .overlay(Circle().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                    .clipShape(Circle())
            }
            .buttonStyle(.plain)

            TextField(
                "",
                text: $draft,
                prompt: Text("Сообщение в общий чат…").foregroundStyle(SiroccoPalette.textSecondary),
                axis: .vertical
            )
            .lineLimit(1...4)
            .font(.system(size: 14))
            .foregroundStyle(SiroccoPalette.textPrimary)
            .tint(SiroccoPalette.gold)
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(SiroccoPalette.bgInput)
            .overlay(fieldShape.stroke(SiroccoPalette.borderInput, lineWidth: 1))
            .clipShape(fieldShape)

            Button {
                SiroccoHaptics.light()
                let pending = draft
                state.sendChatMessage(pending) {
                    draft = ""
                }
            } label: {
                Image(systemName: "paperplane.fill")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(SiroccoPalette.textOnGold)
                    .frame(width: 38, height: 38)
                    .background(
                        LinearGradient(
                            colors: [SiroccoPalette.goldBright, SiroccoPalette.gold],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    .clipShape(Circle())
                    .shadow(color: SiroccoPalette.gold.opacity(0.28), radius: 6, x: 0, y: 2)
            }
            .buttonStyle(.plain)
            .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .opacity(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? 0.5 : 1)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(SiroccoPalette.bgChrome.opacity(0.95))
    }
}

// MARK: - Tab 3: Inbox Screen

private struct InboxScreen: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                receiverStatusCard
                backgroundKeepAliveCard
                receivedFilesCard
                incomingTextsCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
    }

    private var receiverStatusCard: some View {
        SiroccoCard(
            title: "Приём с компьютера",
            subtitle: state.isListenerActive
                ? "iPhone готов принимать файлы и ссылки по Wi-Fi"
                : "Приём на паузе — включите, чтобы получать файлы",
            isHighlighted: state.isListenerActive,
            accessory: {
                SiroccoToggle(
                    isOn: Binding(
                        get: { state.isListenerActive },
                        set: { on in
                            if on {
                                state.startListener()
                            } else {
                                state.stopListener()
                            }
                        }
                    )
                )
            }
        ) {
            if let frac = state.progressFraction {
                SiroccoProgressBanner(fraction: frac, detail: state.progressDetail)
            } else {
                HStack(spacing: 10) {
                    Circle()
                        .fill(state.isListenerActive ? SiroccoPalette.success : SiroccoPalette.textSecondary)
                        .frame(width: 8, height: 8)
                    Text(
                        state.isListenerActive
                            ? "Открыт и виден компьютеру в Wi-Fi (порт \(state.listenerPort))"
                            : "Нажмите тумблер справа, чтобы ПК мог отправлять сюда файлы"
                    )
                    .font(.system(size: 12))
                    .foregroundStyle(SiroccoPalette.textSecondary)
                    Spacer()
                }
            }
        }
    }

    private var backgroundKeepAliveCard: some View {
        let keepAliveRunning = state.keepAliveInBackground && state.isBackgroundKeepAliveActive
        return SiroccoCard(
            title: "Не выгружать из памяти",
            subtitle: state.keepAliveInBackground
                ? (keepAliveRunning
                    ? "Активно — приложение держится в памяти при сворачивании"
                    : "Включено — удерживает соединение в фоне")
                : "Выключено — iOS усыпит приём вскоре после сворачивания",
            isHighlighted: keepAliveRunning,
            accessory: {
                SiroccoToggle(
                    isOn: Binding(
                        get: { state.keepAliveInBackground },
                        set: { state.setKeepAliveInBackground($0) }
                    )
                )
            }
        ) {
            HStack(spacing: 10) {
                Circle()
                    .fill(
                        keepAliveRunning
                            ? SiroccoPalette.success
                            : (state.keepAliveInBackground ? SiroccoPalette.gold : SiroccoPalette.textSecondary)
                    )
                    .frame(width: 8, height: 8)
                Text(
                    state.keepAliveInBackground
                        ? "Работает в фоне при переключении приложений и блокировке экрана, чтобы ПК всегда мог прислать файл или чат (не смахивайте приложение вверх из панели задач)."
                        : "Включите тумблер, чтобы LAN Bridge не засыпал в памяти iPhone."
                )
                .font(.system(size: 12))
                .foregroundStyle(SiroccoPalette.textSecondary)
                Spacer()
            }
        }
    }

    private var receivedFilesCard: some View {
        SiroccoCard(
            title: "Полученные файлы",
            subtitle: "Нажмите «Сохранить», чтобы открыть или экспортировать"
        ) {
            if state.receivedFiles.isEmpty {
                emptyPlaceholder(
                    icon: "tray.and.arrow.down",
                    text: "Файлов пока нет. Отправьте файл с ПК — он появится здесь."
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
                                Text("\(file.time) • \(AppState.formatBytes(file.size))")
                                    .font(.system(size: 12))
                                    .foregroundStyle(SiroccoPalette.textSecondary)
                            }

                            Spacer(minLength: 4)

                            ShareLink(item: file.url) {
                                HStack(spacing: 4) {
                                    Image(systemName: "square.and.arrow.up")
                                    Text("Сохранить")
                                }
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textOnGold)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(SiroccoPalette.gold)
                                .clipShape(Capsule())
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

    private var incomingTextsCard: some View {
        SiroccoCard(
            title: "Сообщения с ПК",
            subtitle: "Нажмите «Копировать» для быстрого переноса в буфер"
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
                                Text(item.time)
                                    .font(.system(size: 11, weight: .medium))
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
                                        .padding(.horizontal, 9)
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

// MARK: - Tab 3: Devices & Advanced Settings Screen

private struct DevicesScreen: View {
    @EnvironmentObject private var state: AppState
    let onOpenScanner: () -> Void
    let onSelectPC: () -> Void

    @State private var showAdvanced = false
    @State private var manualName = ""
    @State private var manualInput = ""
    @State private var deviceToDelete: TrustedDevice?
    @State private var confirmRegenerate = false

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                cameraPairingCard
                trustedDevicesCard
                bonjourRadarCard
                advancedCard
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .alert(
            "Удалить компьютер?",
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
            Text("Компьютер «\(dev.name)» будет удалён из доверенных на этом iPhone.")
        }
        .alert("Перевыпустить ключ?", isPresented: $confirmRegenerate) {
            Button("Перевыпустить", role: .destructive) {
                state.regenerateIdentity()
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("После перевыпуска нужно заново отсканировать QR-код на ПК.")
        }
    }

    private var cameraPairingCard: some View {
        SiroccoCard(
            title: "Подключить по QR-коду",
            subtitle: "Отсканируйте QR на экране Windows — подключение сработает в обе стороны",
            isHighlighted: true
        ) {
            Button {
                SiroccoHaptics.light()
                onOpenScanner()
            } label: {
                Label("Сканировать QR на ПК", systemImage: "qrcode.viewfinder")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(SiroccoPrimaryButtonStyle())
        }
    }

    private var trustedDevicesCard: some View {
        SiroccoCard(
            title: "Подключённые компьютеры",
            subtitle: "Нажмите на ПК, чтобы отправлять на него файлы"
        ) {
            if state.trustedDevices.isEmpty {
                emptyPlaceholder(
                    icon: "laptopcomputer.and.iphone",
                    text: "Пока нет подключённых компьютеров"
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

                            VStack(alignment: .leading, spacing: 2) {
                                Text(dev.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(SiroccoPalette.textPrimary)
                                if let h = dev.lastHost, !h.isEmpty {
                                    Text("\(h):\(dev.lastPort ?? 7878)")
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(SiroccoPalette.textSecondary)
                                }
                            }

                            Spacer(minLength: 4)

                            Button("Выбрать") {
                                SiroccoHaptics.light()
                                state.selectTrustedDevice(dev)
                                onSelectPC()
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

    private var bonjourRadarCard: some View {
        SiroccoCard(
            title: "Найдены рядом в Wi-Fi",
            subtitle: "Автоматический поиск устройств рядом",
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
                    text: "Убедитесь, что iPhone и ПК в одной сети Wi-Fi"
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

                            Text(peer.name)
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textPrimary)

                            Spacer()

                            Button(isSelected ? "Выбран" : "Выбрать") {
                                SiroccoHaptics.light()
                                state.selectBonjourPeer(peer)
                                onSelectPC()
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

    private var advancedCard: some View {
        SiroccoCard(
            title: "Дополнительно",
            subtitle: "IP вручную, проверка связи, ключи и журнал",
            accessory: {
                Button {
                    SiroccoHaptics.light()
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.82)) {
                        showAdvanced.toggle()
                    }
                } label: {
                    Image(systemName: "chevron.down")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(SiroccoPalette.gold)
                        .rotationEffect(.degrees(showAdvanced ? 180 : 0))
                        .frame(width: 30, height: 30)
                        .background(SiroccoPalette.bgInput)
                        .clipShape(Circle())
                }
                .buttonStyle(.plain)
            }
        ) {
            if !showAdvanced {
                Button {
                    SiroccoHaptics.light()
                    withAnimation(.spring(response: 0.25, dampingFraction: 0.82)) {
                        showAdvanced = true
                    }
                } label: {
                    HStack {
                        Text("Ручной ввод IP, настройки передачи и логи")
                            .font(.system(size: 13))
                            .foregroundStyle(SiroccoPalette.textSecondary)
                        Spacer()
                        Text("Открыть")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)
                    }
                }
                .buttonStyle(.plain)
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    // Manual IP:port + Ping
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Адрес ПК вручную")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.textPrimary)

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
                                Label("Проверить связь (Ping)", systemImage: "wave.3.right")
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle())
                            .disabled(state.isBusy)

                            if let rtt = state.lastPingRTT {
                                Text(rtt)
                                    .font(.system(size: 12, weight: .semibold).monospacedDigit())
                                    .foregroundStyle(SiroccoPalette.gold)
                            }
                        }
                    }

                    Rectangle().fill(SiroccoPalette.borderSubtle).frame(height: 1)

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

                    SiroccoCheckboxRow(
                        title: "Не выгружать из памяти (фоновый режим)",
                        isChecked: Binding(
                            get: { state.keepAliveInBackground },
                            set: { state.setKeepAliveInBackground($0) }
                        )
                    )

                    SiroccoCheckboxRow(
                        title: "Очищать поле текста после отправки",
                        isChecked: $state.clearTextAfterSend
                    )

                    Rectangle().fill(SiroccoPalette.borderSubtle).frame(height: 1)

                    // Manual key paste
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Добавить устройство по ключу вручную")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.textPrimary)

                        SiroccoInputField(
                            placeholder: "Имя устройства",
                            text: $manualName
                        )
                        SiroccoInputField(
                            placeholder: "lanbridge://pair?... или 64 hex",
                            text: $manualInput,
                            disableAutocapitalization: true
                        )
                        HStack(spacing: 8) {
                            Button("Вставить") {
                                if let clip = UIPasteboard.general.string {
                                    manualInput = clip
                                }
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle())

                            Spacer()

                            Button("Добавить") {
                                state.addPairedInput(manualInput, customName: manualName)
                                manualName = ""
                                manualInput = ""
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle(isSelected: true))
                        }
                    }

                    Rectangle().fill(SiroccoPalette.borderSubtle).frame(height: 1)

                    // Own QR / key + reset
                    VStack(spacing: 10) {
                        Text("QR-код и ключ этого iPhone")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.textPrimary)
                            .frame(maxWidth: .infinity, alignment: .leading)

                        QRCodeImageView(payload: state.localPairingURI)
                            .frame(maxWidth: 180)

                        HStack(spacing: 10) {
                            Button("Копировать URI") {
                                UIPasteboard.general.string = state.localPairingURI
                                state.showBanner(ok: true, text: "URI скопирован")
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle())

                            Button("Копировать Hex") {
                                UIPasteboard.general.string = state.identity.publicKeyBytes.hexString
                                state.showBanner(ok: true, text: "Hex-ключ скопирован")
                            }
                            .buttonStyle(SiroccoSecondaryButtonStyle())
                        }

                        Button("Перевыпустить ключ") {
                            confirmRegenerate = true
                        }
                        .buttonStyle(SiroccoDangerButtonStyle())
                    }
                    .frame(maxWidth: .infinity)

                    Rectangle().fill(SiroccoPalette.borderSubtle).frame(height: 1)

                    // Compact logs
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Журнал событий")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(SiroccoPalette.textPrimary)
                            Spacer()
                            Button("Копировать") {
                                UIPasteboard.general.string = state.logs.joined(separator: "\n")
                                state.showBanner(ok: true, text: "Журнал скопирован")
                            }
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(SiroccoPalette.gold)

                            Button("Очистить") {
                                state.clearLogs()
                            }
                            .font(.system(size: 12))
                            .foregroundStyle(SiroccoPalette.textSecondary)
                        }

                        let consoleShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(state.logs.suffix(20).reversed().enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(size: 11).monospaced())
                                    .foregroundStyle(SiroccoPalette.textValue)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        .padding(10)
                        .background(SiroccoPalette.bgTerminal)
                        .overlay(consoleShape.stroke(SiroccoPalette.borderSubtle, lineWidth: 1))
                        .clipShape(consoleShape)
                    }
                }
            }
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
