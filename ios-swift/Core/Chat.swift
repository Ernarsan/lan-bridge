import Foundation
import Security

public enum ChatProtocol {
    public static let prefix = "__LBCHAT_V1__"
    public static let historyLimit = 500

    public static func encodeEnvelope(_ envelope: ChatEnvelope) throws -> String {
        let data = try JSONEncoder().encode(envelope)
        guard let json = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "com.lanbridge.chat", code: 1, userInfo: [NSLocalizedDescriptionKey: "UTF-8 encode failed"])
        }
        return "\(prefix)\(json)"
    }

    public static func decodeEnvelope(_ raw: String) -> ChatEnvelope? {
        guard raw.hasPrefix(prefix) else { return nil }
        let jsonPart = String(raw.dropFirst(prefix.count))
        guard let data = jsonPart.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(ChatEnvelope.self, from: data)
    }

    public static func newMessageID() -> String {
        var bytes = [UInt8](repeating: 0, count: 8)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status != errSecSuccess {
            let v = UInt64.random(in: 0...UInt64.max)
            return String(format: "%016llx", v)
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    public static func nowUnixMs() -> UInt64 {
        let sec = Date().timeIntervalSince1970
        guard sec > 0 else { return 0 }
        return UInt64(sec * 1000.0)
    }
}

public struct ChatMessage: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public let ts_ms: UInt64
    public let sender_fp: String
    public let sender_name: String
    public let text: String

    public init(id: String, ts_ms: UInt64, sender_fp: String, sender_name: String, text: String) {
        self.id = id
        self.ts_ms = ts_ms
        self.sender_fp = sender_fp
        self.sender_name = sender_name
        self.text = text
    }
}

public struct ChatEnvelope: Codable, Equatable, Sendable {
    public let kind: String
    public let messages: [ChatMessage]
    public let cleared_before_ms: UInt64

    public init(kind: String, messages: [ChatMessage], cleared_before_ms: UInt64) {
        self.kind = kind
        self.messages = messages
        self.cleared_before_ms = cleared_before_ms
    }
}

public struct ChatStoreData: Codable, Equatable, Sendable {
    public var messages: [ChatMessage]
    public var cleared_before_ms: UInt64

    public init(messages: [ChatMessage] = [], cleared_before_ms: UInt64 = 0) {
        self.messages = messages
        self.cleared_before_ms = cleared_before_ms
        self.normalize()
    }

    public static func load(from url: URL) -> ChatStoreData {
        guard let data = try? Data(contentsOf: url),
              var decoded = try? JSONDecoder().decode(ChatStoreData.self, from: data)
        else {
            return ChatStoreData()
        }
        decoded.normalize()
        return decoded
    }

    public func save(to url: URL) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted]
        guard let data = try? encoder.encode(self) else { return }
        try? data.write(to: url, options: .atomic)
    }

    @discardableResult
    public mutating func appendLocal(senderFP: String, senderName: String, text: String) -> ChatMessage {
        let now = ChatProtocol.nowUnixMs()
        let ts = max(now, cleared_before_ms &+ 1)
        let msg = ChatMessage(
            id: ChatProtocol.newMessageID(),
            ts_ms: ts,
            sender_fp: senderFP,
            sender_name: senderName,
            text: text
        )
        messages.append(msg)
        normalize()
        return msg
    }

    @discardableResult
    public mutating func merge(remoteMessages: [ChatMessage], remoteClearedBeforeMs: UInt64) -> Bool {
        let prev = self
        if remoteClearedBeforeMs > cleared_before_ms {
            cleared_before_ms = remoteClearedBeforeMs
        }
        messages.append(contentsOf: remoteMessages)
        normalize()
        return self != prev
    }

    public mutating func clearNow() {
        let now = ChatProtocol.nowUnixMs()
        let maxMsgTs = messages.map(\.ts_ms).max() ?? 0
        cleared_before_ms = max(cleared_before_ms, max(now, maxMsgTs))
        messages.removeAll()
    }

    public func makeEnvelope(kind: String) -> ChatEnvelope {
        ChatEnvelope(kind: kind, messages: messages, cleared_before_ms: cleared_before_ms)
    }

    public func encodeEnvelope(kind: String) throws -> String {
        try ChatProtocol.encodeEnvelope(makeEnvelope(kind: kind))
    }

    private mutating func normalize() {
        let cutoff = cleared_before_ms
        var byId: [String: ChatMessage] = [:]
        byId.reserveCapacity(messages.count)
        for m in messages where m.ts_ms > cutoff {
            if byId[m.id] == nil {
                byId[m.id] = m
            }
        }
        var sorted = byId.values.sorted {
            if $0.ts_ms != $1.ts_ms {
                return $0.ts_ms < $1.ts_ms
            }
            return $0.id < $1.id
        }
        if sorted.count > ChatProtocol.historyLimit {
            sorted.removeFirst(sorted.count - ChatProtocol.historyLimit)
        }
        messages = sorted
    }
}
