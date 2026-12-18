import CryptoKit
import Foundation

public enum TransferFailure: Error, LocalizedError {
    case invalidFile(String)
    case unexpectedMessage(String)
    case transferIdMismatch(expected: UInt64, got: UInt64)
    case chunkIndexMismatch(expected: UInt64, got: UInt64)
    case invalidChunkLength(expected: Int, got: Int)
    case invalidResumeOffset(UInt64)
    case rejected(String)
    case chunkHashMismatch(UInt64)
    case finalHashMismatch
    case remoteError(WireErrorCode, String)
    case peerDisconnected

    public var errorDescription: String? {
        switch self {
        case .invalidFile(let msg): return "Ошибка файла: \(msg)"
        case .unexpectedMessage(let msg): return "Неожиданное сообщение: \(msg)"
        case .transferIdMismatch(let e, let g): return "Неверный transfer_id (\(g) != \(e))"
        case .chunkIndexMismatch(let e, let g): return "Неверный chunk_index (\(g) != \(e))"
        case .invalidChunkLength(let e, let g): return "Неверная длина чанка (\(g) != \(e))"
        case .invalidResumeOffset(let off): return "Некорректный resume_offset: \(off)"
        case .rejected(let msg): return "Отклонено получателем: \(msg)"
        case .chunkHashMismatch(let idx): return "Не совпал SHA-256 чанка #\(idx)"
        case .finalHashMismatch: return "Не совпал итоговый SHA-256 файла"
        case .remoteError(let code, let msg): return "Ошибка от партнёра (\(code)): \(msg)"
        case .peerDisconnected: return "Соединение разорвано до завершения передачи"
        }
    }
}

public struct FileOfferInfo {
    public let transferId: UInt64
    public let name: String
    public let fileSize: UInt64
    public let chunkSize: UInt32
    public let fileSHA256: Data

    public init(transferId: UInt64, name: String, fileSize: UInt64, chunkSize: UInt32, fileSHA256: Data) {
        self.transferId = transferId
        self.name = name
        self.fileSize = fileSize
        self.chunkSize = chunkSize
        self.fileSHA256 = fileSHA256
    }
}

public struct TransferSummary {
    public let transferId: UInt64
    public let fileName: String
    public let fileSize: UInt64
    public let resumeOffset: UInt64
    public let bytesTransferred: UInt64
    public let fileSHA256: Data
    public let savedURL: URL?
}

public enum FileTransfer {
    private static let hashBufferSize = 256 * 1024

    public static func hashFileSHA256(at url: URL) throws -> (size: UInt64, sha256: Data) {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var hasher = SHA256()
        var total: UInt64 = 0
        while true {
            let chunk = try handle.read(upToCount: hashBufferSize) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
            total += UInt64(chunk.count)
        }
        return (total, Data(hasher.finalize()))
    }

    public static func partFileURL(in outputDir: URL, name: String, fileSHA256: Data) -> URL {
        let prefix = fileSHA256.subdataZeroBased(offset: 0, count: 8).hexString
        return outputDir.appendingPathComponent("\(name).\(prefix).part")
    }

    public static func alignedResumeOffset(partLen: UInt64, fileSize: UInt64, chunkSize: UInt32) -> UInt64 {
        let cs = UInt64(chunkSize)
        guard cs > 0 else { return 0 }
        if partLen > fileSize {
            return 0
        } else if partLen == fileSize && fileSize % cs != 0 {
            return (fileSize / cs) * cs
        } else {
            return (partLen / cs) * cs
        }
    }

    public static func sendFile(
        connection: SecureConnection,
        fileURL: URL,
        chunkSize: UInt32 = WireConstants.defaultChunkSize,
        onProgress: @escaping (UInt64, UInt64) -> Void
    ) async throws -> TransferSummary {
        guard chunkSize >= 1 && chunkSize <= WireConstants.maxChunkDataLen else {
            throw ProtocolFailure.invalidField("chunkSize out of range")
        }
        let fileName = fileURL.lastPathComponent
        try FilenameValidator.validate(fileName)

        let (fileSize, fileSHA256) = try hashFileSHA256(at: fileURL)
        let transferId = UInt64.random(in: 0...UInt64.max)

        try await connection.sendMessage(
            .fileOffer(
                transferId: transferId,
                name: fileName,
                fileSize: fileSize,
                chunkSize: chunkSize,
                fileSHA256: fileSHA256
            )
        )

        var pendingResumeOffset: UInt64?
        while pendingResumeOffset == nil {
            guard let msg = try await connection.recvMessage() else {
                throw TransferFailure.peerDisconnected
            }
            switch msg {
            case .ping(let ts):
                try await connection.sendMessage(.pong(timestamp: ts))
            case .fileAccept(let id, let accepted, let offset):
                guard id == transferId else {
                    throw TransferFailure.transferIdMismatch(expected: transferId, got: id)
                }
                guard accepted else {
                    throw TransferFailure.rejected(fileName)
                }
                guard offset <= fileSize && offset % UInt64(chunkSize) == 0 else {
                    throw TransferFailure.invalidResumeOffset(offset)
                }
                pendingResumeOffset = offset
            case .error(let code, let message):
                throw TransferFailure.remoteError(code, message)
            default:
                throw TransferFailure.unexpectedMessage("\(msg)")
            }
        }
        guard let resumeOffset = pendingResumeOffset else {
            throw TransferFailure.peerDisconnected
        }

        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        try handle.seek(toOffset: resumeOffset)

        var offset = resumeOffset
        var chunkIndex = resumeOffset / UInt64(chunkSize)
        while offset < fileSize {
            let toRead = Int(min(fileSize - offset, UInt64(chunkSize)))
            guard let chunkData = try handle.read(upToCount: toRead), chunkData.count == toRead else {
                throw TransferFailure.invalidFile("неожиданный конец файла при чтении")
            }
            let chunkSHA = IdentityKeyPair.sha256(chunkData)
            try await connection.sendMessage(
                .fileChunk(
                    transferId: transferId,
                    chunkIndex: chunkIndex,
                    data: chunkData,
                    chunkSHA256: chunkSHA
                )
            )
            offset += UInt64(toRead)
            chunkIndex += 1
            onProgress(offset, fileSize)
        }

        while true {
            guard let msg = try await connection.recvMessage() else {
                throw TransferFailure.peerDisconnected
            }
            switch msg {
            case .ping(let ts):
                try await connection.sendMessage(.pong(timestamp: ts))
            case .fileDone(let id, let status):
                guard id == transferId else {
                    throw TransferFailure.transferIdMismatch(expected: transferId, got: id)
                }
                switch status {
                case .ok:
                    return TransferSummary(
                        transferId: transferId,
                        fileName: fileName,
                        fileSize: fileSize,
                        resumeOffset: resumeOffset,
                        bytesTransferred: offset - resumeOffset,
                        fileSHA256: fileSHA256,
                        savedURL: nil
                    )
                case .hashMismatch:
                    throw TransferFailure.finalHashMismatch
                }
            case .error(let code, let message):
                throw TransferFailure.remoteError(code, message)
            default:
                throw TransferFailure.unexpectedMessage("\(msg)")
            }
        }
    }

    public static func receiveFile(
        connection: SecureConnection,
        offer: FileOfferInfo,
        outputDirectory: URL,
        onProgress: @escaping (UInt64, UInt64) -> Void
    ) async throws -> TransferSummary {
        try FilenameValidator.validate(offer.name)
        guard offer.chunkSize >= 1 && offer.chunkSize <= WireConstants.maxChunkDataLen else {
            throw ProtocolFailure.invalidField("chunkSize out of range")
        }

        try FileManager.default.createDirectory(at: outputDirectory, withIntermediateDirectories: true)
        let partURL = partFileURL(in: outputDirectory, name: offer.name, fileSHA256: offer.fileSHA256)
        let finalURL = outputDirectory.appendingPathComponent(offer.name)

        if !FileManager.default.fileExists(atPath: partURL.path) {
            FileManager.default.createFile(atPath: partURL.path, contents: nil)
        }

        let handle = try FileHandle(forUpdating: partURL)
        var handleClosed = false
        defer {
            if !handleClosed {
                try? handle.close()
            }
        }

        let existingSize = (try? FileManager.default.attributesOfItem(atPath: partURL.path)[.size] as? NSNumber)?.uint64Value ?? 0
        let resumeOffset = alignedResumeOffset(partLen: existingSize, fileSize: offer.fileSize, chunkSize: offer.chunkSize)
        if existingSize != resumeOffset {
            try handle.truncate(atOffset: resumeOffset)
        }
        try handle.seek(toOffset: resumeOffset)

        try await connection.sendMessage(
            .fileAccept(transferId: offer.transferId, accepted: true, resumeOffset: resumeOffset)
        )

        var bytesReceived = resumeOffset
        while bytesReceived < offer.fileSize {
            let expectedIndex = bytesReceived / UInt64(offer.chunkSize)
            let expectedLen = Int(min(offer.fileSize - bytesReceived, UInt64(offer.chunkSize)))

            guard let msg = try await connection.recvMessage() else {
                throw TransferFailure.peerDisconnected
            }
            switch msg {
            case .ping(let ts):
                try await connection.sendMessage(.pong(timestamp: ts))
            case .fileChunk(let tid, let idx, let data, let chunkSHA):
                guard tid == offer.transferId else {
                    throw TransferFailure.transferIdMismatch(expected: offer.transferId, got: tid)
                }
                guard idx == expectedIndex else {
                    throw TransferFailure.chunkIndexMismatch(expected: expectedIndex, got: idx)
                }
                guard data.count == expectedLen else {
                    throw TransferFailure.invalidChunkLength(expected: expectedLen, got: data.count)
                }
                let actualSHA = IdentityKeyPair.sha256(data)
                guard actualSHA == chunkSHA else {
                    try? await connection.sendMessage(
                        .error(code: .badHash, message: "chunk \(idx) SHA-256 mismatch")
                    )
                    throw TransferFailure.chunkHashMismatch(idx)
                }
                do {
                    try handle.write(contentsOf: data)
                    try handle.synchronize()
                } catch {
                    try? await connection.sendMessage(
                        .error(code: .diskFull, message: error.localizedDescription)
                    )
                    throw error
                }
                bytesReceived += UInt64(data.count)
                onProgress(bytesReceived, offer.fileSize)
            case .error(let code, let message):
                throw TransferFailure.remoteError(code, message)
            default:
                throw TransferFailure.unexpectedMessage("\(msg)")
            }
        }

        try handle.synchronize()
        try handle.close()
        handleClosed = true

        let (actualSize, actualSHA) = try hashFileSHA256(at: partURL)
        guard actualSize == offer.fileSize && actualSHA == offer.fileSHA256 else {
            try? FileManager.default.removeItem(at: partURL)
            try await connection.sendMessage(.fileDone(transferId: offer.transferId, status: .hashMismatch))
            throw TransferFailure.finalHashMismatch
        }

        if FileManager.default.fileExists(atPath: finalURL.path) {
            try FileManager.default.removeItem(at: finalURL)
        }
        try FileManager.default.moveItem(at: partURL, to: finalURL)
        try await connection.sendMessage(.fileDone(transferId: offer.transferId, status: .ok))

        return TransferSummary(
            transferId: offer.transferId,
            fileName: offer.name,
            fileSize: offer.fileSize,
            resumeOffset: resumeOffset,
            bytesTransferred: bytesReceived - resumeOffset,
            fileSHA256: offer.fileSHA256,
            savedURL: finalURL
        )
    }
}
