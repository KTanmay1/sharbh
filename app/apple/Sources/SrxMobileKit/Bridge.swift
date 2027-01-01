import CSrxMobile
import Foundation

/// Host lifecycle phases forwarded to `srx_mobile_lifecycle`.
public enum SrxLifecyclePhase: UInt8, CaseIterable, Sendable {
    case foreground = 0
    case backgroundGrace = 1
    case suspendNow = 2
    case networkChange = 3
}

/// Errors returned by the frozen 8-symbol `srx_mobile.h` C-ABI.
public enum SrxMobileError: Error, LocalizedError, Equatable, Sendable {
    case closedHandle
    case invalidHandle
    case invalidArgument
    case decodeError
    case internalError(String)
    case panicInCore
    case unknown(Int32)

    public var errorDescription: String? {
        switch self {
        case .closedHandle:
            return "srx_mobile session handle is closed"
        case .invalidHandle:
            return "srx_mobile rejected an invalid handle"
        case .invalidArgument:
            return "srx_mobile rejected an invalid argument"
        case .decodeError:
            return "srx_mobile failed to decode postcard frame"
        case .internalError(let detail):
            return detail.isEmpty ? "srx_mobile internal error" : detail
        case .panicInCore:
            return "srx_mobile trapped a Rust panic"
        case .unknown(let code):
            return "srx_mobile returned status code \(code)"
        }
    }
}

/// Sanitized terminal row carried in tail-only `ApplyTerminalGridPatch` / `TerminalGridPatch`.
public struct SrxTerminalGridRow: Equatable, Sendable {
    public let row: UInt16
    public let text: String

    public init(row: UInt16, text: String) {
        self.row = row
        self.text = text
    }

    func encode(into out: inout Data) {
        SrxPostcardEncoder.writeVarint(UInt64(row), into: &out)
        SrxPostcardEncoder.writeString(text, into: &out)
    }

    static func decode(from dec: inout SrxPostcardDecoder) throws -> Self {
        let row = try dec.readU16()
        let text = try dec.readString()
        return Self(row: row, text: text)
    }
}

/// Response returned by `MobileRequest::IngestSseChunk` and `ApplyTerminalGridPatch`.
public struct SrxSseChunkApplied: Equatable, Sendable {
    public let lastSeq: UInt64
    public let resyncRequired: Bool

    public init(lastSeq: UInt64, resyncRequired: Bool) {
        self.lastSeq = lastSeq
        self.resyncRequired = resyncRequired
    }
}

/// Non-PII discovered account row carried in `MobileHostDiscoverySnapshot`.
public struct SrxHostDiscoveryAccount: Equatable, Sendable {
    public let accountFp: String
    public let provider: String
    public let handleLabel: String
    public let observed: String
    public let verdict: String
    public let usageSource: String

    public init(
        accountFp: String,
        provider: String,
        handleLabel: String,
        observed: String,
        verdict: String,
        usageSource: String
    ) {
        self.accountFp = accountFp
        self.provider = provider
        self.handleLabel = handleLabel
        self.observed = observed
        self.verdict = verdict
        self.usageSource = usageSource
    }

    func encode(into out: inout Data) {
        SrxPostcardEncoder.writeString(accountFp, into: &out)
        SrxPostcardEncoder.writeString(provider, into: &out)
        SrxPostcardEncoder.writeString(handleLabel, into: &out)
        SrxPostcardEncoder.writeString(observed, into: &out)
        SrxPostcardEncoder.writeString(verdict, into: &out)
        SrxPostcardEncoder.writeString(usageSource, into: &out)
    }

    static func decode(from dec: inout SrxPostcardDecoder) throws -> Self {
        Self(
            accountFp: try dec.readString(),
            provider: try dec.readString(),
            handleLabel: try dec.readString(),
            observed: try dec.readString(),
            verdict: try dec.readString(),
            usageSource: try dec.readString()
        )
    }
}

/// Ephemeral host discovery summary carried in tail-only `SyncHostDiscovery` / `GetHostDiscovery`.
public struct SrxHostDiscoverySnapshot: Equatable, Sendable {
    public let discoveryEpoch: UInt64
    public let probeStage: String
    public let pathEntryCount: UInt16
    public let sshKeyCount: UInt16
    public let proxyHintCount: UInt16
    public let gitIdentityPresent: Bool
    public let accounts: [SrxHostDiscoveryAccount]

    public init(
        discoveryEpoch: UInt64,
        probeStage: String,
        pathEntryCount: UInt16,
        sshKeyCount: UInt16,
        proxyHintCount: UInt16,
        gitIdentityPresent: Bool,
        accounts: [SrxHostDiscoveryAccount]
    ) {
        self.discoveryEpoch = discoveryEpoch
        self.probeStage = probeStage
        self.pathEntryCount = pathEntryCount
        self.sshKeyCount = sshKeyCount
        self.proxyHintCount = proxyHintCount
        self.gitIdentityPresent = gitIdentityPresent
        self.accounts = accounts
    }

    func encode(into out: inout Data) {
        SrxPostcardEncoder.writeVarint(discoveryEpoch, into: &out)
        SrxPostcardEncoder.writeString(probeStage, into: &out)
        SrxPostcardEncoder.writeVarint(UInt64(pathEntryCount), into: &out)
        SrxPostcardEncoder.writeVarint(UInt64(sshKeyCount), into: &out)
        SrxPostcardEncoder.writeVarint(UInt64(proxyHintCount), into: &out)
        SrxPostcardEncoder.writeBool(gitIdentityPresent, into: &out)
        SrxPostcardEncoder.writeVarint(UInt64(accounts.count), into: &out)
        for account in accounts {
            account.encode(into: &out)
        }
    }

    static func decode(from dec: inout SrxPostcardDecoder) throws -> Self {
        let epoch = try dec.readVarint()
        let stage = try dec.readString()
        let pathCount = try dec.readU16()
        let sshCount = try dec.readU16()
        let proxyCount = try dec.readU16()
        let gitPresent = try dec.readBool()
        let count = try dec.readVarint()
        guard count <= 64 else {
            throw SrxMobileError.decodeError
        }
        var accounts: [SrxHostDiscoveryAccount] = []
        accounts.reserveCapacity(Int(count))
        for _ in 0..<count {
            accounts.append(try SrxHostDiscoveryAccount.decode(from: &dec))
        }
        return Self(
            discoveryEpoch: epoch,
            probeStage: stage,
            pathEntryCount: pathCount,
            sshKeyCount: sshCount,
            proxyHintCount: proxyCount,
            gitIdentityPresent: gitPresent,
            accounts: accounts
        )
    }
}

/// Response returned by `MobileRequest::SyncHostDiscovery`.
public struct SrxHostDiscoveryUpdated: Equatable, Sendable {
    public let discoveryEpoch: UInt64
    public let accountCount: UInt64

    public init(discoveryEpoch: UInt64, accountCount: UInt64) {
        self.discoveryEpoch = discoveryEpoch
        self.accountCount = accountCount
    }
}

/// Decoded `MobileEvent` frame emitted by `srx_mobile_poll_event`.
public enum SrxMobileEvent: Equatable, Sendable {
    case lifecycleChanged(SrxLifecyclePhase)
    case approvalReady(requestId: [UInt8])
    case networkResetRequired
    case suspendedCleanly
    case quotaRevisionChanged(revision: UInt64, alertActive: Bool)
    case sessionDeltaBatch(sessionId: [UInt8], seq: UInt64, opsJson: Data)
    case terminalGridPatch(sessionId: [UInt8], rows: [SrxTerminalGridRow])
    case hostDiscoveryEpochChanged(discoveryEpoch: UInt64, accountCount: UInt16)
    case unknown(tag: UInt64, raw: Data)
}

/// Pure wire codec matching frozen tail-only `srx-mobile` `postcard` discriminants.
public enum SrxTailPostcardCodec {
    public static let reqIngestSseChunk: UInt64 = 25
    public static let reqApplyTerminalGridPatch: UInt64 = 26
    public static let reqSyncHostDiscovery: UInt64 = 39
    public static let reqGetHostDiscovery: UInt64 = 40
    public static let respSseChunkApplied: UInt64 = 21
    public static let respHostDiscoveryUpdated: UInt64 = 29
    public static let respHostDiscoveryState: UInt64 = 30

    public static let evLifecycleChanged: UInt64 = 0
    public static let evApprovalReady: UInt64 = 1
    public static let evEditorViewportUpdated: UInt64 = 2
    public static let evNetworkResetRequired: UInt64 = 3
    public static let evSuspendedCleanly: UInt64 = 4
    public static let evQuotaRevisionChanged: UInt64 = 5
    public static let evSessionDeltaBatch: UInt64 = 6
    public static let evTerminalGridPatch: UInt64 = 7
    public static let evHostDiscoveryEpochChanged: UInt64 = 14

    public static func encodeSyncHostDiscovery(_ snapshot: SrxHostDiscoverySnapshot) -> Data {
        var out = Data()
        SrxPostcardEncoder.writeVarint(reqSyncHostDiscovery, into: &out)
        snapshot.encode(into: &out)
        return out
    }

    public static func encodeGetHostDiscovery() -> Data {
        var out = Data()
        SrxPostcardEncoder.writeVarint(reqGetHostDiscovery, into: &out)
        return out
    }

    public static func decodeHostDiscoveryUpdated(_ data: Data) throws -> SrxHostDiscoveryUpdated {
        var dec = SrxPostcardDecoder(data)
        let tag = try dec.readVarint()
        guard tag == respHostDiscoveryUpdated else {
            throw SrxMobileError.decodeError
        }
        let discoveryEpoch = try dec.readVarint()
        let accountCount = try dec.readVarint()
        guard dec.isAtEnd else {
            throw SrxMobileError.decodeError
        }
        return SrxHostDiscoveryUpdated(discoveryEpoch: discoveryEpoch, accountCount: accountCount)
    }

    public static func decodeHostDiscoveryState(_ data: Data) throws -> SrxHostDiscoverySnapshot {
        var dec = SrxPostcardDecoder(data)
        let tag = try dec.readVarint()
        guard tag == respHostDiscoveryState else {
            throw SrxMobileError.decodeError
        }
        let snapshot = try SrxHostDiscoverySnapshot.decode(from: &dec)
        guard dec.isAtEnd else {
            throw SrxMobileError.decodeError
        }
        return snapshot
    }

    public static func encodeIngestSseChunk(_ chunk: Data) -> Data {
        var out = Data()
        SrxPostcardEncoder.writeVarint(reqIngestSseChunk, into: &out)
        SrxPostcardEncoder.writeBytes(chunk, into: &out)
        return out
    }

    public static func encodeApplyTerminalGridPatch(
        sessionId: [UInt8],
        rows: [SrxTerminalGridRow]
    ) throws -> Data {
        var out = Data()
        SrxPostcardEncoder.writeVarint(reqApplyTerminalGridPatch, into: &out)
        try SrxPostcardEncoder.writeFixed16(sessionId, into: &out)
        SrxPostcardEncoder.writeVarint(UInt64(rows.count), into: &out)
        for row in rows {
            row.encode(into: &out)
        }
        return out
    }

    public static func decodeSseChunkApplied(_ data: Data) throws -> SrxSseChunkApplied {
        var dec = SrxPostcardDecoder(data)
        let tag = try dec.readVarint()
        guard tag == respSseChunkApplied else {
            throw SrxMobileError.decodeError
        }
        let lastSeq = try dec.readVarint()
        let resyncRequired = try dec.readBool()
        guard dec.isAtEnd else {
            throw SrxMobileError.decodeError
        }
        return SrxSseChunkApplied(lastSeq: lastSeq, resyncRequired: resyncRequired)
    }

    public static func decodeEvent(_ data: Data) throws -> SrxMobileEvent {
        var dec = SrxPostcardDecoder(data)
        let tag = try dec.readVarint()
        switch tag {
        case evLifecycleChanged:
            let rawPhase = try dec.readU8()
            guard let phase = SrxLifecyclePhase(rawValue: rawPhase), dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .lifecycleChanged(phase)
        case evApprovalReady:
            let requestId = try dec.readFixed16()
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .approvalReady(requestId: requestId)
        case evNetworkResetRequired:
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .networkResetRequired
        case evSuspendedCleanly:
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .suspendedCleanly
        case evQuotaRevisionChanged:
            let revision = try dec.readVarint()
            let alertActive = try dec.readBool()
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .quotaRevisionChanged(revision: revision, alertActive: alertActive)
        case evSessionDeltaBatch:
            let sessionId = try dec.readFixed16()
            let seq = try dec.readVarint()
            let opsJson = try dec.readBytes()
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .sessionDeltaBatch(sessionId: sessionId, seq: seq, opsJson: opsJson)
        case evTerminalGridPatch:
            let sessionId = try dec.readFixed16()
            let count = try dec.readVarint()
            guard count <= 4_096 else {
                throw SrxMobileError.decodeError
            }
            var rows: [SrxTerminalGridRow] = []
            rows.reserveCapacity(Int(count))
            for _ in 0..<count {
                rows.append(try SrxTerminalGridRow.decode(from: &dec))
            }
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .terminalGridPatch(sessionId: sessionId, rows: rows)
        case evHostDiscoveryEpochChanged:
            let discoveryEpoch = try dec.readVarint()
            let accountCount = try dec.readU16()
            guard dec.isAtEnd else {
                throw SrxMobileError.decodeError
            }
            return .hostDiscoveryEpochChanged(
                discoveryEpoch: discoveryEpoch,
                accountCount: accountCount
            )
        default:
            return .unknown(tag: tag, raw: data)
        }
    }
}

public extension SrxMobileBridge {
    /// Forwards a raw SSE v2 chunk to `libsrx_mobile` (`MobileRequest::IngestSseChunk`).
    func ingestSseChunk(_ chunk: Data) throws -> SrxSseChunkApplied {
        let req = SrxTailPostcardCodec.encodeIngestSseChunk(chunk)
        let resp = try sendFrame(req)
        return try SrxTailPostcardCodec.decodeSseChunkApplied(resp)
    }

    /// Sends a terminal grid patch for OSC 52 stripping (`MobileRequest::ApplyTerminalGridPatch`).
    func applyTerminalGridPatch(
        sessionId: [UInt8],
        rows: [SrxTerminalGridRow]
    ) throws -> SrxSseChunkApplied {
        let req = try SrxTailPostcardCodec.encodeApplyTerminalGridPatch(
            sessionId: sessionId,
            rows: rows
        )
        let resp = try sendFrame(req)
        return try SrxTailPostcardCodec.decodeSseChunkApplied(resp)
    }

    /// Polls one pending event and decodes its `MobileEvent` variant.
    func pollDecodedEvent() throws -> SrxMobileEvent? {
        guard let raw = try pollEvent() else {
            return nil
        }
        return try SrxTailPostcardCodec.decodeEvent(raw)
    }

    /// Syncs a host discovery summary into `libsrx_mobile` (`MobileRequest::SyncHostDiscovery`).
    func syncHostDiscovery(_ snapshot: SrxHostDiscoverySnapshot) throws -> SrxHostDiscoveryUpdated {
        let req = SrxTailPostcardCodec.encodeSyncHostDiscovery(snapshot)
        let resp = try sendFrame(req)
        return try SrxTailPostcardCodec.decodeHostDiscoveryUpdated(resp)
    }

    /// Reads the stored host discovery summary from `libsrx_mobile` (`MobileRequest::GetHostDiscovery`).
    func getHostDiscovery() throws -> SrxHostDiscoverySnapshot {
        let req = SrxTailPostcardCodec.encodeGetHostDiscovery()
        let resp = try sendFrame(req)
        return try SrxTailPostcardCodec.decodeHostDiscoveryState(resp)
    }
}

/// Safe Swift wrapper around the frozen 8-symbol `srx_mobile.h` C-ABI.
public final class SrxMobileBridge: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: UInt64

    /// Returns the frozen C-ABI version integer (`1`).
    public static func abiVersion() -> UInt32 {
        srx_abi_version()
    }

    /// Creates a new opaque Rust mobile session handle.
    public init() {
        self.handle = srx_mobile_create()
    }

    deinit {
        close()
    }

    /// Returns `true` when the underlying Rust handle is open.
    public var isOpen: Bool {
        lock.lock()
        defer { lock.unlock() }
        return handle != 0
    }

    /// Destroys the Rust session handle if it is still open.
    public func close() {
        lock.lock()
        let current = handle
        handle = 0
        lock.unlock()
        if current != 0 {
            _ = srx_mobile_destroy(current)
        }
    }

    /// Sends one `postcard`-encoded `MobileRequest` frame and returns response bytes.
    public func sendFrame(_ payload: Data) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard handle != 0 else {
            throw SrxMobileError.closedHandle
        }

        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status: Int32 = payload.withUnsafeBytes { rawBuffer in
            let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress
            return srx_mobile_send_frame(handle, base, payload.count, &outPtr, &outLen)
        }
        defer {
            if let ptr = outPtr {
                srx_mobile_free_buf(ptr, outLen)
            }
        }

        if status != SRX_MOBILE_OK {
            throw mapErrorLocked(status: status)
        }
        guard let ptr = outPtr, outLen > 0 else {
            return Data()
        }
        return Data(bytes: ptr, count: outLen)
    }

    /// Polls one pending `postcard`-encoded `MobileEvent` frame, or `nil` when empty.
    public func pollEvent() throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard handle != 0 else {
            throw SrxMobileError.closedHandle
        }

        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status = srx_mobile_poll_event(handle, &outPtr, &outLen)
        defer {
            if let ptr = outPtr {
                srx_mobile_free_buf(ptr, outLen)
            }
        }

        if status != SRX_MOBILE_OK {
            throw mapErrorLocked(status: status)
        }
        guard let ptr = outPtr, outLen > 0 else {
            return nil
        }
        return Data(bytes: ptr, count: outLen)
    }

    /// Delivers a host lifecycle phase transition to the Rust core.
    public func setLifecycle(_ phase: SrxLifecyclePhase) throws {
        lock.lock()
        defer { lock.unlock() }
        guard handle != 0 else {
            throw SrxMobileError.closedHandle
        }
        let status = srx_mobile_lifecycle(handle, phase.rawValue)
        if status != SRX_MOBILE_OK {
            throw mapErrorLocked(status: status)
        }
    }

    /// Reads the last error string recorded by the Rust session handle.
    public func lastError() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return readLastErrorLocked()
    }

    private func readLastErrorLocked() -> String? {
        guard handle != 0 else {
            return nil
        }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0
        let status = srx_mobile_last_error(handle, &outPtr, &outLen)
        defer {
            if let ptr = outPtr {
                srx_mobile_free_buf(ptr, outLen)
            }
        }
        guard status == SRX_MOBILE_OK, let ptr = outPtr, outLen > 0 else {
            return nil
        }
        return String(bytes: UnsafeBufferPointer(start: ptr, count: outLen), encoding: .utf8)
    }

    private func mapErrorLocked(status: Int32) -> SrxMobileError {
        switch status {
        case SRX_MOBILE_ERR_INVALID_HANDLE:
            return .invalidHandle
        case SRX_MOBILE_ERR_INVALID_ARG:
            return .invalidArgument
        case SRX_MOBILE_ERR_DECODE:
            return .decodeError
        case SRX_MOBILE_ERR_INTERNAL:
            return .internalError(readLastErrorLocked() ?? "")
        case SRX_MOBILE_ERR_PANIC:
            return .panicInCore
        default:
            return .unknown(status)
        }
    }
}
