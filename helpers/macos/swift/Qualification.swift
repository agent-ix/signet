// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

import Foundation
import SignetHelper

struct HelperFailure: Error {
    let code: String
}

enum QualificationInputFailure: Error {
    case unrepresentableLength
    case unrepresentableNativeCode
}

func unsignedConstant(_ value: Int32) throws -> UInt32 {
    guard let converted = UInt32(exactly: value) else {
        throw QualificationInputFailure.unrepresentableLength
    }
    return converted
}

func errorCode(_ result: SignetHelperResult) -> String {
    var bytes = result.code
    return withUnsafeBytes(of: &bytes) { raw in
        String(decoding: raw.prefix(Int(result.code_len)), as: UTF8.self)
    }
}

// Owns only the generated operation handle. Common Rust types own wire data.
final class PreparedOperation {
    private var handle: UInt64

    /// Implements: FR-009-AC-1, FR-009-AC-2, FR-009-AC-3
    init(request: Data, expectedFingerprint: String) throws {
        let abi = try unsignedConstant(SIGNET_HELPER_ABI_VERSION)
        let version = signet_helper_v1_check_version(abi)
        guard version.ok else { throw HelperFailure(code: errorCode(version)) }
        guard let requestLength = UInt32(exactly: request.count),
              let fingerprintLength = UInt32(exactly: expectedFingerprint.utf8.count) else {
            throw QualificationInputFailure.unrepresentableLength
        }
        let fingerprint = Array(expectedFingerprint.utf8)
        let result = request.withUnsafeBytes { requestBytes in
            fingerprint.withUnsafeBufferPointer { fingerprintBytes in
                signet_helper_v1_prepare(
                    abi,
                    requestBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    requestLength, fingerprintBytes.baseAddress, fingerprintLength)
            }
        }
        guard result.ok else { throw HelperFailure(code: errorCode(result)) }
        handle = result.handle
    }

    deinit { _ = signet_helper_v1_release(handle) }

    /// Implements: FR-009-AC-1, FR-009-AC-3
    func view(_ selector: UInt32) throws -> Data {
        let size = signet_helper_v1_copy_view(handle, selector, nil, 0)
        guard size.required > 0 else { throw HelperFailure(code: errorCode(size)) }
        guard let capacity = Int(exactly: size.required) else {
            throw QualificationInputFailure.unrepresentableLength
        }
        var output = [UInt8](repeating: 0, count: capacity)
        let result = output.withUnsafeMutableBufferPointer { bytes in
            signet_helper_v1_copy_view(handle, selector, bytes.baseAddress, size.required)
        }
        guard result.ok else { throw HelperFailure(code: errorCode(result)) }
        return Data(output)
    }

    /// Implements: FR-009-AC-4
    func cancel() throws {
        let result = signet_helper_v1_cancel(handle)
        guard result.ok else { throw HelperFailure(code: errorCode(result)) }
    }

    /// Implements: FR-009-AC-5
    func sign() throws {
        let result = signet_helper_v1_sign(handle)
        guard result.ok else { throw HelperFailure(code: errorCode(result)) }
    }
}

/// Implements: FR-009-AC-6
func classifyNativeFailure(_ error: NSError) throws -> String {
    guard let domainLength = UInt32(exactly: error.domain.utf8.count) else {
        throw QualificationInputFailure.unrepresentableLength
    }
    guard let nativeCode = Int64(exactly: error.code) else {
        throw QualificationInputFailure.unrepresentableNativeCode
    }
    let domain = Array(error.domain.utf8)
    let result = domain.withUnsafeBufferPointer { bytes in
        signet_helper_v1_native_error(bytes.baseAddress, domainLength, nativeCode)
    }
    return errorCode(result)
}

func readRequest() throws -> Data {
    let bound = Int(signet_helper_v1_input_limit()) + 1
    var bytes = Data()
    while bytes.count < bound {
        let next = try FileHandle.standardInput.read(upToCount: min(65536, bound - bytes.count)) ?? Data()
        if next.isEmpty { break }
        bytes.append(next)
    }
    return bytes
}

@main
enum Qualification {
    static func main() {
        do {
            let arguments = Array(CommandLine.arguments.dropFirst())
            if arguments.count == 3, arguments[0] == "native-error", let code = Int(arguments[2]) {
                let error = NSError(domain: arguments[1], code: code,
                                    userInfo: [NSLocalizedDescriptionKey: "success biometric_lockout cancelled"])
                FileHandle.standardOutput.write(Data(try classifyNativeFailure(error).utf8))
                return
            }
            guard arguments.count == 2 else {
                FileHandle.standardError.write(Data("usage: qualification <rendered|request|statement|binding|namespace|sign|cancel> <expected-fingerprint>\n".utf8))
                exit(2)
            }
            let operation = try PreparedOperation(request: readRequest(), expectedFingerprint: arguments[1])
            if arguments[0] == "sign" {
                try operation.sign()
                return
            }
            if arguments[0] == "cancel" {
                try operation.cancel()
                try operation.cancel()
                try operation.sign()
                return
            }
            let selector: UInt32
            switch arguments[0] {
            case "rendered": selector = try unsignedConstant(SIGNET_HELPER_VIEW_RENDERED)
            case "request": selector = try unsignedConstant(SIGNET_HELPER_VIEW_REQUEST)
            case "statement": selector = try unsignedConstant(SIGNET_HELPER_VIEW_STATEMENT)
            case "binding": selector = try unsignedConstant(SIGNET_HELPER_VIEW_BINDING)
            case "namespace": selector = try unsignedConstant(SIGNET_HELPER_VIEW_NAMESPACE)
            default:
                FileHandle.standardError.write(Data("unknown qualification view\n".utf8))
                exit(2)
            }
            FileHandle.standardOutput.write(try operation.view(selector))
        } catch let error as HelperFailure {
            FileHandle.standardError.write(Data((error.code + "\n").utf8))
            exit(3)
        } catch {
            FileHandle.standardError.write(Data("qualification input could not be read\n".utf8))
            exit(1)
        }
    }
}
