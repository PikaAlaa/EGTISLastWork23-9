import CryptoKit
import Foundation

struct Failure: Error { let code: String }

/// HTTPS to the paired PC. The certificate is checked against the pairing code or the saved pin, before anything is sent.
final class PcClient: NSObject, URLSessionDelegate, URLSessionTaskDelegate {
    private let accepts: (Data) -> Bool
    private(set) var seen: Data?
    private var refused = false

    private init(accepts: @escaping (Data) -> Bool) { self.accepts = accepts }

    static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    static func pair(address: String, code: String) async throws -> (token: String, pin: String) {
        let client = PcClient { PairingCode.prefix($0) == String(code.prefix(12)) }
        let answer = try await client.send(address, "POST", "/phone/v1/pair", nil, ["secret": String(code.suffix(8))])
        guard let token = answer["token"] as? String, token.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let seen = client.seen else { throw Failure(code: "service_unavailable") }
        return (token, hex(seen))
    }

    static func request(address: String, pin: String, token: String, _ method: String, _ path: String, _ body: [String: Any]? = nil) async throws -> [String: Any] {
        try await PcClient { hex($0) == pin }.send(address, method, path, token, body)
    }

    private func send(_ address: String, _ method: String, _ path: String, _ token: String?, _ body: [String: Any]?) async throws -> [String: Any] {
        guard let url = URL(string: "https://\(address)\(path)") else { throw Failure(code: "bad_address") }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.connectionProxyDictionary = [:]
        configuration.timeoutIntervalForRequest = 40
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        do {
            let (data, response) = try await session.data(for: request)
            let answer = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            guard let answer else { throw Failure(code: "service_unavailable") }
            if (response as? HTTPURLResponse)?.statusCode == 200 { return answer }
            throw Failure(code: answer["error"] as? String ?? "service_unavailable")
        } catch let failure as Failure { throw failure
        } catch { throw Failure(code: refused ? "wrong_certificate" : "offline") }
    }

    // The certificate is self-signed on the PC, so no public authority can vouch for it. The pin replaces that check and is stricter.
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = challenge.protectionSpace.serverTrust,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else { return (.cancelAuthenticationChallenge, nil) }
        let fingerprint = Data(SHA256.hash(data: SecCertificateCopyData(leaf) as Data))
        guard accepts(fingerprint) else { refused = true; return (.cancelAuthenticationChallenge, nil) }
        seen = fingerprint
        return (.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest) async -> URLRequest? { nil }
}
