import Foundation

/// The address and the 20-character code shown on the PC (docs/design/apps-v1.md section 2).
enum PairingCode {
    private static let alphabet = Array("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")

    static func valid(_ code: String) -> Bool { code.count == 20 && code.allSatisfy(alphabet.contains) }

    /// "ip:port" for a private address, or nil. The app never talks to a public address.
    static func address(_ typed: String) -> String? {
        let halves = typed.trimmingCharacters(in: .whitespaces).split(separator: ":", omittingEmptySubsequences: false)
        guard halves.count <= 2 else { return nil }
        func number(_ text: Substring, _ limit: Int) -> Int? {
            guard !text.isEmpty, text.count <= 5, text.allSatisfy({ $0.isASCII && $0.isNumber }), let n = Int(text), n <= limit else { return nil }
            return n
        }
        let part = halves[0].split(separator: ".", omittingEmptySubsequences: false).compactMap { number($0, 255) }
        guard part.count == 4, halves[0].filter({ $0 == "." }).count == 3 else { return nil }
        guard let port = halves.count == 1 ? 8443 : number(halves[1], 65535), port > 0 else { return nil }
        let local = part[0] == 10 || (part[0] == 192 && part[1] == 168) || (part[0] == 172 && (16...31).contains(part[1]))
        return local ? part.map(String.init).joined(separator: ".") + ":\(port)" : nil
    }

    /// First 12 characters of a certificate fingerprint: 60 bits, most significant bit first.
    static func prefix(_ fingerprint: Data) -> String {
        let bytes = [UInt8](fingerprint)
        var text = ""
        for index in 0..<12 {
            var value = 0
            for position in (index * 5)..<(index * 5 + 5) {
                let shifted: UInt8 = bytes[position / 8] >> UInt8(7 - position % 8)
                value = value * 2 + Int(shifted & 1)
            }
            text.append(alphabet[value])
        }
        return text
    }
}
