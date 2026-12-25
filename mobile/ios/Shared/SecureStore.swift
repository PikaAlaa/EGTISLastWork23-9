import Foundation
import Security

/// Pairing details in the Keychain, on this device only, shared by the app and its share extension. Messages are never saved.
enum SecureStore {
    private static func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "eg.etis.phone", kSecAttrAccount as String: name]
    }

    static func get(_ name: String) -> String {
        var wanted = query(name); wanted[kSecReturnData as String] = true
        var found: CFTypeRef?
        guard SecItemCopyMatching(wanted as CFDictionary, &found) == errSecSuccess, let data = found as? Data else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    static func put(_ name: String, _ value: String) throws {
        SecItemDelete(query(name) as CFDictionary)
        if value.isEmpty { return }
        var item = query(name)
        item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw Failure(code: "service_unavailable") }
    }

    static func forget() { try? put("token", ""); try? put("pin", "") }
}
