import CryptoKit
import XCTest
@testable import ETIS

final class PairingCodeTests: XCTestCase {
    func testOnlyPrivateAddressesAreAccepted() {
        XCTAssertEqual(PairingCode.address(" 192.168.1.20 "), "192.168.1.20:8443")
        XCTAssertEqual(PairingCode.address("10.0.2.2:9000"), "10.0.2.2:9000")
        for bad in ["8.8.8.8", "192.168.1.300", "172.32.0.1", "example.com", "192.168.1.2/x", "192.168.1.2:99999", "192.168.1.2:", ""] { XCTAssertNil(PairingCode.address(bad), bad) }
    }
    func testCodeAlphabetHasNoLookalikes() {
        XCTAssertTrue(PairingCode.valid("23456789ABCDEFGHJKLM"))
        XCTAssertFalse(PairingCode.valid("0OI1ABCDEFGHJKLMNPQR")); XCTAssertFalse(PairingCode.valid("ABC"))
    }
    func testPrefixMatchesThePcEncoding() {
        XCTAssertEqual(PairingCode.prefix(Data(SHA256.hash(data: Data("etis".utf8)))), "47ZNMFMUZAUT")
    }
    func testKeychainKeepsAndForgetsThePairing() throws {
        try SecureStore.put("token", "abc"); XCTAssertEqual(SecureStore.get("token"), "abc")
        SecureStore.forget(); XCTAssertEqual(SecureStore.get("token"), "")
    }
}
