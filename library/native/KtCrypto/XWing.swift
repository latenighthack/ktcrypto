import CryptoKit
import Foundation

// X-Wing (CryptoKit XWingMLKEM768X25519, iOS 26 / macOS 26) and AES-256-GCM with an explicit nonce, for
// ktcrypto's HPKE. Every method returns nil on failure (never traps); on older OS versions the X-Wing
// methods return nil and isSupported() is false.
@objc(KtCryptoXWing)
public class KtCryptoXWing: NSObject {

    @objc public func isSupported() -> Bool {
        if #available(iOS 26.0, macOS 26.0, *) {
            return true
        }
        return false
    }

    // 1216-byte public key for a 32-byte seed.
    @objc(publicKeyFromSeed:) public func publicKey(seed: NSData) -> NSData? {
        guard #available(iOS 26.0, macOS 26.0, *),
              let privateKey = try? XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed as Data, publicKey: nil) else {
            return nil
        }
        return privateKey.publicKey.rawRepresentation as NSData
    }

    // ["sharedSecret": 32 bytes, "ciphertext": 1120 bytes]
    @objc(encapsulate:) public func encapsulate(publicKey: NSData) -> [String: NSData]? {
        guard #available(iOS 26.0, macOS 26.0, *),
              let key = try? XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey as Data),
              let result = try? key.encapsulate() else {
            return nil
        }
        return [
            "sharedSecret": result.sharedSecret.withUnsafeBytes { Data($0) } as NSData,
            "ciphertext": result.encapsulated as NSData,
        ]
    }

    @objc(decapsulate:ciphertext:) public func decapsulate(seed: NSData, ciphertext: NSData) -> NSData? {
        guard #available(iOS 26.0, macOS 26.0, *),
              let privateKey = try? XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed as Data, publicKey: nil),
              let secret = try? privateKey.decapsulate(ciphertext as Data) else {
            return nil
        }
        return secret.withUnsafeBytes { Data($0) } as NSData
    }

    // ciphertext ‖ tag(16)
    @objc(gcmSeal:nonce:aad:plaintext:) public func gcmSeal(key: NSData, nonce: NSData, aad: NSData, plaintext: NSData) -> NSData? {
        guard let gcmNonce = try? AES.GCM.Nonce(data: nonce as Data),
              let box = try? AES.GCM.seal(plaintext as Data, using: SymmetricKey(data: key as Data), nonce: gcmNonce, authenticating: aad as Data) else {
            return nil
        }
        return (box.ciphertext + box.tag) as NSData
    }

    // Opens ciphertext ‖ tag(16); nil if authentication fails.
    @objc(gcmOpen:nonce:aad:ciphertext:) public func gcmOpen(key: NSData, nonce: NSData, aad: NSData, ciphertext: NSData) -> NSData? {
        let data = ciphertext as Data
        guard data.count >= 16,
              let gcmNonce = try? AES.GCM.Nonce(data: nonce as Data),
              let box = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: data.prefix(data.count - 16), tag: data.suffix(16)),
              let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: key as Data), authenticating: aad as Data) else {
            return nil
        }
        return plaintext as NSData
    }
}
