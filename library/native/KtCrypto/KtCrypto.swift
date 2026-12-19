import CryptoKit
import Foundation

@objc(KtCrypto)
public class KtCrypto: NSObject {

    @objc(ecdh:withPublicKey:) public func ecdh(privateKeyRaw: NSData, publicKeyRaw: NSData) -> NSData? {
        guard let privateKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRaw as Data),
              let publicKey = try? P256.KeyAgreement.PublicKey(rawRepresentation: publicKeyRaw as Data),
              let sharedSecret = try? privateKey.sharedSecretFromKeyAgreement(with: publicKey) else {
            return nil
        }
        let sharedSecretData = sharedSecret.withUnsafeBytes { Data($0) }
        return sharedSecretData as NSData
    }

    @objc(sign:message:) public func sign(privateKeyRaw: NSData, message: NSData) -> NSData? {
        guard let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: privateKeyRaw as Data),
              let signature = try? privateKey.signature(for: message as Data) else {
            return nil
        }
        return signature.rawRepresentation as NSData
    }

    // nil when the key or signature is malformed (caller treats as "not verified").
    @objc(verify:message:signature:) public func verify(publicKeyRaw: NSData, message: NSData, signature: NSData) -> NSNumber? {
        guard let publicKey = try? P256.Signing.PublicKey(rawRepresentation: publicKeyRaw as Data),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature as Data) else {
            return nil
        }
        return NSNumber(value: publicKey.isValidSignature(sig, for: message as Data))
    }

    @objc(generateKeyPair) public func generateKeyPair() -> [String: NSData] {
        let privateKey = P256.Signing.PrivateKey()
        let publicKey = privateKey.publicKey
        return [
            "privateKey": privateKey.rawRepresentation as NSData,
            "publicKey": publicKey.rawRepresentation as NSData
        ]
    }

    @objc(fromPrivateKey:) public func fromPrivateKey(raw: NSData) -> [String: NSData]? {
        guard let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: raw as Data) else {
            return nil
        }
        let publicKey = privateKey.publicKey
        return [
            "privateKey": privateKey.rawRepresentation as NSData,
            "publicKey": publicKey.rawRepresentation as NSData
        ]
    }

    @objc(encodePublicKey:) public func encodePublicKey(publicKeyRaw: NSData) -> NSData? {
        guard let publicKey = try? P256.Signing.PublicKey(rawRepresentation: publicKeyRaw as Data) else {
            return nil
        }
        // SEC1 compressed (0x02/0x03 ‖ X, 33 bytes) to match the JVM/Android encoding.
        return publicKey.compressedRepresentation as NSData
    }

    @objc(encodePrivateKey:) public func encodePrivateKey(privateKeyRaw: NSData) -> NSData? {
        guard let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: privateKeyRaw as Data) else {
            return nil
        }
        return privateKey.rawRepresentation as NSData
    }

    @objc(decodePublicKey:) public func decodePublicKey(_ encodedKey: NSData) -> NSData? {
        guard let publicKey = try? P256.Signing.PublicKey(compressedRepresentation: encodedKey as Data) else {
            return nil
        }
        return publicKey.rawRepresentation as NSData
    }

    @objc public func fromRawPrivateKey(_ raw: NSData) -> NSData? {
        guard let privateKey = try? P256.Signing.PrivateKey(rawRepresentation: raw as Data) else {
            return nil
        }
        return privateKey.rawRepresentation as NSData
    }

    // combined = nonce(12) ‖ ciphertext ‖ tag(16), matching the JVM/JS wire format
    @objc(gcmEncrypt:clearText:) public func gcmEncrypt(keyRaw: NSData, clearText: NSData) -> NSData? {
        let key = SymmetricKey(data: keyRaw as Data)
        guard let sealedBox = try? AES.GCM.seal(clearText as Data, using: key),
              let combined = sealedBox.combined else {
            return nil
        }
        return combined as NSData
    }

    @objc(gcmDecrypt:cipherText:) public func gcmDecrypt(keyRaw: NSData, cipherText: NSData) -> NSData? {
        let key = SymmetricKey(data: keyRaw as Data)
        guard let sealedBox = try? AES.GCM.SealedBox(combined: cipherText as Data),
              let clearText = try? AES.GCM.open(sealedBox, using: key) else {
            return nil
        }
        return clearText as NSData
    }

    // Same layout as gcmEncrypt, with aad authenticated but not encrypted or included in the output.
    @objc(gcmEncrypt:clearText:aad:) public func gcmEncrypt(keyRaw: NSData, clearText: NSData, aad: NSData) -> NSData? {
        let key = SymmetricKey(data: keyRaw as Data)
        guard let sealedBox = try? AES.GCM.seal(clearText as Data, using: key, authenticating: aad as Data),
              let combined = sealedBox.combined else {
            return nil
        }
        return combined as NSData
    }

    // nil when the key, input or aad is wrong (including an authentication failure).
    @objc(gcmDecrypt:cipherText:aad:) public func gcmDecrypt(keyRaw: NSData, cipherText: NSData, aad: NSData) -> NSData? {
        let key = SymmetricKey(data: keyRaw as Data)
        guard let sealedBox = try? AES.GCM.SealedBox(combined: cipherText as Data),
              let clearText = try? AES.GCM.open(sealedBox, using: key, authenticating: aad as Data) else {
            return nil
        }
        return clearText as NSData
    }

    @objc(hmacSha256:data:) public func hmacSha256(keyRaw: NSData, data: NSData) -> NSData {
        let mac = HMAC<SHA256>.authenticationCode(for: data as Data, using: SymmetricKey(data: keyRaw as Data))
        return Data(mac) as NSData
    }

    // nil when length is outside 1...8160 (CryptoKit traps on it otherwise).
    @objc(hkdfSha256:salt:info:length:) public func hkdfSha256(ikm: NSData, salt: NSData, info: NSData, length: Int) -> NSData? {
        guard length >= 1, length <= 255 * 32 else {
            return nil
        }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm as Data),
            salt: salt as Data,
            info: info as Data,
            outputByteCount: length
        )
        return derived.withUnsafeBytes { Data($0) } as NSData
    }
}
