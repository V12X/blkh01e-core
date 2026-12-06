import Foundation
import CryptoKit

/// X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem): o KEM HÍBRIDO do caminho
/// pós-quântico. Híbrido = se o ML-KEM cair, o X25519 ainda segura; adotar isto não pode deixar
/// ninguém pior do que estava. Usa a implementação NATIVA do CryptoKit — nenhuma dependência nova
/// e nenhuma cripto própria: este arquivo só fixa tamanhos e converte tipos.
///
/// Disponível a partir de iOS 26 / macOS 26. O pacote segue compilando em pisos menores; quem
/// chama testa `XWing.isAvailable` e, sem ele, a conversa simplesmente continua clássica.
public enum XWing {
    public static let seedLength = 32
    public static let publicKeyLength = 1216      // pk_ML-KEM(1184) ‖ pk_X25519(32)
    public static let ciphertextLength = 1120     // ct_ML-KEM(1088) ‖ ct_X25519(32)
    public static let sharedSecretLength = 32

    public enum XWingError: Error, Equatable { case unavailable, malformed }

    /// O sistema tem X-Wing? (iOS 26+/macOS 26+). Sem isto, nenhuma função abaixo funciona.
    public static var isAvailable: Bool {
        if #available(iOS 26.0, macOS 26.0, *) { return true }
        return false
    }

    /// Semente nova (32 bytes): é a chave privada inteira (o par sai dela, de forma determinística).
    /// No ratchet ela é DESTA conversa e é apagada depois de decapsular uma vez; nunca sai do aparelho.
    public static func generateSeed() throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XWingError.unavailable }
        return try XWingMLKEM768X25519.PrivateKey.generate().seedRepresentation
    }

    /// Chave pública (1216 bytes) derivada da semente. Determinística: mesma semente, mesma chave.
    public static func publicKey(seed: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XWingError.unavailable }
        guard seed.count == seedLength else { throw XWingError.malformed }
        return try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            .publicKey.rawRepresentation
    }

    /// Encapsula para `publicKey`: devolve o segredo (32) e o texto cifrado (1120) que vai no fio.
    static func encapsulate(to publicKey: Data) throws -> (sharedSecret: Data, ciphertext: Data) {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XWingError.unavailable }
        guard publicKey.count == publicKeyLength else { throw XWingError.malformed }
        let pk = try XWingMLKEM768X25519.PublicKey(rawRepresentation: publicKey)
        let r = try pk.encapsulate()
        return (r.sharedSecret.withUnsafeBytes { Data($0) }, r.encapsulated)
    }

    /// Decapsula com a semente. Texto cifrado adulterado NÃO lança (rejeição implícita do ML-KEM):
    /// devolve um segredo diferente, e é o AEAD da mensagem que acusa.
    static func decapsulate(_ ciphertext: Data, seed: Data) throws -> Data {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XWingError.unavailable }
        guard ciphertext.count == ciphertextLength, seed.count == seedLength else { throw XWingError.malformed }
        let sk = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
        return try sk.decapsulate(ciphertext).withUnsafeBytes { Data($0) }
    }
}
