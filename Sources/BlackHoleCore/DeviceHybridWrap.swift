import Foundation
import CryptoKit

/// Camada PÓS-QUÂNTICA do fator-dispositivo: um segundo embrulho, por FORA do clássico.
///
/// O fator-dispositivo é o que impede levar o cofre para outra máquina e testar códigos lá. No
/// aparelho ele é uma chave P-256 do Secure Enclave — clássica. Quem copiasse o disco hoje e, anos
/// depois, quebrasse o P-256, tiraria essa camada e ficaria só com o código para adivinhar. Esta
/// camada cobre o embrulho clássico com um KEM pós-quântico (ML-KEM-768, FIPS 203) cuja chave
/// privada também não sai do aparelho. HÍBRIDO por construção: para chegar ao que está dentro é
/// preciso desfazer as DUAS camadas, então adotar isto não deixa ninguém pior do que estava.
///
/// ================== FORMATO v1 — CONGELADO ==================
///   blob  = marker 0x48 ('H') | version(1) = 1 | ct(1088) | AEAD.combined
///   ct    = texto cifrado do ML-KEM-768 encapsulado para a chave do aparelho
///   K     = HKDF-SHA256(ikm = segredo do KEM, salt = ct, info = "BLKH01E/device-pq-v1") [32 bytes]
///   AEAD  = ChaCha20-Poly1305(embrulho clássico, key = K, aad = marker | version | ct)
///           `combined` = nonce(12) | ciphertext | tag(16)
/// O texto claro do AEAD é o embrulho clássico INTEIRO, como o keystore o produz (com o marcador
/// dele). Qualquer mudança neste layout exige `version` novo.
/// ============================================================
///
/// Este arquivo só fixa o formato. QUEM guarda a chave (Secure Enclave no aparelho, software nos
/// testes) entra pelas duas funções passadas a `seal` e `open` — o núcleo não vê a chave privada.
///
/// **Migração sem código.** Como a camada vai por fora, atualizar um embrulho antigo é cobrir os
/// bytes que já estão no disco: nenhum segredo é aberto, o código do cofre não é pedido, e todos
/// os slots de um envelope (o real, o falso, o lixo) passam juntos — nada os distingue depois.
public enum DeviceHybridWrap {
    public static let marker: UInt8 = 0x48          // 'H'
    public static let version: UInt8 = 1
    public static let ciphertextLength = 1088       // ML-KEM-768
    public static let publicKeyLength = 1184
    public static let sharedSecretLength = 32
    /// marker + version + ct + nonce + tag: o menor blob possível (embrulho clássico vazio).
    public static let overhead = 2 + ciphertextLength + 12 + 16

    private static let info = Data("BLKH01E/device-pq-v1".utf8)

    public enum HybridError: Error, Equatable {
        case malformed      // não é um blob desta camada (marcador, versão ou tamanho)
        case authentication // o KEM devolveu outro segredo ou o blob foi alterado
        case keyUnavailable // quem guarda a chave não conseguiu encapsular ou decapsular
    }

    /// Este blob é desta camada? Só olha o cabeçalho e o tamanho; não prova que abre.
    public static func isHybrid(_ blob: Data) -> Bool {
        blob.count >= overhead && blob[blob.startIndex] == marker && blob[blob.startIndex + 1] == version
    }

    /// Cobre `classical` (o embrulho clássico inteiro). `encapsulate` devolve o segredo e o texto
    /// cifrado de UMA encapsulação nova para a chave do aparelho.
    public static func seal(_ classical: Data,
                            encapsulate: () throws -> (sharedSecret: SymmetricKey, ciphertext: Data)) throws -> Data {
        let r: (sharedSecret: SymmetricKey, ciphertext: Data)
        do { r = try encapsulate() } catch { throw HybridError.keyUnavailable }
        guard r.ciphertext.count == ciphertextLength,
              r.sharedSecret.bitCount == sharedSecretLength * 8 else { throw HybridError.keyUnavailable }
        let head = Data([marker, version]) + r.ciphertext
        let sealed = try AEAD.seal(classical, key: key(r.sharedSecret, ciphertext: r.ciphertext), aad: head)
        return head + sealed
    }

    /// Tira esta camada e devolve o embrulho clássico. `decapsulate` recebe o texto cifrado do KEM.
    /// Texto cifrado alterado não faz o ML-KEM lançar (rejeição implícita): sai outro segredo, e é
    /// o AEAD que acusa — por isso `.authentication` cobre os dois casos.
    public static func open(_ blob: Data, decapsulate: (Data) throws -> SymmetricKey) throws -> Data {
        guard isHybrid(blob) else { throw HybridError.malformed }
        let b = Data(blob)   // índices a partir de 0
        let ct = b.subdata(in: 2..<(2 + ciphertextLength))
        let ss: SymmetricKey
        do { ss = try decapsulate(ct) } catch { throw HybridError.keyUnavailable }
        guard ss.bitCount == sharedSecretLength * 8 else { throw HybridError.keyUnavailable }
        guard let classical = AEAD.open(b.subdata(in: (2 + ciphertextLength)..<b.count),
                                        key: key(ss, ciphertext: ct),
                                        aad: b.subdata(in: 0..<(2 + ciphertextLength))) else {
            throw HybridError.authentication
        }
        return classical
    }

    private static func key(_ sharedSecret: SymmetricKey, ciphertext: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: sharedSecret, salt: ciphertext, info: info,
                               outputByteCount: 32)
    }
}

// MARK: - Atalhos para uma chave ML-KEM-768 do CryptoKit (software ou Secure Enclave)

@available(iOS 26.0, macOS 26.0, *)
public extension DeviceHybridWrap {
    /// Cobre `classical` para a chave pública do aparelho.
    static func seal(_ classical: Data, to publicKey: MLKEM768.PublicKey) throws -> Data {
        try seal(classical) {
            let r = try publicKey.encapsulate()
            return (r.sharedSecret, r.encapsulated)
        }
    }

    /// Abre com qualquer chave privada ML-KEM-768 do CryptoKit — a do Secure Enclave
    /// (`SecureEnclave.MLKEM768.PrivateKey`) ou uma de software, nos testes.
    static func open<K: KEMPrivateKey>(_ blob: Data, with privateKey: K) throws -> Data {
        try open(blob) { try privateKey.decapsulate($0) }
    }
}
