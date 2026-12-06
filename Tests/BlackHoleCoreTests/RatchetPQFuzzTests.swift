import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Entrada hostil nos formatos NOVOS: bloco v1 com a chave anunciada, bloco v2 com o texto cifrado
/// do KEM, e a área de extensão. O FuzzTests já prova "falha fechada" para o v1 clássico; aqui o
/// mesmo rigor para o que a 1.9.0 acrescentou: nenhum byte trocado abre, nenhuma tentativa mexe no
/// estado, nada derruba o processo.
final class RatchetPQFuzzTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    private func pair() throws -> (i: RatchetState, r: RatchetState) {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        let a = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK)
        let b = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK)
        return a.sendCK != nil ? (a, b) : (b, a)
    }
    private func payload(_ block: String) -> Data {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!
    }
    private func armor(_ p: Data, _ label: String) -> String {
        "BLKH01E.\(label)." + p.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// (bloco bom, estado de quem vai receber, rótulo) para os dois formatos novos.
    private func subjects() throws -> [(name: String, block: String, receiver: RatchetState, label: String, text: String)] {
        var (i, r) = try pair()
        let v1ext = try DoubleRatchet.encrypt(Data("v1 com anúncio".utf8), state: &i)        // i → r
        let rBefore = r
        _ = try DoubleRatchet.decrypt(v1ext, state: &r)
        let v2 = try DoubleRatchet.encrypt(Data("v2 com ct e anúncio".utf8), state: &r)       // r → i
        XCTAssertTrue(v2.hasPrefix("BLKH01E.2."))
        return [("v1+anúncio", v1ext, rBefore, "1", "v1 com anúncio"), ("v2", v2, i, "2", "v2 com ct e anúncio")]
    }

    func testByteFlip_everyPosition_failsClosed_stateIntact() throws {
        for s in try subjects() {
            let base = payload(s.block)
            for at in 0..<base.count {
                var bad = base; bad[at] ^= 0xFF
                var probe = s.receiver
                XCTAssertThrowsError(try DoubleRatchet.decrypt(armor(bad, s.label), state: &probe), "\(s.name): flip do byte \(at) abriu")
                XCTAssertEqual(probe, s.receiver, "\(s.name): flip do byte \(at) mexeu no estado")
            }
            // Um bit só, nas regiões que a 1.9.0 acrescentou (versão, ct do KEM, fim do cabeçalho).
            for at in [4, 45, 46, 600, 1132, 1164] where at < base.count {
                for bit in 0..<8 {
                    var bad = base; bad[at] ^= UInt8(1 << bit)
                    var probe = s.receiver
                    XCTAssertThrowsError(try DoubleRatchet.decrypt(armor(bad, s.label), state: &probe), "\(s.name): bit \(bit) do byte \(at)")
                    XCTAssertEqual(probe, s.receiver)
                }
            }
            var real = s.receiver
            XCTAssertEqual(try DoubleRatchet.decrypt(s.block, state: &real), Data(s.text.utf8), "\(s.name): o bloco bom ainda abre")
        }
    }

    func testTruncationAndExtension_everyLength_failsClosed() throws {
        for s in try subjects() {
            let base = payload(s.block)
            for n in 0..<base.count {
                var probe = s.receiver
                XCTAssertThrowsError(try DoubleRatchet.decrypt(armor(base.prefix(n), s.label), state: &probe), "\(s.name): truncado em \(n)")
                XCTAssertEqual(probe, s.receiver)
            }
            for extra in [1, 16, 255, 256, 4096] {
                var probe = s.receiver
                XCTAssertThrowsError(try DoubleRatchet.decrypt(armor(base + Data(count: extra), s.label), state: &probe), "\(s.name): +\(extra) bytes")
                XCTAssertEqual(probe, s.receiver)
            }
        }
    }

    /// Mutações aleatórias (semente fixa): trocar, cortar, duplicar e embaralhar pedaços. Nunca
    /// derruba, nunca devolve texto que não seja o original, nunca mexe no estado ao recusar.
    func testRandomMutations_neverCrash_neverWrongPlaintext() throws {
        var seed: UInt64 = 0xB1AC_401E
        func rnd(_ n: Int) -> Int {
            seed = seed &* 6364136223846793005 &+ 1442695040888963407
            return Int((seed >> 33) % UInt64(n))
        }
        for s in try subjects() {
            let base = payload(s.block)
            for _ in 0..<4_000 {
                var m = base
                switch rnd(6) {
                case 0: for _ in 0...rnd(4) { m[rnd(m.count)] = UInt8(rnd(256)) }
                case 1: let a = rnd(m.count), n = rnd(64) + 1; m.removeSubrange(a..<min(m.count, a + n))
                case 2: let a = rnd(m.count), n = rnd(64) + 1; m.insert(contentsOf: m[a..<min(m.count, a + n)], at: rnd(m.count))
                case 3: let a = rnd(m.count - 33), b = rnd(m.count - 33); let t = Data(m[a..<(a + 32)]); m.replaceSubrange(a..<(a + 32), with: m[b..<(b + 32)]); m.replaceSubrange(b..<(b + 32), with: t)
                case 4: m[4] = UInt8(rnd(6))                                    // versão do cabeçalho
                default: m = Data(m.prefix(rnd(m.count))) + Data((0..<rnd(200)).map { _ in UInt8(rnd(256)) })
                }
                for label in ["1", "2"] {
                    var probe = s.receiver
                    if let out = try? DoubleRatchet.decrypt(armor(m, label), state: &probe) {
                        XCTAssertEqual(m, base, "\(s.name): bloco mutado abriu")
                        XCTAssertEqual(out, Data(s.text.utf8))
                    } else {
                        XCTAssertEqual(probe, s.receiver, "\(s.name): recusa mexeu no estado")
                    }
                }
            }
        }
    }

    /// O parser da área de extensão, direto: é dado de um par AUTENTICADO, mas par autenticado
    /// também pode ser hostil. Nunca lança, nunca lê fora, nunca trava.
    func testExtensionParser_hostileInputs() {
        let key = Data(repeating: 7, count: XWing.publicKeyLength)
        let good = DoubleRatchet.extRecord(type: 0x01, value: key)
        XCTAssertEqual(good.count, 4 + 1216)

        // Bem formado, seguido dos zeros do padding.
        var recs = DoubleRatchet.extRecords(good + Data(count: 60))
        XCTAssertEqual(recs.count, 1); XCTAssertEqual(recs.first?.type, 0x01); XCTAssertEqual(recs.first?.value, key)
        // Só zeros (mensagem de cliente antigo), vazio, um byte.
        XCTAssertTrue(DoubleRatchet.extRecords(Data(count: 252)).isEmpty)
        XCTAssertTrue(DoubleRatchet.extRecords(Data()).isEmpty)
        XCTAssertTrue(DoubleRatchet.extRecords(Data([0xB1])).isEmpty)
        // Tamanho declarado maior que o que existe (0xFFFF), marcador sozinho no fim, registro truncado.
        XCTAssertTrue(DoubleRatchet.extRecords(Data([0xB1, 0x01, 0xFF, 0xFF]) + Data(count: 100)).isEmpty)
        XCTAssertTrue(DoubleRatchet.extRecords(good.dropLast()).isEmpty)
        XCTAssertEqual(DoubleRatchet.extRecords(good + Data([0xB1])).count, 1)
        XCTAssertEqual(DoubleRatchet.extRecords(good + Data([0xB1, 0x09, 0x00])).count, 1)
        // Tipo desconhecido é PULADO, e o que vem depois ainda é lido (compatibilidade para a frente).
        let unknown = DoubleRatchet.extRecord(type: 0x7E, value: Data(repeating: 1, count: 33))
        recs = DoubleRatchet.extRecords(unknown + good + Data(count: 10))
        XCTAssertEqual(recs.map(\.type), [0x7E, 0x01]); XCTAssertEqual(recs.last?.value, key)
        // Não começa com o marcador → nada (não procura registro no meio de lixo).
        XCTAssertTrue(DoubleRatchet.extRecords(Data([0x00]) + good).isEmpty)
        XCTAssertTrue(DoubleRatchet.extRecords(Data([0xB0]) + good).isEmpty)
        // Enchente de registros vazios: termina, e rápido.
        let flood = Data((0..<60_000).flatMap { _ in [UInt8(0xB1), 0x05, 0x00, 0x00] })
        let t0 = Date()
        XCTAssertEqual(DoubleRatchet.extRecords(flood).count, 60_000)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2.0)
        // Bytes aleatórios começando pelo marcador: nunca derruba.
        var seed: UInt64 = 99
        for _ in 0..<5_000 {
            let n = Int((seed >> 40) % 300); var d = Data([0xB1])
            for _ in 0..<n { seed = seed &* 6364136223846793005 &+ 1442695040888963407; d.append(UInt8(truncatingIfNeeded: seed >> 33)) }
            for r in DoubleRatchet.extRecords(d) { XCTAssertLessThanOrEqual(r.value.count, d.count) }
        }
    }
}
