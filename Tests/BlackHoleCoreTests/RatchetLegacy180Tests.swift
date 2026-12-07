import XCTest
import CryptoKit
@testable import BlackHoleCore

/// O núcleo novo contra o ratchet 1.8.0 DE VERDADE (cópia congelada em Legacy180Ratchet.swift), no
/// mesmo processo e a cada `swift test`. Um "cliente antigo" simulado com `postQuantum: false` não
/// serve para isto: ele é código novo e sabe ler v2; o 1.8.0 real lança `unsupportedVersion`.
/// O que fica fixado:
///  • tudo o que o novo envia a um 1.8.0 abre lá (inclusive as mensagens com a chave anunciada);
///  • nunca sai v2 para quem não anunciou chave;
///  • o estado gravado pelo 1.8.0 abre no núcleo novo no meio da conversa, e ela eleva.
final class RatchetLegacy180Tests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    private enum Side {
        case new(RatchetState)
        case old(Legacy180RatchetState)
        /// Cadência da renovação do lado novo. `.never` onde o teste confere tamanho em regime.
        nonisolated(unsafe) static var policy = RenewalPolicy.never

        var isOld: Bool { if case .old = self { return true }; return false }
        var newState: RatchetState? { if case .new(let s) = self { return s }; return nil }

        mutating func enc(_ text: String) throws -> String {
            switch self {
            case .new(var s):
                let b = try DoubleRatchet.encrypt(Data(text.utf8), state: &s, maxTokenChars: DoubleRatchet.maxTokenChars, policy: Self.policy)
                self = .new(s); return b
            case .old(var s): let b = try Legacy180DoubleRatchet.encrypt(Data(text.utf8), state: &s); self = .old(s); return b
            }
        }
        mutating func dec(_ block: String) throws -> String {
            switch self {
            case .new(var s): let p = try DoubleRatchet.decrypt(block, state: &s, policy: Self.policy); self = .new(s); return String(decoding: p, as: UTF8.self)
            case .old(var s): let p = try Legacy180DoubleRatchet.decrypt(block, state: &s); self = .old(s); return String(decoding: p, as: UTF8.self)
            }
        }
        /// "Atualizou o app": o JSON que o 1.8.0 gravou passa a ser lido pelo núcleo novo.
        mutating func upgrade() throws {
            guard case .old(let s) = self else { return }
            self = .new(try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(s)))
        }
    }

    private func lexLess(_ a: Data, _ b: Data) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }
    private func makePair(initiatorOld: Bool, responderOld: Bool) throws -> (Side, Side) {
        var (aSK, aPK) = SecureMessage.generateIdentity()
        var (bSK, bPK) = SecureMessage.generateIdentity()
        if lexLess(aPK, bPK) { swap(&aSK, &bSK); swap(&aPK, &bPK) }          // a = iniciador
        func side(_ old: Bool, _ sk: Data, _ pk: Data, _ peer: Data) throws -> Side {
            old ? .old(try Legacy180DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer))
                : .new(try DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer))
        }
        return (try side(initiatorOld, aSK, aPK, bPK), try side(responderOld, bSK, bPK, aPK))
    }
    private func wireBytes(_ block: String) -> Int {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!.count
    }

    func testNewInitiator_realOldResponder() throws {
        var (i, r) = try makePair(initiatorOld: false, responderOld: true)
        let m0 = try i.enc("a0"), m1 = try i.enc("a1"), m2 = try i.enc("a2")
        XCTAssertEqual(wireBytes(m0), 329 + 1280, "o novo anuncia a chave")
        XCTAssertEqual(try r.dec(m2), "a2")                    // o 1.8.0 lê, fora de ordem inclusive
        XCTAssertEqual(try r.dec(m0), "a0")
        XCTAssertEqual(try i.dec(try r.enc("b0")), "b0")
        XCTAssertEqual(try r.dec(m1), "a1")
        for k in 0..<4 {
            let a = try i.enc("i\(k)")
            XCTAssertTrue(a.hasPrefix("BLKH01E.1."), "v2 para cliente antigo")
            XCTAssertEqual(wireBytes(a), 329, "depois da 1ª resposta sem elevar, o novo silencia")
            XCTAssertEqual(try r.dec(a), "i\(k)")
            XCTAssertEqual(try i.dec(try r.enc("r\(k)")), "r\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i.newState!), .classical)
    }

    func testRealOldInitiator_newResponder() throws {
        var (i, r) = try makePair(initiatorOld: true, responderOld: false)
        XCTAssertEqual(try r.dec(try i.enc("a")), "a")
        let reply = try r.enc("b")
        XCTAssertTrue(reply.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(wireBytes(reply), 329 + 1280)
        XCTAssertEqual(try i.dec(reply), "b")
        for k in 0..<4 {
            XCTAssertEqual(try r.dec(try i.enc("i\(k)")), "i\(k)")
            let b = try r.enc("r\(k)")
            XCTAssertTrue(b.hasPrefix("BLKH01E.1.")); XCTAssertEqual(wireBytes(b), 329)
            XCTAssertEqual(try i.dec(b), "r\(k)")
        }
    }

    /// O 1.8.0 de verdade recusa v2 — é por isso que v2 só pode ir a quem anunciou chave.
    func testRealOld_rejectsV2() throws {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        var x = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK)
        var y = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK)
        if x.sendCK == nil { swap(&x, &y) }
        _ = try DoubleRatchet.decrypt(try DoubleRatchet.encrypt(Data("a".utf8), state: &x), state: &y)
        let v2 = try DoubleRatchet.encrypt(Data("b".utf8), state: &y)
        XCTAssertTrue(v2.hasPrefix("BLKH01E.2."))
        // um 1.8.0 qualquer (o estado nem importa: a recusa é no parse)
        var legacy = try Legacy180DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK)
        XCTAssertThrowsError(try Legacy180DoubleRatchet.decrypt(v2, state: &legacy)) {
            XCTAssertEqual($0 as? Legacy180RatchetError, .unsupportedVersion)
        }
    }

    /// O leitor 1.9.0 abre blocos maiores do que qualquer remetente publicado emite; o 1.8.0 não.
    /// É por isso que o ENVIO continua no teto antigo: aumentar o tamanho das mensagens só funciona
    /// na ordem "primeiro todos leem, depois alguém envia".
    func testNewReader_opensBlocksAboveTheSendCeiling_realOldReaderDoesNot() throws {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        var i = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK)
        var r = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK)
        var (rSK, rPK, iPK) = (bSK, bPK, aPK)
        if i.sendCK == nil { swap(&i, &r); (rSK, rPK, iPK) = (aSK, aPK, bPK) }
        var legacy = try Legacy180DoubleRatchet.initialize(identityPrivateKey: rSK, identityPublicKey: rPK, peerIdentityPublicKey: iPK)

        let big = Data((0..<(5 * 1024 * 1024)).map { UInt8(truncatingIfNeeded: $0 &* 31) })     // 5 MiB
        // A API pública recusa (o par pode ser antigo) e não gasta a cadeia…
        let before = i
        XCTAssertThrowsError(try DoubleRatchet.encrypt(big, state: &i)) { XCTAssertEqual($0 as? RatchetError, .tooLarge) }
        XCTAssertEqual(i, before)
        // …mas um bloco desse tamanho, quando existir, o leitor novo abre e o 1.8.0 não.
        let block = try DoubleRatchet.encrypt(big, state: &i, maxTokenChars: DoubleRatchet.maxReadTokenChars)
        XCTAssertGreaterThan(block.utf8.count, DoubleRatchet.maxTokenChars)
        XCTAssertTrue(DoubleRatchet.isRatchetMessage(block))
        XCTAssertThrowsError(try Legacy180DoubleRatchet.decrypt(block, state: &legacy)) {
            XCTAssertEqual($0 as? Legacy180RatchetError, .malformed)
        }
        XCTAssertEqual(try DoubleRatchet.decrypt(block, state: &r), big)

        // O teto de leitura continua existindo (anti-DoS): acima de 8 MiB nem é reconhecido.
        let huge = "BLKH01E.1." + String(repeating: "A", count: DoubleRatchet.maxReadTokenChars)
        XCTAssertFalse(DoubleRatchet.isRatchetMessage(huge))
        XCTAssertThrowsError(try DoubleRatchet.decrypt(huge, state: &r)) { XCTAssertEqual($0 as? RatchetError, .malformed) }
        // E as mensagens avulsas (modos 1 e 2) seguem no teto de sempre.
        XCTAssertNil(SecureMessage.extractToken(from: "BLKH01E.1." + String(repeating: "A", count: 1_048_576)))
    }

    private struct RNG {
        var s: UInt64
        mutating func next() -> UInt64 {
            s &+= 0x9E3779B97F4A7C15
            var z = s
            z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
            z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
            return z ^ (z >> 31)
        }
        mutating func int(_ n: Int) -> Int { Int(next() % UInt64(n)) }
    }

    /// Agendas aleatórias com um 1.8.0 real de um lado (ou dos dois), perda e reordenação, e o lado
    /// antigo atualizando num passo sorteado. Toda mensagem entregue abre; enquanto o destinatário
    /// for antigo, nada do que chega a ele é v2; quando os dois são novos, a conversa eleva.
    func testRandomSchedules_withRealOldPeer_andMidConversationUpgrade() throws {
        try randomSchedules(seeds: 1...90, policy: .never)
    }

    /// As mesmas agendas com a renovação agressiva do lado novo: enquanto o par é 1.8.0 nada muda
    /// para ele; depois que os dois atualizam, a conversa eleva e segue renovando.
    func testRandomSchedules_withRealOldPeer_andAggressiveRenewalAfterUpgrade() throws {
        try randomSchedules(seeds: 400...460, policy: RenewalPolicy(everyTurns: 3, everySeconds: .infinity, advertPerChain: 2))
    }

    private func randomSchedules(seeds: ClosedRange<Int>, policy: RenewalPolicy) throws {
        Side.policy = policy
        defer { Side.policy = .never }
        for seed in seeds {
            var rng = RNG(s: UInt64(seed) &* 7919)
            let arrangement = seed % 3
            var (i, r) = try makePair(initiatorOld: arrangement != 1, responderOld: arrangement != 0)
            var toR: [(String, String)] = [], toI: [(String, String)] = []
            let upgradeAt = 20 + rng.int(160), secondUpgradeAt = upgradeAt + rng.int(60)
            var n = 0

            func deliver(_ q: inout [(String, String)], _ to: inout Side, _ rng: inout RNG) throws {
                guard !q.isEmpty else { return }
                let (block, expected) = q.remove(at: rng.int(10) < 6 ? 0 : rng.int(min(q.count, 4)))
                if rng.int(25) == 0 { return }
                if to.isOld { XCTAssertTrue(block.hasPrefix("BLKH01E.1."), "v2 chegou a um 1.8.0, semente \(seed)") }
                XCTAssertEqual(try to.dec(block), expected, "semente \(seed)")
            }
            for step in 0..<260 {
                n += 1
                if step == upgradeAt { if i.isOld { try i.upgrade() } else { try r.upgrade() } }
                if step == secondUpgradeAt { try i.upgrade(); try r.upgrade() }
                switch rng.int(10) {
                case 0..<3: toR.append((try i.enc("i\(n)"), "i\(n)"))
                case 3..<6: if let b = try? r.enc("r\(n)") { toI.append((b, "r\(n)")) }
                case 6..<8: try deliver(&toR, &r, &rng)
                default: try deliver(&toI, &i, &rng)
                }
                while toR.count > 8 { try deliver(&toR, &r, &rng) }
                while toI.count > 8 { try deliver(&toI, &i, &rng) }
            }
            while !toR.isEmpty { try deliver(&toR, &r, &rng) }
            while !toI.isEmpty { try deliver(&toI, &i, &rng) }
            for k in 0..<4 {
                XCTAssertEqual(try r.dec(try i.enc("fi\(k)")), "fi\(k)", "semente \(seed)")
                XCTAssertEqual(try i.dec(try r.enc("fr\(k)")), "fr\(k)", "semente \(seed)")
            }
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(i.newState!), .established, "semente \(seed)")
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(r.newState!), .established, "semente \(seed)")
            if policy == .never { XCTAssertEqual(wireBytes(try i.enc("x")), 329, "semente \(seed)") }
        }
    }
}
