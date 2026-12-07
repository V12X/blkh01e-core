import XCTest
import CryptoKit
@testable import BlackHoleCore

/// RENOVAÇÃO da chave pós-quântica ao longo da conversa (1.10.0).
///
/// A elevação inicial fecha "colher agora, decifrar depois". O que ela NÃO fecha: quem rouba o
/// estado da conversa e consegue quebrar DH acompanha para sempre, porque a cura do Double Ratchet
/// vem só de DH novo. A renovação mistura, de tempos em tempos, um segredo do KEM NOVO na raiz.
/// O que estes testes fixam:
///  1. ela acontece na cadência, alterna de direção e custa pouco;
///  2. um adversário com o estado roubado E os segredos de DH de cada passo segue a conversa até
///     a renovação — e a perde ali (é o teste que dá sentido ao recurso);
///  3. chave já usada não é reusada (a semente dela não existe mais);
///  4. um par na 1.9.0 de verdade, que não sabe renovar, nunca recebe o que não entende.
final class RatchetRenewalTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    private let fast = RenewalPolicy(everyTurns: 4, everySeconds: .infinity, advertPerChain: 2)
    private let base = 329, advert = 1280, kemCt = 1120

    private func pair() throws -> (i: RatchetState, r: RatchetState) {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        let a = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK)
        let b = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK)
        return a.sendCK != nil ? (a, b) : (b, a)
    }
    private func enc(_ s: String, _ st: inout RatchetState, _ policy: RenewalPolicy, now: Date = Date()) throws -> String {
        try DoubleRatchet.encrypt(Data(s.utf8), state: &st, maxTokenChars: DoubleRatchet.maxTokenChars, policy: policy, now: now)
    }
    private func dec(_ b: String, _ st: inout RatchetState, _ policy: RenewalPolicy, now: Date = Date()) throws -> String {
        String(decoding: try DoubleRatchet.decrypt(b, state: &st, policy: policy, now: now), as: UTF8.self)
    }
    private func wireBytes(_ block: String) -> Int {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!.count
    }
    /// Elevação inicial completa, sem renovação, num instante escolhido.
    private func established(now: Date = Date()) throws -> (i: RatchetState, r: RatchetState) {
        var (i, r) = try pair()
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i, .never, now: now), &r, .never, now: now), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r, .never, now: now), &i, .never, now: now), "r\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(i), 2); XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r), 2)
        XCTAssertNil(i.pqSeed); XCTAssertNil(r.pqSeed)
        return (i, r)
    }

    // MARK: - 1. Cadência, alternância, custo

    func testRenewal_happensOnSchedule_alternatesDirections_costsLittle() throws {
        var (i, r) = try established()
        var renewedBy: [String] = []          // quem ENVIOU cada cadeia de renovação (o encapsulador)
        var sizes: [Int] = []
        for k in 0..<60 {
            let a = try enc("i\(k)", &i, fast); XCTAssertEqual(try dec(a, &r, fast), "i\(k)")
            let b = try enc("r\(k)", &r, fast); XCTAssertEqual(try dec(b, &i, fast), "r\(k)")
            if a.hasPrefix("BLKH01E.2.") { renewedBy.append("i") }
            if b.hasPrefix("BLKH01E.2.") { renewedBy.append("r") }
            sizes += [wireBytes(a), wireBytes(b)]
        }
        XCTAssertGreaterThanOrEqual(renewedBy.count, 12, "em 60 idas e voltas, a cada ~2 cadeias por direção: \(renewedBy)")
        // Cada cadeia v2 vista é uma mistura; quem encapsula conta ao abrir a cadeia, então um lado
        // pode estar uma à frente (a que ainda não enviou nada).
        for st in [i, r] {
            XCTAssertGreaterThanOrEqual(DoubleRatchet.postQuantumMixCount(st), 2 + renewedBy.count)
            XCTAssertLessThanOrEqual(DoubleRatchet.postQuantumMixCount(st), 3 + renewedBy.count)
        }
        // Alterna: nunca duas renovações seguidas na mesma direção.
        for (x, y) in zip(renewedBy, renewedBy.dropFirst()) { XCTAssertNotEqual(x, y, "direções: \(renewedBy)") }
        // Custo: só três tamanhos existem, e a maioria das mensagens é do tamanho de sempre.
        XCTAssertTrue(Set(sizes).isSubset(of: [base, base + advert, base + kemCt, base + advert + kemCt]), "\(Set(sizes))")
        XCTAssertGreaterThan(sizes.filter { $0 == base }.count, sizes.count / 3)
        XCTAssertGreaterThan(i.pqEpoch ?? 0, 2); XCTAssertGreaterThan(r.pqEpoch ?? 0, 2)
        XCTAssertNotNil(DoubleRatchet.postQuantumLastMix(i))
    }

    func testRenewal_byTime_whenTheConversationIsSlow() throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let daily = RenewalPolicy(everyTurns: .max, everySeconds: 86_400, advertPerChain: 2)
        var (i, r) = try established(now: t0)
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(i), t0)

        // 1 h depois: nada.
        let t1 = t0.addingTimeInterval(3600)
        XCTAssertEqual(wireBytes(try enc("a", &i, daily, now: t1)), base)
        XCTAssertEqual(wireBytes(try enc("b", &r, daily, now: t1)), base)
        var (i2, r2) = try established(now: t0)                  // conversa nova: aqueles dois envios não foram entregues

        // 13 h depois: quem encapsulou por último (espera metade = 12 h) abre a cadeia anunciando.
        let t2 = t0.addingTimeInterval(13 * 3600)
        let mixesBefore = DoubleRatchet.postQuantumMixCount(i2)
        var sawAdvert = false
        for k in 0..<3 {
            let a = try enc("i\(k)", &i2, daily, now: t2); sawAdvert = sawAdvert || wireBytes(a) > base
            XCTAssertEqual(try dec(a, &r2, daily, now: t2), "i\(k)")
            let b = try enc("r\(k)", &r2, daily, now: t2); sawAdvert = sawAdvert || wireBytes(b) > base
            XCTAssertEqual(try dec(b, &i2, daily, now: t2), "r\(k)")
        }
        XCTAssertTrue(sawAdvert)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(i2), mixesBefore + 1, "uma renovação, não uma por lado")
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(i2), t2)
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(r2), t2)
    }

    // MARK: - 2. O adversário que quebra DH

    /// O modelo: o adversário copia o estado de R no instante T e, dali em diante, recebe o par de
    /// ratchet que R gera a cada resposta — tudo o que quebrar DH entregaria. O que ele NÃO recebe:
    /// a aleatoriedade do KEM de R (sementes novas e encapsulamentos).
    /// `renewer`: de que lado parte a renovação. Nos dois casos a conversa tem de se curar.
    private func quantumCloneScenario(renewalStartedBy renewer: String) throws {
        var (i, r) = try established()
        var clone = r                                             // ── roubo do estado de R ──

        /// R recebe; o clone recebe o mesmo bloco com o par de ratchet que R acabou de gerar.
        func deliverToR(_ block: String, expect: String, _ policy: RenewalPolicy) throws -> Bool {
            XCTAssertEqual(try dec(block, &r, policy), expect)
            return (try? DoubleRatchet.decrypt(block, state: &clone, policy: policy,
                                               forcedDH: (r.dhSelfPriv, r.dhSelfPub))) == Data(expect.utf8)
        }
        /// R envia; o clone avança a própria cadeia de envio do mesmo jeito.
        func sendFromR(_ text: String, _ policy: RenewalPolicy) throws -> String {
            _ = try? enc(text, &clone, policy)
            return try enc(text, &r, policy)
        }

        // Sem renovação, o clone acompanha por quantas respostas forem: a cura clássica (DH novo a
        // cada resposta) não o alcança. É exatamente o limite que a 1.9.0 tinha.
        for k in 0..<8 {
            XCTAssertTrue(try deliverToR(try enc("i\(k)", &i, .never), expect: "i\(k)", .never), "o clone tinha de seguir (rodada \(k))")
            XCTAssertEqual(try dec(try sendFromR("r\(k)", .never), &i, .never), "r\(k)")
        }
        XCTAssertEqual(clone.rootKey, r.rootKey, "premissa: com os DH em mãos o clone tem a MESMA raiz de R")

        // Agora a renovação, partindo de um dos lados.
        let iPol: RenewalPolicy = renewer == "i" ? RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2) : .never
        let rPol: RenewalPolicy = renewer == "r" ? RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2) : .never
        let mixes = DoubleRatchet.postQuantumMixCount(i)
        var followed: [Bool] = []
        for k in 0..<6 {
            followed.append(try deliverToR(try enc("x\(k)", &i, iPol), expect: "x\(k)", rPol))
            XCTAssertEqual(try dec(try sendFromR("y\(k)", rPol), &i, iPol), "y\(k)")
            if DoubleRatchet.postQuantumMixCount(i) > mixes, k >= 3 { break }
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), mixes, "a renovação tinha de ter acontecido (lado \(renewer))")
        XCTAssertNotEqual(clone.rootKey, r.rootKey, "depois da renovação a raiz de R não é mais a do clone")
        // Depois dela, nada do que I envia abre no clone — nem com os DH de R entregues.
        for k in 0..<4 {
            let block = try enc("depois\(k)", &i, .never)
            XCTAssertFalse(try deliverToR(block, expect: "depois\(k)", .never), "o clone ainda lê depois da renovação (lado \(renewer))")
            XCTAssertEqual(try dec(try sendFromR("ok\(k)", .never), &i, .never), "ok\(k)")
        }
        XCTAssertFalse(followed.isEmpty)
    }

    func testStolenStatePlusBrokenDH_followsUntilRenewal_thenIsLockedOut_peerRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "i")
    }
    func testStolenStatePlusBrokenDH_followsUntilRenewal_thenIsLockedOut_victimRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "r")
    }

    // MARK: - 3. Chave usada não volta

    func testLateAdvertOfAnAlreadyUsedKey_isIgnored() throws {
        var (i, r) = try established()
        let every = RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2)
        // Acha quem anuncia primeiro (quem encapsulou por último) e chama de "a".
        var a = i, b = r
        if wireBytes(try { var probe = a; return try enc("?", &probe, every) }()) == base { swap(&a, &b) }
        let m0 = try enc("m0", &a, every), m1 = try enc("m1", &a, every)
        XCTAssertEqual(wireBytes(m0), base + advert); XCTAssertEqual(wireBytes(m1), base + advert)
        XCTAssertEqual(try dec(m1, &b, .never), "m1")                       // só a segunda chega
        let reply = try enc("resposta", &b, .never)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.2."))
        XCTAssertEqual(try dec(reply, &a, .never), "resposta")
        XCTAssertNil(a.pqSeed, "a semente foi usada e apagada")
        XCTAssertEqual(try dec(m0, &b, .never), "m0")                       // a primeira chega ATRASADA, com a mesma chave
        XCTAssertNil(b.pqPeerPub, "anúncio de época já usada não vira chave pendente")
        for k in 0..<4 {                                                    // e a conversa segue: ninguém encapsulou para semente apagada
            let x = try enc("a\(k)", &a, .never); XCTAssertTrue(x.hasPrefix("BLKH01E.1.")); XCTAssertEqual(try dec(x, &b, .never), "a\(k)")
            let y = try enc("b\(k)", &b, .never); XCTAssertTrue(y.hasPrefix("BLKH01E.1.")); XCTAssertEqual(try dec(y, &a, .never), "b\(k)")
        }
    }

    // MARK: - 4. Estados e versões anteriores

    /// Conversa já elevada, gravada pela 1.9.0 (sem nenhum campo da renovação): abre, conta as
    /// misturas pelas marcas e renova.
    func testStateWrittenBy190_keepsGoing_andRenews() throws {
        let (i0, r0) = try established()
        func strip(_ st: RatchetState) throws -> RatchetState {
            var obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(st)) as! [String: Any]
            for k in ["pqEpoch", "pqPeerEpoch", "pqPeerUsed", "pqTurns", "pqLastEncap", "pqMixedAt", "pqMixes"] { obj.removeValue(forKey: k) }
            return try JSONDecoder().decode(RatchetState.self, from: JSONSerialization.data(withJSONObject: obj))
        }
        var i = try strip(i0), r = try strip(r0)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(i), 2)
        XCTAssertNil(DoubleRatchet.postQuantumLastMix(i))
        for k in 0..<12 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i, fast), &r, fast), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r, fast), &i, fast), "r\(k)")
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), 3)
        XCTAssertLessThanOrEqual(abs(DoubleRatchet.postQuantumMixCount(i) - DoubleRatchet.postQuantumMixCount(r)), 1)
    }

    private enum Peer {
        case new(RatchetState), v190(Legacy190RatchetState)
        var mixes: Int { if case .new(let s) = self { return DoubleRatchet.postQuantumMixCount(s) }; return -1 }
        var isNew: Bool { if case .new = self { return true }; return false }
        mutating func enc(_ t: String, _ p: RenewalPolicy) throws -> String {
            switch self {
            case .new(var s): let b = try DoubleRatchet.encrypt(Data(t.utf8), state: &s, maxTokenChars: DoubleRatchet.maxTokenChars, policy: p); self = .new(s); return b
            case .v190(var s): let b = try Legacy190DoubleRatchet.encrypt(Data(t.utf8), state: &s); self = .v190(s); return b
            }
        }
        mutating func dec(_ b: String, _ p: RenewalPolicy) throws -> String {
            switch self {
            case .new(var s): let d = try DoubleRatchet.decrypt(b, state: &s, policy: p); self = .new(s); return String(decoding: d, as: UTF8.self)
            case .v190(var s): let d = try Legacy190DoubleRatchet.decrypt(b, state: &s); self = .v190(s); return String(decoding: d, as: UTF8.self)
            }
        }
        mutating func upgrade() throws {
            if case .v190(let s) = self { self = .new(try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(s))) }
        }
    }
    private func mixedPair(initiatorNew: Bool) throws -> (Peer, Peer) {
        var (aSK, aPK) = SecureMessage.generateIdentity()
        var (bSK, bPK) = SecureMessage.generateIdentity()
        if aPK.lexicographicallyPrecedes(bPK) { swap(&aSK, &bSK); swap(&aPK, &bPK) }
        func make(_ new: Bool, _ sk: Data, _ pk: Data, _ peer: Data) throws -> Peer {
            new ? .new(try DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer))
                : .v190(try Legacy190DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer))
        }
        return (try make(initiatorNew, aSK, aPK, bPK), try make(!initiatorNew, bSK, bPK, aPK))
    }

    /// Par na 1.9.0 DE VERDADE: faz a elevação inicial, mas não sabe renovar. O lado novo tenta,
    /// não tem eco, e silencia — sem nunca mandar um segundo texto cifrado (que a 1.9.0 recusaria).
    /// Quando o par atualiza, a renovação começa sozinha.
    func testRealPeerOn190_neverReceivesWhatItCannotRead_andRenewalStartsAfterItUpgrades() throws {
        let every = RenewalPolicy(everyTurns: 2, everySeconds: .infinity, advertPerChain: 2)
        for initiatorNew in [true, false] {
            var (i, r) = try mixedPair(initiatorNew: initiatorNew)
            var newToOld: [String] = []
            for k in 0..<40 {
                let a = try i.enc("i\(k)", every); XCTAssertEqual(try r.dec(a, every), "i\(k)", "iniciador novo=\(initiatorNew), rodada \(k)")
                let b = try r.enc("r\(k)", every); XCTAssertEqual(try i.dec(b, every), "r\(k)", "iniciador novo=\(initiatorNew), rodada \(k)")
                newToOld.append(i.isNew ? a : b)
            }
            let new = i.isNew ? i : r
            XCTAssertEqual(new.mixes, 2, "com a 1.9.0 a conversa fica na mistura inicial")
            // v2 só nas cadeias da elevação inicial (as primeiras); depois, nunca mais.
            XCTAssertTrue(newToOld.dropFirst(4).allSatisfy { $0.hasPrefix("BLKH01E.1.") }, "segundo texto cifrado enviado a uma 1.9.0")
            // E o anúncio de renovação não fica sendo mandado para sempre.
            XCTAssertTrue(newToOld.suffix(20).allSatisfy { wireBytes($0) == base }, "anúncio de renovação sem fim para quem não renova")

            try i.upgrade(); try r.upgrade()                    // ── o par atualizou ──
            for k in 0..<20 {
                XCTAssertEqual(try r.dec(try i.enc("i\(k)", every), every), "i\(k)")
                XCTAssertEqual(try i.dec(try r.enc("r\(k)", every), every), "r\(k)")
            }
            XCTAssertGreaterThan(i.mixes, 4, "depois da atualização a renovação tinha de engrenar")
            XCTAssertLessThanOrEqual(abs(i.mixes - r.mixes), 1)
        }
    }

    // MARK: - 5. Freio

    func testKillSwitch_duringRenewal_neverCostsAMessage() throws {
        let every = RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2)
        var (i, r) = try established()
        var blocks: [(String, String)] = []
        for k in 0..<20 {
            if k == 3 { DoubleRatchet.setPostQuantum(false, state: &i) }
            if k == 9 { DoubleRatchet.setPostQuantum(false, state: &r) }
            if k == 14 { DoubleRatchet.setPostQuantum(true, state: &i); DoubleRatchet.setPostQuantum(true, state: &r) }
            let a = try enc("i\(k)", &i, every); XCTAssertEqual(try dec(a, &r, every), "i\(k)")
            let b = try enc("r\(k)", &r, every); XCTAssertEqual(try dec(b, &i, every), "r\(k)")
            blocks.append((a, b))
        }
        // Com os dois desligados (rodadas 10–13) não há anúncio nem texto cifrado novo.
        for (a, b) in blocks[11...13] { XCTAssertEqual(wireBytes(a), base); XCTAssertEqual(wireBytes(b), base) }
        let mid = DoubleRatchet.postQuantumMixCount(i)
        for k in 0..<6 {
            XCTAssertEqual(try dec(try enc("fi\(k)", &i, every), &r, every), "fi\(k)")
            XCTAssertEqual(try dec(try enc("fr\(k)", &r, every), &i, every), "fr\(k)")
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), mid, "religado, volta a renovar")
    }
}
