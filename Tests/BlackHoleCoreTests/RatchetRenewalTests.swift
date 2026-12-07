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
///  4. um par na 1.9.0 de verdade, que não sabe renovar, nunca recebe o que não entende — e contra
///     ele o custo é limitado;
///  5. conversa que vem da 1.9.0 (inclusive pareada) renova logo depois de atualizar.
/// Boa parte destes testes nasceu de uma revisão adversarial que plantou defeitos e viu a suíte
/// passar: cadência sem fronteira fixada, chaves de renovação previsíveis, conversas atualizadas
/// que levavam semanas para renovar. Cada um tem agora o teste que o acusa.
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
        for st in [i, r] {
            XCTAssertGreaterThanOrEqual(DoubleRatchet.postQuantumMixCount(st), 2 + renewedBy.count)
            XCTAssertLessThanOrEqual(DoubleRatchet.postQuantumMixCount(st), 3 + renewedBy.count)
        }
        // Em conversa viva alterna: nunca duas renovações seguidas na mesma direção.
        for (x, y) in zip(renewedBy, renewedBy.dropFirst()) { XCTAssertNotEqual(x, y, "direções: \(renewedBy)") }
        XCTAssertTrue(Set(sizes).isSubset(of: [base, base + advert, base + kemCt, base + advert + kemCt]), "\(Set(sizes))")
        XCTAssertGreaterThan(sizes.filter { $0 == base }.count, sizes.count / 3)
        XCTAssertGreaterThan(i.pqEpoch ?? 0, 2); XCTAssertGreaterThan(r.pqEpoch ?? 0, 2)
        XCTAssertNotNil(DoubleRatchet.postQuantumLastMix(i))
    }

    /// A fronteira exata: a chave nova nasce na PRIMEIRA cadeia em que a contagem atinge o intervalo
    /// (quem encapsulou por último, metade) — nem uma antes, nem uma depois.
    func testCadence_startsExactlyAtTheThreshold() throws {
        let p = RenewalPolicy(everyTurns: 6, everySeconds: .infinity, advertPerChain: 2)
        var (i, r) = try established()
        var boundaryHits = 0, starts = 0
        func step(_ x: inout RatchetState, _ y: inout RatchetState, _ label: String) throws {
            let threshold: UInt32 = x.pqLastEncap == true ? 3 : 6
            let pending = x.pqSeed != nil
            let turns = x.pqTurns ?? 0
            let block = try enc(label, &x, p)
            let advertised = wireBytes(block) == base + advert || wireBytes(block) == base + advert + kemCt
            if !pending {
                XCTAssertEqual(advertised, turns >= threshold, "\(label): turns=\(turns) limiar=\(threshold)")
                if turns == threshold { boundaryHits += 1 }
                if advertised { starts += 1 }
            }
            XCTAssertEqual(try dec(block, &y, p), label)
        }
        for k in 0..<60 { try step(&i, &r, "i\(k)"); try step(&r, &i, "r\(k)") }
        XCTAssertGreaterThan(starts, 6)
        XCTAssertGreaterThan(boundaryHits, 4, "a fronteira exata tem de ter sido exercitada")
    }

    /// A chave só nasce ao ABRIR uma cadeia de envio, e vai em exatamente `advertPerChain` mensagens.
    func testKeyIsBornOnlyAtChainStart_andAdvertisedOnExactlyTheFirstTwo() throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let daily = RenewalPolicy(everyTurns: .max, everySeconds: 86_400, advertPerChain: 2)
        var (i, r) = try established(now: t0)
        // Descobre quem está "de vez" (quem encapsulou por último espera 12 h).
        var a = i, b = r
        if a.pqLastEncap != true { swap(&a, &b) }
        XCTAssertEqual(a.pqLastEncap, true)

        // Abre a cadeia ANTES do prazo; o prazo vence no meio dela.
        let m0 = try enc("m0", &a, daily, now: t0.addingTimeInterval(3600))
        let m1 = try enc("m1", &a, daily, now: t0.addingTimeInterval(13 * 3600))
        let m2 = try enc("m2", &a, daily, now: t0.addingTimeInterval(14 * 3600))
        for m in [m0, m1, m2] { XCTAssertEqual(wireBytes(m), base, "chave nova não nasce no meio da cadeia") }
        XCTAssertNil(a.pqSeed)
        for (m, t) in [(m0, "m0"), (m1, "m1"), (m2, "m2")] { XCTAssertEqual(try dec(m, &b, daily, now: t0.addingTimeInterval(14 * 3600)), t) }
        XCTAssertEqual(try dec(try enc("volta", &b, daily, now: t0.addingTimeInterval(14 * 3600)), &a, daily, now: t0.addingTimeInterval(14 * 3600)), "volta")

        // Cadeia seguinte: nasce na 1ª mensagem e vai em exatamente duas.
        let t = t0.addingTimeInterval(15 * 3600)
        let chain = try (0..<5).map { try enc("n\($0)", &a, daily, now: t) }
        XCTAssertEqual(chain.map(wireBytes), [base + advert, base + advert, base, base, base])
        XCTAssertNotNil(a.pqSeed)
        _ = (i, r) = (a, b)
    }

    /// Pelo tempo: quem encapsulou por último espera METADE; o outro, o intervalo inteiro.
    func testRenewal_byTime_halfIntervalOnlyForWhoEncapsulatedLast() throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let daily = RenewalPolicy(everyTurns: .max, everySeconds: 86_400, advertPerChain: 2)
        let (i, r) = try established(now: t0)
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(i), t0)
        let (enc0, dec0) = i.pqLastEncap == true ? (i, r) : (r, i)        // encapsulador / decapsulador da última mistura
        /// O lado `st` anuncia chave nova na PRÓXIMA cadeia que abrir, passadas `h` horas? (Se ele
        /// está no meio de uma cadeia, o par manda uma mensagem antes, para a cadeia virar.)
        func advertises(_ st: RatchetState, peer: RatchetState, afterHours h: Double) throws -> Bool {
            var probe = st, other = peer
            let now = t0.addingTimeInterval(h * 3600)
            if probe.sendN != 0 { XCTAssertEqual(try dec(try enc("vira", &other, .never, now: now), &probe, daily, now: now), "vira") }
            return wireBytes(try enc("?", &probe, daily, now: now)) > base
        }
        XCTAssertFalse(try advertises(enc0, peer: dec0, afterHours: 11.9)); XCTAssertTrue(try advertises(enc0, peer: dec0, afterHours: 12))
        XCTAssertFalse(try advertises(dec0, peer: enc0, afterHours: 23.9)); XCTAssertTrue(try advertises(dec0, peer: enc0, afterHours: 24))

        // E a renovação completa, uma só, com o relógio registrado.
        var (a, b) = (enc0, dec0)
        let t = t0.addingTimeInterval(13 * 3600)
        let before = DoubleRatchet.postQuantumMixCount(a)
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("a\(k)", &a, daily, now: t), &b, daily, now: t), "a\(k)")
            XCTAssertEqual(try dec(try enc("b\(k)", &b, daily, now: t), &a, daily, now: t), "b\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(a), before + 1, "uma renovação, não uma por lado")
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(a), t); XCTAssertEqual(DoubleRatchet.postQuantumLastMix(b), t)
    }

    /// Relógio ADIANTADO na hora de uma mistura e depois corrigido: a conta do tempo daria negativo
    /// por anos. Não pode desligar a renovação.
    func testClockThatWasAhead_doesNotDisableRenewal() throws {
        let wrong = Date(timeIntervalSince1970: 1_800_000_000 + 5 * 365 * 86_400)
        let right = Date(timeIntervalSince1970: 1_800_000_000)
        let daily = RenewalPolicy(everyTurns: .max, everySeconds: 86_400, advertPerChain: 2)
        var (i, r) = try established(now: wrong)
        let before = DoubleRatchet.postQuantumMixCount(i)
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i, daily, now: right), &r, daily, now: right), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r, daily, now: right), &i, daily, now: right), "r\(k)")
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), before)
        XCTAssertEqual(DoubleRatchet.postQuantumLastMix(i), right, "e o registro volta ao relógio certo")
    }

    // MARK: - 2. O adversário que quebra DH

    /// O modelo: o adversário copia o estado de R no instante T e, dali em diante, recebe o par de
    /// ratchet que R gera a cada resposta — tudo o que quebrar DH entregaria. O que ele NÃO recebe:
    /// a aleatoriedade do KEM de R (sementes novas e encapsulamentos).
    private final class CloneWorld {
        var i: RatchetState, r: RatchetState, clone: RatchetState
        init(_ i: RatchetState, _ r: RatchetState) { self.i = i; self.r = r; self.clone = r }
        func steal() { clone = r }
        /// I envia; R recebe; o clone recebe o mesmo bloco com o par de ratchet que R acabou de gerar.
        func iToR(_ text: String, iPol: RenewalPolicy, rPol: RenewalPolicy) throws -> Bool {
            let block = try DoubleRatchet.encrypt(Data(text.utf8), state: &i, maxTokenChars: DoubleRatchet.maxTokenChars, policy: iPol)
            XCTAssertEqual(try DoubleRatchet.decrypt(block, state: &r, policy: rPol), Data(text.utf8))
            return (try? DoubleRatchet.decrypt(block, state: &clone, policy: rPol,
                                               forcedDH: (r.dhSelfPriv, r.dhSelfPub))) == Data(text.utf8)
        }
        /// R envia; o clone avança a própria cadeia de envio do mesmo jeito.
        func rToI(_ text: String, iPol: RenewalPolicy, rPol: RenewalPolicy) throws {
            _ = try? DoubleRatchet.encrypt(Data(text.utf8), state: &clone, maxTokenChars: DoubleRatchet.maxTokenChars, policy: rPol)
            let block = try DoubleRatchet.encrypt(Data(text.utf8), state: &r, maxTokenChars: DoubleRatchet.maxTokenChars, policy: rPol)
            XCTAssertEqual(try DoubleRatchet.decrypt(block, state: &i, policy: iPol), Data(text.utf8))
        }
        var mixes: Int { DoubleRatchet.postQuantumMixCount(i) }
    }
    private let every1 = RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2)
    private let every2 = RenewalPolicy(everyTurns: 2, everySeconds: .infinity, advertPerChain: 2)

    /// `renewer`: de que lado parte a renovação depois do roubo. `priorRenewals`: quantas renovações
    /// a conversa já tinha feito ANTES do roubo — as chaves seguintes também têm de ser
    /// imprevisíveis para quem tem todos os segredos clássicos (uma semente derivada do par de
    /// ratchet, por exemplo, passaria no caso sem renovações anteriores).
    private func quantumCloneScenario(renewalStartedBy renewer: String, priorRenewals: Bool) throws {
        let (i0, r0) = try established()
        let w = CloneWorld(i0, r0)
        if priorRenewals {
            for k in 0..<12 {
                _ = try w.iToR("p\(k)", iPol: every2, rPol: every2)
                try w.rToI("q\(k)", iPol: every2, rPol: every2)
            }
            XCTAssertGreaterThan(w.mixes, 5)
            // Leva a um ponto SEM chave pendente em R (roubo com chave pendente é outro teste).
            var guardCount = 0
            while w.r.pqSeed != nil || w.i.pqSeed != nil || w.r.pqPeerPub != nil || w.i.pqPeerPub != nil {
                guardCount += 1; guard guardCount < 20 else { return XCTFail("não assentou") }
                _ = try w.iToR("s\(guardCount)", iPol: .never, rPol: .never)
                try w.rToI("t\(guardCount)", iPol: .never, rPol: .never)
            }
            XCTAssertGreaterThan(w.r.pqEpoch ?? 0, 0, "R já gerou chaves de renovação antes do roubo")
        }
        w.steal()                                                 // ── roubo do estado de R ──

        // Sem renovação, o clone acompanha por quantas respostas forem: a cura clássica (DH novo a
        // cada resposta) não o alcança. É exatamente o limite que a 1.9.0 tinha.
        for k in 0..<8 {
            XCTAssertTrue(try w.iToR("i\(k)", iPol: .never, rPol: .never), "o clone tinha de seguir (rodada \(k))")
            try w.rToI("r\(k)", iPol: .never, rPol: .never)
        }
        XCTAssertEqual(w.clone.rootKey, w.r.rootKey, "premissa: com os DH em mãos o clone tem a MESMA raiz de R")

        // Agora a renovação, partindo de um dos lados.
        let iPol: RenewalPolicy = renewer == "i" ? every1 : .never
        let rPol: RenewalPolicy = renewer == "r" ? every1 : .never
        let mixes = w.mixes
        for k in 0..<6 {
            _ = try w.iToR("x\(k)", iPol: iPol, rPol: rPol)
            try w.rToI("y\(k)", iPol: iPol, rPol: rPol)
            if w.mixes > mixes, k >= 3 { break }
        }
        XCTAssertGreaterThan(w.mixes, mixes, "a renovação tinha de ter acontecido (lado \(renewer))")
        XCTAssertNotEqual(w.clone.rootKey, w.r.rootKey, "depois da renovação a raiz de R não é mais a do clone")
        for k in 0..<4 {
            XCTAssertFalse(try w.iToR("depois\(k)", iPol: .never, rPol: .never), "o clone ainda lê depois da renovação (lado \(renewer), anteriores=\(priorRenewals))")
            try w.rToI("ok\(k)", iPol: .never, rPol: .never)
        }
    }

    func testStolenStatePlusBrokenDH_lockedOutAtRenewal_peerRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "i", priorRenewals: false)
    }
    func testStolenStatePlusBrokenDH_lockedOutAtRenewal_victimRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "r", priorRenewals: false)
    }
    func testStolenStatePlusBrokenDH_laterRenewalsAreUnpredictableToo_peerRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "i", priorRenewals: true)
    }
    func testStolenStatePlusBrokenDH_laterRenewalsAreUnpredictableToo_victimRenews() throws {
        try quantumCloneScenario(renewalStartedBy: "r", priorRenewals: true)
    }

    /// O LIMITE, fixado em teste para a documentação não prometer mais: se o estado é roubado com
    /// uma chave de renovação PENDENTE (anunciada, ainda sem resposta), o ladrão tem a semente e
    /// atravessa ESSA renovação. Só a seguinte — com chave gerada depois do roubo — o deixa de fora.
    func testStolenWhileARenewalKeyIsPending_survivesThatRenewal_notTheNext() throws {
        let (i0, r0) = try established()
        let w = CloneWorld(i0, r0)
        // R anuncia uma chave nova e ainda não teve resposta.
        var guardCount = 0
        while w.r.pqSeed == nil {
            guardCount += 1; guard guardCount < 10 else { return XCTFail("R não chegou a anunciar") }
            _ = try w.iToR("a\(guardCount)", iPol: .never, rPol: every1)
            try w.rToI("b\(guardCount)", iPol: .never, rPol: every1)
        }
        w.steal()                                                 // ── roubo COM a semente pendente ──
        let mixes = DoubleRatchet.postQuantumMixCount(w.r)
        XCTAssertTrue(try w.iToR("usa a chave pendente", iPol: .never, rPol: .never), "o ladrão tem a semente: atravessa esta")
        try w.rToI("ok", iPol: .never, rPol: .never)
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(w.r), mixes, "R decapsulou com a chave que estava pendente")
        XCTAssertNil(w.r.pqSeed)
        XCTAssertEqual(w.clone.rootKey, w.r.rootKey, "limite conhecido: esta renovação não o tirou")
        // A próxima chave nasce depois do roubo.
        for k in 0..<6 {
            _ = try w.iToR("x\(k)", iPol: .never, rPol: every1)
            try w.rToI("y\(k)", iPol: .never, rPol: every1)
        }
        XCTAssertNotEqual(w.clone.rootKey, w.r.rootKey)
        XCTAssertFalse(try w.iToR("agora não", iPol: .never, rPol: .never))
    }

    /// A chave nova e o encapsulamento são aleatoriedade FRESCA, não função do estado: duas cópias
    /// idênticas, no mesmo instante, produzem sementes e textos cifrados diferentes. É o que impede
    /// quem conhece todos os segredos clássicos (dos DOIS lados) de recalcular o segredo do KEM —
    /// o cenário do clone acima só entrega os segredos de um lado.
    func testRenewalKeyAndEncapsulation_areFreshRandomness_notDerivedFromState() throws {
        let (i, r) = try established()
        var a = i, b = r
        if wireBytes(try { var probe = a; return try enc("?", &probe, every1) }()) == base { swap(&a, &b) }
        var a1 = a, a2 = a                                           // o MESMO estado, duas vezes
        let m1 = try enc("x", &a1, every1), m2 = try enc("x", &a2, every1)
        let (s1, s2) = (try XCTUnwrap(a1.pqSeed), try XCTUnwrap(a2.pqSeed))
        XCTAssertNotEqual(s1, s2, "semente de renovação repetida a partir do mesmo estado")
        for secret in [a.rootKey, a.dhSelfPriv, a.sendCK ?? Data(), a.recvCK ?? Data()] {
            XCTAssertNotEqual(s1, secret)
            XCTAssertNotEqual(s1, Data(SHA256.hash(data: secret)), "semente derivada de um segredo clássico do estado")
        }
        var b1 = b, b2 = b                                           // o MESMO receptor, duas vezes
        XCTAssertEqual(try dec(m1, &b1, .never), "x"); XCTAssertEqual(try dec(m1, &b2, .never), "x")
        XCTAssertNotNil(b1.pqCt)
        XCTAssertNotEqual(b1.pqCt, b2.pqCt, "encapsulamento repetido a partir do mesmo estado")
        XCTAssertNotEqual(b1.rootKey, b2.rootKey)
        _ = m2
    }

    // MARK: - 3. Chave usada não volta; ninguém nos faz renovar sem parar

    func testLateAdvertOfAnAlreadyUsedKey_isIgnored() throws {
        let (i, r) = try established()
        var a = i, b = r
        if wireBytes(try { var probe = a; return try enc("?", &probe, every1) }()) == base { swap(&a, &b) }
        let m0 = try enc("m0", &a, every1), m1 = try enc("m1", &a, every1)
        XCTAssertEqual(wireBytes(m0), base + advert); XCTAssertEqual(wireBytes(m1), base + advert)
        XCTAssertEqual(try dec(m1, &b, .never), "m1")                       // só a segunda chega
        let reply = try enc("resposta", &b, .never)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.2."))
        XCTAssertEqual(try dec(reply, &a, .never), "resposta")
        XCTAssertNil(a.pqSeed, "a semente foi usada e apagada")
        XCTAssertEqual(try dec(m0, &b, .never), "m0")                       // a primeira chega ATRASADA, com a mesma chave
        XCTAssertNil(b.pqPeerPub, "anúncio de época já usada não vira chave pendente")
        for k in 0..<4 {                                                    // ninguém encapsulou para semente apagada
            let x = try enc("a\(k)", &a, .never); XCTAssertTrue(x.hasPrefix("BLKH01E.1.")); XCTAssertEqual(try dec(x, &b, .never), "a\(k)")
            let y = try enc("b\(k)", &b, .never); XCTAssertTrue(y.hasPrefix("BLKH01E.1.")); XCTAssertEqual(try dec(y, &a, .never), "b\(k)")
        }
    }

    /// Um contato que anuncia chave nova a CADA cadeia não nos faz carregar texto cifrado em toda
    /// mensagem: na cadência padrão encapsulamos no máximo uma vez a cada 5 cadeias nossas.
    func testPeerAdvertisingEveryChain_cannotForceACiphertextOnEveryChain() throws {
        var (pushy, victim) = try established()
        var victimV2Chains = 0, rounds = 0
        for k in 0..<40 {
            rounds += 1
            XCTAssertEqual(try dec(try enc("p\(k)", &pushy, every1), &victim, .standard), "p\(k)")
            let reply = try enc("v\(k)", &victim, .standard)
            if reply.hasPrefix("BLKH01E.2.") { victimV2Chains += 1 }
            XCTAssertEqual(try dec(reply, &pushy, every1), "v\(k)")
        }
        XCTAssertLessThanOrEqual(victimV2Chains, rounds / 5 + 1, "o par conseguiu forçar \(victimV2Chains) cadeias com texto cifrado em \(rounds)")
        XCTAssertGreaterThanOrEqual(victimV2Chains, 3, "mas a renovação honesta continua acontecendo")
    }

    // MARK: - 4. Quem vem da 1.9.0 de verdade

    private enum Peer {
        case new(RatchetState), v190(Legacy190RatchetState)
        var state: RatchetState? { if case .new(let s) = self { return s }; return nil }
        var mixes: Int { state.map(DoubleRatchet.postQuantumMixCount) ?? -1 }
        var isNew: Bool { state != nil }
        mutating func enc(_ t: String, _ p: RenewalPolicy, now: Date = Date()) throws -> String {
            switch self {
            case .new(var s): let b = try DoubleRatchet.encrypt(Data(t.utf8), state: &s, maxTokenChars: DoubleRatchet.maxTokenChars, policy: p, now: now); self = .new(s); return b
            case .v190(var s): let b = try Legacy190DoubleRatchet.encrypt(Data(t.utf8), state: &s); self = .v190(s); return b
            }
        }
        mutating func dec(_ b: String, _ p: RenewalPolicy, now: Date = Date()) throws -> String {
            switch self {
            case .new(var s): let d = try DoubleRatchet.decrypt(b, state: &s, policy: p, now: now); self = .new(s); return String(decoding: d, as: UTF8.self)
            case .v190(var s): let d = try Legacy190DoubleRatchet.decrypt(b, state: &s); self = .v190(s); return String(decoding: d, as: UTF8.self)
            }
        }
        /// "Atualizou o app": o JSON que a 1.9.0 gravou passa a ser lido pelo núcleo novo.
        mutating func upgrade() throws {
            if case .v190(let s) = self { self = .new(try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(s))) }
        }
    }
    /// Par (iniciador, respondedor) com a versão escolhida por papel; `paired` troca as chaves X-Wing antes.
    private func mixedPair(initiatorNew: Bool, responderNew: Bool, paired: Bool = false) throws -> (Peer, Peer) {
        var (aSK, aPK) = SecureMessage.generateIdentity()
        var (bSK, bPK) = SecureMessage.generateIdentity()
        if aPK.lexicographicallyPrecedes(bPK) { swap(&aSK, &bSK); swap(&aPK, &bPK) }
        let aSeed = try XWing.generateSeed(), bSeed = try XWing.generateSeed()
        func make(_ new: Bool, _ sk: Data, _ pk: Data, _ peer: Data, _ seed: Data, _ peerSeed: Data) throws -> Peer {
            let s = paired ? seed : nil, k = paired ? try XWing.publicKey(seed: peerSeed) : nil
            return new ? .new(try DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer, pqSeed: s, peerPQPublicKey: k))
                       : .v190(try Legacy190DoubleRatchet.initialize(identityPrivateKey: sk, identityPublicKey: pk, peerIdentityPublicKey: peer, pqSeed: s, peerPQPublicKey: k))
        }
        return (try make(initiatorNew, aSK, aPK, bPK, aSeed, bSeed), try make(responderNew, bSK, bPK, aPK, bSeed, aSeed))
    }
    private func pingPong(_ i: inout Peer, _ r: inout Peer, rounds: Int, _ p: RenewalPolicy, now: Date = Date(), tag: String = "") throws {
        for k in 0..<rounds {
            XCTAssertEqual(try r.dec(try i.enc("i\(tag)\(k)", p, now: now), p, now: now), "i\(tag)\(k)")
            XCTAssertEqual(try i.dec(try r.enc("r\(tag)\(k)", p, now: now), p, now: now), "r\(tag)\(k)")
        }
    }

    /// Conversa elevada pela 1.9.0 DE VERDADE (estado gravado por ela, sem os campos da renovação),
    /// os dois atualizam: na cadência PADRÃO a primeira renovação vem logo — não depois de 20
    /// cadeias. A 1.9.0 não guardava quando foi a última mistura, então a regra do tempo não tinha
    /// de onde contar e toda conversa existente ficava semanas sem renovar.
    func testConversationFromReal190_renewsRightAfterBothUpgrade() throws {
        for paired in [false, true] {                            // pareada: a 1.9.0 deixava `pqDormant` ligado
            var (i, r) = try mixedPair(initiatorNew: false, responderNew: false, paired: paired)
            try pingPong(&i, &r, rounds: 4, .standard)
            try i.upgrade(); try r.upgrade()
            XCTAssertEqual(i.mixes, 2, "pareada=\(paired)"); XCTAssertNil(i.state?.pqMixedAt)
            if paired { XCTAssertEqual(i.state?.pqDormant, true, "premissa: a 1.9.0 pareada deixa a marca") }
            try pingPong(&i, &r, rounds: 3, .standard, tag: "u")
            XCTAssertGreaterThanOrEqual(i.mixes, 3, "pareada=\(paired): atualizou e não renovou em 3 idas e voltas")
            XCTAssertNotNil(i.state?.pqMixedAt)
            try pingPong(&i, &r, rounds: 30, .standard, tag: "v")
            XCTAssertGreaterThanOrEqual(i.mixes, 5, "pareada=\(paired): e segue renovando na cadência")
        }
    }

    /// Conversa pareada nascida no núcleo novo também renova (o pareamento dispensa o anúncio
    /// INICIAL, não a renovação).
    func testPairedConversation_renews() throws {
        var (i, r) = try mixedPair(initiatorNew: true, responderNew: true, paired: true)
        try pingPong(&i, &r, rounds: 20, fast)
        XCTAssertGreaterThan(i.mixes, 5)
        XCTAssertLessThanOrEqual(abs(i.mixes - r.mixes), 1)
    }

    /// Par que fica na 1.9.0, com rajadas de 3 mensagens por vez (o caso em que "ele pode não ter
    /// visto o anúncio" valeria para sempre): nunca recebe um segundo texto cifrado, tudo chega, e
    /// o anúncio de renovação é LIMITADO — duas tentativas seguidas e depois uma a cada 10 cadeias.
    func testRealPeerStayingOn190_costIsBounded_andNothingBreaks() throws {
        for initiatorNew in [true, false] {
            var (i, r) = try mixedPair(initiatorNew: initiatorNew, responderNew: !initiatorNew)
            var adverts = 0, lateV2 = 0, turns = 0
            for k in 0..<120 {
                for (fromI) in [true, false] {
                    turns += 1
                    for j in 0..<3 {
                        let text = "\(fromI ? "i" : "r")\(k).\(j)"
                        let block = fromI ? try i.enc(text, .standard) : try r.enc(text, .standard)
                        let senderIsNew = fromI ? i.isNew : r.isNew
                        if senderIsNew, k >= 3 {
                            if wireBytes(block) != base { adverts += 1 }
                            if block.hasPrefix("BLKH01E.2.") { lateV2 += 1 }
                        }
                        XCTAssertEqual(fromI ? try r.dec(block, .standard) : try i.dec(block, .standard), text, "iniciador novo=\(initiatorNew)")
                    }
                }
            }
            XCTAssertEqual(lateV2, 0, "segundo texto cifrado enviado a uma 1.9.0")
            XCTAssertGreaterThan(adverts, 0, "o lado novo tem de tentar")
            XCTAssertLessThanOrEqual(adverts, 2 * 2 + (120 / 10 + 1) * 2, "anúncios demais para quem não renova: \(adverts) em 120 cadeias")
            XCTAssertEqual((i.isNew ? i : r).mixes, 2)

            try i.upgrade(); try r.upgrade()                    // ── o par atualizou ──
            try pingPong(&i, &r, rounds: 15, .standard, tag: "u")
            XCTAssertGreaterThan(i.mixes, 2, "depois da atualização a renovação tinha de engrenar")
        }
    }

    // MARK: - 5. Freio

    func testKillSwitch_duringRenewal_neverCostsAMessage() throws {
        var (i, r) = try established()
        var blocks: [(String, String)] = []
        for k in 0..<24 {
            if k == 3 { DoubleRatchet.setPostQuantum(false, state: &i) }
            if k == 9 { DoubleRatchet.setPostQuantum(false, state: &r) }
            if k == 16 { DoubleRatchet.setPostQuantum(true, state: &i); DoubleRatchet.setPostQuantum(true, state: &r) }
            let a = try enc("i\(k)", &i, every2); XCTAssertEqual(try dec(a, &r, every2), "i\(k)")
            let b = try enc("r\(k)", &r, every2); XCTAssertEqual(try dec(b, &i, every2), "r\(k)")
            blocks.append((a, b))
        }
        // Com os dois desligados (rodadas 12–15) não há anúncio nem texto cifrado novo.
        for (a, b) in blocks[12...15] { XCTAssertEqual(wireBytes(a), base); XCTAssertEqual(wireBytes(b), base) }
        let mid = DoubleRatchet.postQuantumMixCount(i)
        for k in 0..<8 {
            XCTAssertEqual(try dec(try enc("fi\(k)", &i, every2), &r, every2), "fi\(k)")
            XCTAssertEqual(try dec(try enc("fr\(k)", &r, every2), &i, every2), "fr\(k)")
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), mid, "religado, volta a renovar")
    }
}
