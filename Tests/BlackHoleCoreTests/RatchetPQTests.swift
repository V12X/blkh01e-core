import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Elevação pós-quântica do ratchet (fio v2 + área de extensão do v1). O que estes testes fixam:
///  1. a conversa eleva SOZINHA, na primeira resposta, e o custo em bytes é de uma vez só;
///  2. nada disso quebra a entrega — par clássico, atualização no meio da conversa, perda,
///     fora de ordem, freio de emergência, agendas aleatórias;
///  3. sem o segredo do KEM a cadeia elevada NÃO abre, mesmo com todo o material clássico em mãos
///     (é isso que "colher agora, decifrar depois" precisa encontrar);
///  4. a semente do KEM some do estado depois de usada.
final class RatchetPQTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    // MARK: - Apoio

    /// Par (iniciador, respondedor) com o PQ ligado/desligado por PAPEL. `false` é o cliente antigo.
    private func makePair(initiatorPQ: Bool = true, responderPQ: Bool = true)
        -> (initiator: RatchetState, responder: RatchetState) {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        let aIsInitiator = lexLess(bPK, aPK)
        let a = try! DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK,
                                              postQuantum: aIsInitiator ? initiatorPQ : responderPQ)
        let b = try! DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK,
                                              postQuantum: aIsInitiator ? responderPQ : initiatorPQ)
        return aIsInitiator ? (a, b) : (b, a)
    }
    private func lexLess(_ a: Data, _ b: Data) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }
    /// Sem renovação por padrão: estes testes fixam a elevação INICIAL e o tamanho em regime. A
    /// renovação tem a sua suíte (RatchetRenewalTests) e a sua agenda aleatória aqui embaixo.
    private func enc(_ s: String, _ st: inout RatchetState, policy: RenewalPolicy = .never) throws -> String {
        try DoubleRatchet.encrypt(Data(s.utf8), state: &st, maxTokenChars: DoubleRatchet.maxTokenChars, policy: policy)
    }
    private func dec(_ block: String, _ st: inout RatchetState, policy: RenewalPolicy = .never) throws -> String {
        String(decoding: try DoubleRatchet.decrypt(block, state: &st, policy: policy), as: UTF8.self)
    }
    /// Bytes do payload (depois do base64url) — é o que de fato trafega.
    private func wireBytes(_ block: String) -> Int {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!.count
    }
    private func payload(_ block: String) -> Data {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!
    }
    private func armor(_ payload: Data, version: Int) -> String {
        "BLKH01E.\(version)." + payload.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private let base = 45 + 12 + 256 + 16          // mensagem curta v1 sem extensão: 329 bytes
    private let advert = 1280                      // registro da chave (4 + 1216) arredondado a 256
    private let kemCt = 1120                       // texto cifrado no cabeçalho v2

    // MARK: - 1. O caminho feliz

    func testElevation_happensOnFirstReply_andCostIsOneTime() throws {
        var (i, r) = makePair()
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .classical)

        // i → r: ainda v1; a chave de i vai DENTRO do AEAD.
        let m1 = try enc("oi", &i)
        XCTAssertTrue(m1.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(wireBytes(m1), base + advert)
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .classical)
        XCTAssertEqual(try dec(m1, &r), "oi")
        // r já elevou a direção dele: o que r ENVIAR está protegido; o que chega ainda é a cadeia velha de i.
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .outbound)

        // r → i: PRIMEIRA resposta já é v2 (carrega o texto cifrado) e anuncia a chave de r.
        let m2 = try enc("olá", &r)
        XCTAssertTrue(m2.hasPrefix("BLKH01E.2."))
        XCTAssertTrue(DoubleRatchet.isRatchetMessage(m2))
        XCTAssertEqual(wireBytes(m2), base + kemCt + advert)
        XCTAssertEqual(try dec(m2, &i), "olá")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
        XCTAssertNil(i.pqSeed, "semente de i usada uma vez e apagada")

        // i → r: v2 (elevação da direção de i), sem anúncio (r já elevou para i).
        let m3 = try enc("tudo bem?", &i)
        XCTAssertTrue(m3.hasPrefix("BLKH01E.2."))
        XCTAssertEqual(wireBytes(m3), base + kemCt)
        XCTAssertEqual(try dec(m3, &r), "tudo bem?")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        XCTAssertNil(r.pqSeed, "semente de r usada uma vez e apagada")

        // Dali em diante: v1, tamanho de sempre, nenhum material de KEM no estado.
        for k in 0..<4 {
            let a = try enc("r\(k)", &r); XCTAssertEqual(try dec(a, &i), "r\(k)")
            let b = try enc("i\(k)", &i); XCTAssertEqual(try dec(b, &r), "i\(k)")
            for blk in [a, b] {
                XCTAssertTrue(blk.hasPrefix("BLKH01E.1."))
                XCTAssertEqual(wireBytes(blk), base)
            }
        }
        for st in [i, r] {
            XCTAssertNil(st.pqSeed); XCTAssertNil(st.pqPeerPub); XCTAssertNil(st.pqCt)
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established)
        }
    }

    // MARK: - 2. Compatibilidade

    /// Estado novo, antes de qualquer mensagem, serializa EXATAMENTE os campos de sempre; e um
    /// estado gravado pela versão anterior (sem nenhum campo pq) decodifica e eleva.
    func testState_backwardCompatibleEncoding() throws {
        let (i, r) = makePair()
        for st in [i, r] {
            let obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(st)) as! [String: Any]
            XCTAssertTrue(obj.keys.allSatisfy { !$0.hasPrefix("pq") }, "campo pq num estado virgem: \(obj.keys)")
        }
        var li = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(i))
        var lr = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(r))
        XCTAssertEqual(try dec(try enc("1", &li), &lr), "1")
        XCTAssertEqual(try dec(try enc("2", &lr), &li), "2")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(li), .established)
        // Estado no meio da elevação também sobrevive a gravar/ler (o app grava a cada mensagem).
        var (a, b) = makePair()
        let m = try enc("x", &a)
        a = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(a))
        XCTAssertEqual(try dec(m, &b), "x")
        b = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(b))
        let n = try enc("y", &b)
        b = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(b))
        XCTAssertEqual(try dec(n, &a), "y")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(a), .established)
    }

    /// Par CLÁSSICO (cliente antigo): lê as mensagens com anúncio como se nada houvesse, responde
    /// em v1, e o lado novo para de anunciar — a conversa segue no tamanho de sempre.
    func testClassicPeer_readsAdvertisedMessages_andSenderGoesQuiet() throws {
        var (i, r) = makePair(initiatorPQ: true, responderPQ: false)
        let m1 = try enc("oi", &i), m2 = try enc("de novo", &i)
        XCTAssertEqual(wireBytes(m1), base + advert)
        XCTAssertEqual(try dec(m1, &r), "oi")
        XCTAssertEqual(try dec(m2, &r), "de novo")
        let reply = try enc("olá", &r)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(wireBytes(reply), base)
        XCTAssertEqual(try dec(reply, &i), "olá")
        XCTAssertEqual(i.pqDormant, true)
        for k in 0..<3 {
            let a = try enc("i\(k)", &i)
            XCTAssertTrue(a.hasPrefix("BLKH01E.1.")); XCTAssertEqual(wireBytes(a), base)
            XCTAssertEqual(try dec(a, &r), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .classical)
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .classical)
    }

    /// O contrário: o iniciador é o antigo. O novo anuncia na resposta e, sem eco, também silencia.
    func testClassicInitiator_newResponder() throws {
        var (i, r) = makePair(initiatorPQ: false, responderPQ: true)
        XCTAssertEqual(try dec(try enc("oi", &i), &r), "oi")
        let reply = try enc("olá", &r)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(wireBytes(reply), base + advert)
        XCTAssertEqual(try dec(reply, &i), "olá")
        XCTAssertEqual(try dec(try enc("ok", &i), &r), "ok")
        XCTAssertEqual(r.pqDormant, true)
        XCTAssertEqual(wireBytes(try enc("quieto", &r)), base)
    }

    /// O par antigo ATUALIZA o app no meio da conversa: passa a anunciar, o lado que tinha
    /// silenciado acorda, e a conversa eleva nas trocas seguintes — sem intervenção.
    func testPeerUpgradesMidConversation_conversationElevates() throws {
        var (i, r) = makePair(initiatorPQ: true, responderPQ: false)
        XCTAssertEqual(try dec(try enc("1", &i), &r), "1")
        XCTAssertEqual(try dec(try enc("2", &r), &i), "2")
        XCTAssertEqual(i.pqDormant, true)
        XCTAssertEqual(try dec(try enc("3", &i), &r), "3")

        DoubleRatchet.setPostQuantum(true, state: &r)          // ── r atualizou ──
        var rounds = 0
        while DoubleRatchet.postQuantumStatus(i) != .established
                || DoubleRatchet.postQuantumStatus(r) != .established {
            rounds += 1
            guard rounds < 5 else { return XCTFail("não elevou depois da atualização") }
            XCTAssertEqual(try dec(try enc("r", &r), &i), "r")
            XCTAssertEqual(try dec(try enc("i", &i), &r), "i")
        }
        XCTAssertNil(i.pqDormant)
        XCTAssertEqual(wireBytes(try enc("fim", &i)), base + (i.pqCt == nil ? 0 : kemCt))
    }

    /// Os DOIS vinham da versão antiga (estados sem nenhum campo pq) e atualizam em momentos
    /// diferentes, com a conversa já andando.
    func testBothUpgradeMidConversation() throws {
        var (i, r) = makePair(initiatorPQ: false, responderPQ: false)
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
        }
        DoubleRatchet.setPostQuantum(true, state: &i)
        XCTAssertEqual(try dec(try enc("meio", &i), &r), "meio")
        XCTAssertEqual(try dec(try enc("meio2", &r), &i), "meio2")
        DoubleRatchet.setPostQuantum(true, state: &r)
        for k in 0..<4 {
            XCTAssertEqual(try dec(try enc("a\(k)", &i), &r), "a\(k)")
            XCTAssertEqual(try dec(try enc("b\(k)", &r), &i), "b\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
    }

    // MARK: - 3. Rede ruim

    func testLossAndReordering_duringElevation() throws {
        var (i, r) = makePair()
        let a0 = try enc("a0", &i), a1 = try enc("a1", &i), a2 = try enc("a2", &i)
        XCTAssertEqual(try dec(a2, &r), "a2")                  // só a ÚLTIMA chega primeiro
        let b0 = try enc("b0", &r), b1 = try enc("b1", &r), b2 = try enc("b2", &r)
        for b in [b0, b1, b2] { XCTAssertTrue(b.hasPrefix("BLKH01E.2.")) }
        XCTAssertEqual(try dec(b1, &i), "b1")                  // a do meio abre a cadeia elevada
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
        XCTAssertEqual(try dec(a0, &r), "a0")                  // atrasadas da cadeia clássica
        XCTAssertEqual(try dec(b0, &i), "b0")                  // atrasada da cadeia elevada (chave pulada, AAD com ct)
        let c0 = try enc("c0", &i), c1 = try enc("c1", &i)
        XCTAssertEqual(try dec(c1, &r), "c1")                  // b2 e a1 nunca chegaram até aqui
        XCTAssertEqual(try dec(c0, &r), "c0")
        XCTAssertEqual(try dec(b2, &i), "b2")
        XCTAssertEqual(try dec(a1, &r), "a1")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        XCTAssertThrowsError(try dec(b1, &i), "replay da cadeia elevada")
    }

    // MARK: - 4. Adulteração e rebaixamento

    func testTamperedKEMCiphertext_orStrippedHeader_failsWithoutDesync() throws {
        var (i, r) = makePair()
        _ = try dec(try enc("a", &i), &r)
        let good = try enc("b", &r)
        let p = payload(good)
        XCTAssertEqual(p[4], 2)

        let before = i
        // (a) um bit do texto cifrado do KEM (parte ML-KEM e parte X25519)
        for at in [45, 45 + 600, 45 + 1119] {
            var bad = p; bad[at] ^= 0x01
            XCTAssertThrowsError(try dec(armor(bad, version: 2), &i)) {
                XCTAssertEqual($0 as? RatchetError, .undecryptable)
            }
        }
        // (b) REBAIXAMENTO: arrancar o ct e remarcar como v1
        var stripped = p.subdata(in: 0..<45) + p.subdata(in: (45 + 1120)..<p.count)
        stripped[4] = 1
        XCTAssertThrowsError(try dec(armor(stripped, version: 1), &i)) {
            XCTAssertEqual($0 as? RatchetError, .undecryptable)
        }
        // (c) versão desconhecida
        var v3 = p; v3[4] = 3
        XCTAssertThrowsError(try dec(armor(v3, version: 3), &i)) {
            XCTAssertEqual($0 as? RatchetError, .unsupportedVersion)
        }
        // (d) v2 truncado dentro do ct
        XCTAssertThrowsError(try dec(armor(p.subdata(in: 0..<800), version: 2), &i)) {
            XCTAssertEqual($0 as? RatchetError, .malformed)
        }
        XCTAssertEqual(i, before, "nenhuma tentativa pode mexer no estado")
        XCTAssertEqual(try dec(good, &i), "b")
    }

    /// O teste que dá nome ao recurso. O adversário tem TODO o material clássico do destinatário
    /// (é o que um computador quântico entrega a quem gravou o tráfego: os DH) — o estado inteiro,
    /// menos a semente do KEM. A cadeia elevada não abre. Com a semente, abre.
    func testHarvestNowDecryptLater_classicalSecretsAloneCannotOpenElevatedChain() throws {
        var (i, r) = makePair()
        _ = try dec(try enc("a", &i), &r)
        let elevated = try enc("segredo de longo prazo", &r)   // r → i, cadeia elevada

        var adversary = i
        XCTAssertNotNil(adversary.pqSeed)
        adversary.pqSeed = nil
        XCTAssertThrowsError(try dec(elevated, &adversary))

        var wrongSeed = i
        wrongSeed.pqSeed = try XWing.generateSeed()
        XCTAssertThrowsError(try dec(elevated, &wrongSeed)) {
            XCTAssertEqual($0 as? RatchetError, .undecryptable)
        }

        XCTAssertEqual(try dec(elevated, &i), "segredo de longo prazo")
        // E o que vem DEPOIS herda pela raiz: quem não abriu a cadeia elevada não acompanha mais.
        let next = try enc("continua protegido", &i)
        XCTAssertEqual(try dec(next, &r), "continua protegido")
    }

    /// Cópia do estado tirada ANTES de a semente existir não acompanha a elevação; tirada depois,
    /// acompanha até o próximo giro (a janela conhecida do Double Ratchet — a elevação não a fecha).
    func testStolenState_duringElevation() throws {
        var (i, r) = makePair()
        _ = try dec(try enc("a", &i), &r)
        let early = r                                          // r ainda não gerou semente
        XCTAssertNil(early.pqSeed)
        _ = try dec(try enc("b", &r), &i)
        let late = r                                           // agora r anunciou: a cópia leva a semente
        XCTAssertNotNil(late.pqSeed)
        let toR = try enc("c", &i)                             // cadeia elevada de i para r
        var e = early, l = late
        XCTAssertThrowsError(try dec(toR, &e))
        XCTAssertEqual(try dec(toR, &l), "c")
    }

    // MARK: - 5. Freio de emergência

    func testKillSwitch_midElevation_keepsDelivering() throws {
        var (i, r) = makePair()
        _ = try dec(try enc("a", &i), &r)
        let b0 = try enc("b0", &r)                             // cadeia elevada em curso
        DoubleRatchet.setPostQuantum(false, state: &r)
        let b1 = try enc("b1", &r)
        XCTAssertTrue(b1.hasPrefix("BLKH01E.2."), "a cadeia em curso continua v2, senão o par não deriva")
        XCTAssertEqual(wireBytes(b1), base + kemCt, "mas para de anunciar")
        XCTAssertEqual(try dec(b1, &i), "b1")
        XCTAssertEqual(try dec(b0, &i), "b0")
        // i eleva a direção dele com a chave que r anunciou em b0; r, desligado, AINDA decapsula.
        let c = try enc("c", &i)
        XCTAssertEqual(try dec(c, &r), "c")
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
            XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
    }

    func testPostQuantumOff_isPureV1() throws {
        var (i, r) = makePair(initiatorPQ: false, responderPQ: false)
        for k in 0..<3 {
            let a = try enc("i\(k)", &i); XCTAssertEqual(try dec(a, &r), "i\(k)")
            let b = try enc("r\(k)", &r); XCTAssertEqual(try dec(b, &i), "r\(k)")
            for blk in [a, b] { XCTAssertTrue(blk.hasPrefix("BLKH01E.1.")); XCTAssertEqual(wireBytes(blk), base) }
        }
        XCTAssertNil(i.pqSeed); XCTAssertNil(r.pqSeed)
    }

    // MARK: - 6. Pareamento presencial (chaves trocadas antes da conversa)

    func testPairing_firstMessageIsAlreadyElevated() throws {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        let aSeed = try XWing.generateSeed(), bSeed = try XWing.generateSeed()
        let a = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK,
                                             pqSeed: aSeed, peerPQPublicKey: try XWing.publicKey(seed: bSeed))
        let b = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK,
                                             pqSeed: bSeed, peerPQPublicKey: try XWing.publicKey(seed: aSeed))
        var (i, r) = a.sendCK != nil ? (a, b) : (b, a)

        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .outbound)
        let m1 = try enc("primeira", &i)
        XCTAssertTrue(m1.hasPrefix("BLKH01E.2."), "a mensagem nº 1 já nasce elevada")
        XCTAssertEqual(wireBytes(m1), base + kemCt, "sem anúncio: as chaves já foram trocadas")
        XCTAssertEqual(try dec(m1, &r), "primeira")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        let m2 = try enc("resposta", &r)
        XCTAssertEqual(wireBytes(m2), base + kemCt)
        XCTAssertEqual(try dec(m2, &i), "resposta")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established)
        let m3 = try enc("fim", &i)
        XCTAssertEqual(wireBytes(m3), base)
        XCTAssertEqual(try dec(m3, &r), "fim")
        for st in [i, r] { XCTAssertNil(st.pqSeed); XCTAssertNil(st.pqPeerPub) }
    }

    /// Chaves trocadas no pareamento, mas UM lado com o PQ desligado: o outro eleva mesmo assim, e
    /// o desligado tem de conseguir ler (a semente que gerou a pública entregue fica guardada).
    func testPairing_oneSideOff_stillDelivers() throws {
        for offIsInitiator in [true, false] {
            let (aSK, aPK) = SecureMessage.generateIdentity()
            let (bSK, bPK) = SecureMessage.generateIdentity()
            let aIsInitiator = lexLess(bPK, aPK)
            let aSeed = try XWing.generateSeed(), bSeed = try XWing.generateSeed()
            let a = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK,
                                                 postQuantum: aIsInitiator != offIsInitiator,
                                                 pqSeed: aSeed, peerPQPublicKey: try XWing.publicKey(seed: bSeed))
            let b = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK,
                                                 postQuantum: aIsInitiator == offIsInitiator,
                                                 pqSeed: bSeed, peerPQPublicKey: try XWing.publicKey(seed: aSeed))
            var (i, r) = aIsInitiator ? (a, b) : (b, a)
            for k in 0..<4 {
                XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)", "desligado=iniciador? \(offIsInitiator)")
                XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)", "desligado=iniciador? \(offIsInitiator)")
            }
            XCTAssertNotEqual(DoubleRatchet.postQuantumStatus(i), .classical, "um lado elevou: a raiz tem segredo do KEM")
        }
    }

    /// Pareado, respondedor com o PQ desligado que depois LIGA: a chave do par ficou guardada, então
    /// ele ainda eleva a direção dele — e a semente do iniciador é enfim usada e apagada.
    func testPairing_responderOffThenOn_completesBothDirections() throws {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (bSK, bPK) = SecureMessage.generateIdentity()
        let aIsInitiator = lexLess(bPK, aPK)
        let aSeed = try XWing.generateSeed(), bSeed = try XWing.generateSeed()
        let a = try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK,
                                             postQuantum: aIsInitiator,
                                             pqSeed: aSeed, peerPQPublicKey: try XWing.publicKey(seed: bSeed))
        let b = try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK,
                                             postQuantum: !aIsInitiator,
                                             pqSeed: bSeed, peerPQPublicKey: try XWing.publicKey(seed: aSeed))
        var (i, r) = aIsInitiator ? (a, b) : (b, a)
        XCTAssertEqual(try dec(try enc("1", &i), &r), "1")
        XCTAssertEqual(try dec(try enc("2", &r), &i), "2")
        XCTAssertNotNil(i.pqSeed, "r, desligado, não elevou: a semente de i segue à espera")
        DoubleRatchet.setPostQuantum(true, state: &r)
        for k in 0..<3 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
        }
        XCTAssertNil(i.pqSeed, "r elevou depois de religar; a semente de i foi usada e apagada")
        XCTAssertEqual(i.pqRecv, true); XCTAssertEqual(r.pqSent, true)
    }

    func testPairing_rejectsBadSizes() throws {
        let (aSK, aPK) = SecureMessage.generateIdentity()
        let (_, bPK) = SecureMessage.generateIdentity()
        XCTAssertThrowsError(try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK,
            peerIdentityPublicKey: bPK, pqSeed: Data(count: 31)))
        XCTAssertThrowsError(try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK,
            peerIdentityPublicKey: bPK, peerPQPublicKey: Data(count: 1215)))
    }

    // MARK: - 7. Agendas aleatórias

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

    /// Envia/entrega em ordem aleatória, com reordenação, perda e (opcional) o PQ ligando e
    /// desligando no meio. Invariante: TODA mensagem entregue abre com o texto certo.
    private func runSchedule(seed: UInt64, initiatorPQ: Bool, responderPQ: Bool, toggles: Bool,
                             steps: Int = 400, policy: RenewalPolicy = .never) throws -> (RatchetState, RatchetState) {
        var rng = RNG(s: seed)
        var (i, r) = makePair(initiatorPQ: initiatorPQ, responderPQ: responderPQ)
        var toR: [(String, String)] = [], toI: [(String, String)] = []
        var counter = 0

        func deliver(_ q: inout [(String, String)], _ st: inout RatchetState, _ rng: inout RNG) throws {
            guard !q.isEmpty else { return }
            let idx = rng.int(10) < 6 ? 0 : rng.int(min(q.count, 4))
            let (block, expected) = q.remove(at: idx)
            if rng.int(25) == 0 { return }                     // perdida para sempre
            XCTAssertEqual(try dec(block, &st, policy: policy), expected, "semente \(seed)")
            if rng.int(6) == 0 {                               // duplicata: recusada, estado intacto
                let before = st
                XCTAssertThrowsError(try dec(block, &st, policy: policy), "replay, semente \(seed)")
                XCTAssertEqual(st, before, "replay mexeu no estado, semente \(seed)")
            }
        }
        func reload(_ st: inout RatchetState) throws {         // o app grava e relê a cada mensagem
            st = try JSONDecoder().decode(RatchetState.self, from: JSONEncoder().encode(st))
        }
        for _ in 0..<steps {
            counter += 1
            switch rng.int(10) {
            case 0..<3:
                let t = "i\(counter)"; toR.append((try enc(t, &i, policy: policy), t))
            case 3..<6:
                let t = "r\(counter)"
                if let b = try? enc(t, &r, policy: policy) { toI.append((b, t)) }   // respondedor antes da 1ª: notReady
            case 6..<8: try deliver(&toR, &r, &rng)
            default: try deliver(&toI, &i, &rng)
            }
            while toR.count > 8 { try deliver(&toR, &r, &rng) }
            while toI.count > 8 { try deliver(&toI, &i, &rng) }
            if rng.int(3) == 0 { try reload(&i) }
            if rng.int(3) == 0 { try reload(&r) }
            if toggles, rng.int(40) == 0 {
                let on = rng.int(2) == 0
                if rng.int(2) == 0 { DoubleRatchet.setPostQuantum(on, state: &i) }
                else { DoubleRatchet.setPostQuantum(on, state: &r) }
            }
        }
        while !toR.isEmpty { try deliver(&toR, &r, &rng) }
        while !toI.isEmpty { try deliver(&toI, &i, &rng) }
        return (i, r)
    }

    func testRandomSchedules_bothPostQuantum_alwaysDeliver_andEstablish() throws {
        for seed in 1...60 {
            var (i, r) = try runSchedule(seed: UInt64(seed), initiatorPQ: true, responderPQ: true, toggles: false)
            for k in 0..<3 {                                   // fecho limpo
                XCTAssertEqual(try dec(try enc("fi\(k)", &i), &r), "fi\(k)")
                XCTAssertEqual(try dec(try enc("fr\(k)", &r), &i), "fr\(k)")
            }
            for st in [i, r] {
                XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established, "semente \(seed)")
                XCTAssertNil(st.pqSeed, "semente \(seed)"); XCTAssertNil(st.pqCt, "semente \(seed)")
            }
            XCTAssertEqual(wireBytes(try enc("x", &i)), base, "semente \(seed)")
        }
    }

    /// As mesmas agendas, agora com a renovação em cadência AGRESSIVA (a cada 2 cadeias): chaves
    /// novas nascendo e sendo usadas no meio de perda, reordenação, replay e gravar/reler. Toda
    /// mensagem entregue abre, e a conversa de fato renovou várias vezes.
    func testRandomSchedules_withAggressiveRenewal_alwaysDeliver_andKeepRenewing() throws {
        let fast = RenewalPolicy(everyTurns: 3, everySeconds: .infinity, advertPerChain: 2)
        for seed in 200...260 {
            var (i, r) = try runSchedule(seed: UInt64(seed), initiatorPQ: true, responderPQ: true, toggles: false, policy: fast)
            for k in 0..<3 {
                XCTAssertEqual(try dec(try enc("fi\(k)", &i, policy: fast), &r, policy: fast), "fi\(k)", "semente \(seed)")
                XCTAssertEqual(try dec(try enc("fr\(k)", &r, policy: fast), &i, policy: fast), "fr\(k)", "semente \(seed)")
            }
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(i), .established, "semente \(seed)")
            XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i), 4, "semente \(seed): quase não renovou")
            XCTAssertLessThanOrEqual(abs(DoubleRatchet.postQuantumMixCount(i) - DoubleRatchet.postQuantumMixCount(r)), 1,
                                     "semente \(seed): os dois lados contam as mesmas misturas (±1: a que está no ar)")
        }
        for seed in 300...330 {                                 // e com o freio ligando e desligando
            _ = try runSchedule(seed: UInt64(seed), initiatorPQ: true, responderPQ: true, toggles: true, policy: fast)
        }
    }

    func testRandomSchedules_mixedPeers_andToggles_alwaysDeliver() throws {
        for seed in 100...140 {
            _ = try runSchedule(seed: UInt64(seed), initiatorPQ: true, responderPQ: false, toggles: false)
            _ = try runSchedule(seed: UInt64(seed), initiatorPQ: false, responderPQ: true, toggles: false)
            _ = try runSchedule(seed: UInt64(seed), initiatorPQ: true, responderPQ: true, toggles: true)
            _ = try runSchedule(seed: UInt64(seed), initiatorPQ: false, responderPQ: false, toggles: true)
        }
    }

    // MARK: - 8. Custo limitado e teto de tamanho

    /// Par que não responde (offline; ou só lê, num grupo): só as primeiras mensagens de cada
    /// cadeia levam a chave. E resposta a uma cadeia LONGA não permite concluir que o par é antigo
    /// — ele pode ter lido só uma mensagem sem anúncio — então a conversa ainda eleva.
    func testSilentPeer_advertIsCappedPerChain_andStillElevatesLater() throws {
        var (i, r) = makePair()
        var blocks: [String] = []
        for k in 0..<60 { blocks.append(try enc("m\(k)", &i)) }
        for (k, b) in blocks.enumerated() {
            XCTAssertEqual(wireBytes(b), k < 8 ? base + advert : base, "mensagem \(k)")
        }
        XCTAssertEqual(try dec(blocks[20], &r), "m20")          // a 1ª que chega NÃO tem anúncio
        var replies: [String] = []
        for k in 0..<12 { replies.append(try enc("oi\(k)", &r)) }
        XCTAssertTrue(replies[0].hasPrefix("BLKH01E.1."), "r ainda não conhece a chave de i")
        // De volta, também só chega uma mensagem SEM anúncio (a 11ª). i recebeu resposta clássica
        // a uma cadeia de 60 e não viu chave nenhuma — e mesmo assim não pode desistir de r.
        XCTAssertEqual(wireBytes(replies[10]), base)
        XCTAssertEqual(try dec(replies[10], &i), "oi10")
        XCTAssertNil(i.pqDormant, "cadeia longa: nada a concluir sobre r")
        var rounds = 0
        while DoubleRatchet.postQuantumStatus(i) != .established
                || DoubleRatchet.postQuantumStatus(r) != .established {
            rounds += 1
            guard rounds < 5 else { return XCTFail("não elevou") }
            XCTAssertEqual(try dec(try enc("i", &i), &r), "i")
            XCTAssertEqual(try dec(try enc("r", &r), &i), "r")
        }
        XCTAssertEqual(try dec(blocks[3], &r), "m3")            // atrasada, com anúncio: inofensiva
    }

    /// `encrypt` NUNCA emite bloco que ninguém abre: ou o destinatário decifra, ou lança `.tooLarge`
    /// sem gastar a cadeia. E o anúncio da chave não pode tirar da faixa uma mensagem que cabia.
    func testNearTheSizeCeiling_neverEmitsAnUnopenableBlock() throws {
        let lengths = [783_000, 783_868, 783_869, 784_892, 784_893, 786_172, 786_173, 900_000]
        // três remetentes: anunciando em v1; em cadeia de elevação (v2) e anunciando; em regime.
        var (a1, b1) = makePair()
        var (a2, b2) = makePair(); _ = try dec(try enc("x", &a2), &b2)          // b2: v2 + anúncio
        var (a3, b3) = makePair()
        for _ in 0..<3 { _ = try dec(try enc("x", &a3), &b3); _ = try dec(try enc("y", &b3), &a3) }
        XCTAssertNotNil(b2.pqCt); XCTAssertEqual(wireBytes(try enc("z", &a3)), base)
        _ = try dec(try enc("w", &b3), &a3)

        func check(_ sender: inout RatchetState, _ receiver: inout RatchetState, _ n: Int, _ what: String) {
            let pt = Data(repeating: 7, count: n)
            let before = sender
            do {
                let block = try DoubleRatchet.encrypt(pt, state: &sender)
                XCTAssertLessThanOrEqual(block.utf8.count, 1_048_576, "\(what) n=\(n)")
                XCTAssertEqual(try? DoubleRatchet.decrypt(block, state: &receiver), pt, "\(what) n=\(n): emitido mas não abre")
            } catch {
                XCTAssertEqual(error as? RatchetError, .tooLarge, "\(what) n=\(n)")
                XCTAssertEqual(sender, before, "\(what) n=\(n): recusou mas gastou a cadeia")
            }
        }
        for n in lengths {
            check(&a1, &b1, n, "v1 anunciando")
            check(&b2, &a2, n, "v2 anunciando")
            check(&a3, &b3, n, "regime")
        }
        // O maior claro que o v1 sempre entregou continua sendo entregue por quem está anunciando.
        var (i, r) = makePair()
        let big = Data(repeating: 1, count: 786_172)
        let block = try DoubleRatchet.encrypt(big, state: &i)
        XCTAssertEqual(try DoubleRatchet.decrypt(block, state: &r), big)
        XCTAssertThrowsError(try DoubleRatchet.encrypt(Data(count: 786_173), state: &i)) {
            XCTAssertEqual($0 as? RatchetError, .tooLarge)
        }
    }

    /// O rótulo em claro tem de concordar com a versão autenticada do cabeçalho.
    func testV2PayloadUnderV1Label_isRejected() throws {
        var (i, r) = makePair()
        _ = try dec(try enc("a", &i), &r)
        let v2 = try enc("b", &r)
        let before = i
        XCTAssertThrowsError(try dec(armor(payload(v2), version: 1), &i)) {
            XCTAssertEqual($0 as? RatchetError, .malformed)
        }
        XCTAssertEqual(i, before)
        XCTAssertEqual(try dec(v2, &i), "b")
    }

    // MARK: - 9. Área de extensão

    /// O que vem depois do claro nunca vaza para quem lê, e lixo ali não derruba a decifragem.
    func testExtensionArea_neverLeaksIntoPlaintext() throws {
        var (i, r) = makePair()
        for n in [0, 1, 251, 252, 253, 508, 509, 4096] {
            let pt = Data((0..<n).map { UInt8(($0 * 7) % 256) })
            let block = try DoubleRatchet.encrypt(pt, state: &i)
            XCTAssertEqual(try DoubleRatchet.decrypt(block, state: &r), pt, "n=\(n)")
            XCTAssertEqual((wireBytes(block) - 45 - 28) % 256, 0, "n=\(n): continua múltiplo de 256")
        }
    }
}
