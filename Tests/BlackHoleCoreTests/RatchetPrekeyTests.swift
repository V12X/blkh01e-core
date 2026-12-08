import XCTest
import CryptoKit
@testable import BlackHoleCore

/// PRÉ-CHAVE do pareamento (1.11.0): a chave X-Wing estática do cofre, cuja pública viaja com a
/// identidade (QR, link). O que estes testes fixam:
///  1. quem conhece a pré-chave do par já envia a mensagem nº 1 elevada — e sem a semente dela
///     essa primeira leva NÃO abre, nem com todo o material clássico em mãos;
///  2. a resposta encapsula para uma chave EFÊMERA anunciada dentro da primeira leva, nunca para
///     uma estática do iniciador;
///  3. a semente estática só vale na primeira cadeia que um respondedor recebe; passá-la em toda
///     decifragem (como o app faz) não muda nada depois disso, nem em conversa que começou clássica;
///  4. conhecimento assimétrico da pré-chave (só um lado tem a do outro) nunca custa uma mensagem;
///  5. o que a semente estática roubada entrega, e onde isso para.
final class RatchetPrekeyTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    // MARK: - Apoio

    private let base = 45 + 12 + 256 + 16          // mensagem curta v1 sem extensão: 329 bytes
    private let advert = 1280                      // registro da chave (4 + 1216) arredondado a 256
    private let kemCt = 1120                       // texto cifrado no cabeçalho v2

    /// Um lado da conversa como o APP o monta: identidade, a semente da própria pré-chave (entregue
    /// em toda decifragem) e o estado do ratchet.
    private struct Side {
        var st: RatchetState
        let sk: Data, pk: Data
        let prekey: Data?            // semente da MINHA pré-chave (nil = este lado não publica uma)
    }
    private struct Identity { let sk: Data, pk: Data, prekey: Data, prekeyPub: Data }

    private func lexLess(_ a: Data, _ b: Data) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }
    /// Duas identidades, já na ordem (iniciador, respondedor).
    private func identities() throws -> (i: Identity, r: Identity) {
        func one() throws -> Identity {
            let (sk, pk) = SecureMessage.generateIdentity()
            let seed = try XWing.generateSeed()
            return Identity(sk: sk, pk: pk, prekey: seed, prekeyPub: try XWing.publicKey(seed: seed))
        }
        let a = try one(), b = try one()
        return lexLess(b.pk, a.pk) ? (a, b) : (b, a)
    }
    /// `iKnows`/`rKnows`: este lado tem a pré-chave do OUTRO (leu o QR novo dele)?
    private func pair(iKnows: Bool = true, rKnows: Bool = true, rPublishes: Bool = true)
        throws -> (i: Side, r: Side, ids: (i: Identity, r: Identity)) {
        let ids = try identities()
        let i = try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                             peerIdentityPublicKey: ids.r.pk,
                                             peerPQPublicKey: iKnows ? ids.r.prekeyPub : nil)
        let r = try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                             peerIdentityPublicKey: ids.i.pk,
                                             peerPQPublicKey: rKnows ? ids.i.prekeyPub : nil)
        return (Side(st: i, sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey),
                Side(st: r, sk: ids.r.sk, pk: ids.r.pk, prekey: rPublishes ? ids.r.prekey : nil), ids)
    }
    private func enc(_ s: String, _ side: inout Side, policy: RenewalPolicy = .never) throws -> String {
        try DoubleRatchet.encrypt(Data(s.utf8), state: &side.st, maxTokenChars: DoubleRatchet.maxTokenChars, policy: policy)
    }
    private func dec(_ block: String, _ side: inout Side, policy: RenewalPolicy = .never) throws -> String {
        String(decoding: try DoubleRatchet.decrypt(block, state: &side.st, policy: policy, prekey: side.prekey), as: UTF8.self)
    }
    private func wireBytes(_ block: String) -> Int {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!.count
    }

    // MARK: - 1. A mensagem nº 1 já nasce elevada

    func testFirstMessageIsElevated_andTheReplyUsesAnEphemeralKey() throws {
        var (i, r, ids) = try pair()
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i.st), .outbound, "antes de enviar, a raiz do iniciador já tem segredo do KEM")
        XCTAssertTrue(DoubleRatchet.postQuantumFromFirstMessage(i.st))
        XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(r.st), "o respondedor só sabe ao receber")
        XCTAssertNil(i.st.pqSeed, "o iniciador não guarda semente estática nenhuma")

        let m1 = try enc("primeira", &i), m2 = try enc("segunda", &i)
        for m in [m1, m2] {
            XCTAssertTrue(m.hasPrefix("BLKH01E.2."), "toda a primeira leva vai elevada")
            XCTAssertEqual(wireBytes(m), base + kemCt + advert, "elevada E anunciando a chave efêmera")
        }
        let ephemeral = try XCTUnwrap(i.st.pqSeed, "a chave anunciada nasceu ao enviar")
        XCTAssertNotEqual(ephemeral, ids.i.prekey, "é desta conversa, não a pré-chave do cofre")

        XCTAssertEqual(try dec(m2, &r), "segunda")        // fora de ordem: o texto cifrado vai em toda a cadeia
        XCTAssertEqual(try dec(m1, &r), "primeira")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r.st), .established)
        XCTAssertTrue(DoubleRatchet.postQuantumFromFirstMessage(r.st))
        XCTAssertNil(r.st.pqSeed, "a semente estática nunca entra no estado da conversa")

        let m3 = try enc("resposta", &r)
        XCTAssertTrue(m3.hasPrefix("BLKH01E.2."), "a 1ª resposta encapsula para a chave efêmera anunciada")
        XCTAssertEqual(wireBytes(m3), base + kemCt, "e não anuncia nada: a direção do respondedor já está feita")
        XCTAssertEqual(try dec(m3, &i), "resposta")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(i.st), .established)
        XCTAssertNil(i.st.pqSeed, "a efêmera foi usada e apagada")
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(i.st), 2)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r.st), 2)

        // Daí em diante, o tamanho de sempre.
        for k in 0..<3 {
            let a = try enc("i\(k)", &i); XCTAssertEqual(try dec(a, &r), "i\(k)")
            let b = try enc("r\(k)", &r); XCTAssertEqual(try dec(b, &i), "r\(k)")
            for blk in [a, b] { XCTAssertTrue(blk.hasPrefix("BLKH01E.1.")); XCTAssertEqual(wireBytes(blk), base) }
        }
    }

    /// O que "colher agora, decifrar depois" encontra: um respondedor com TODO o material clássico
    /// (a identidade dele, logo a raiz inicial e o DH) e sem a semente da pré-chave não abre nada.
    func testWithoutThePrekeySeed_theFirstFlightDoesNotOpen() throws {
        var (i, r, _) = try pair()
        let m1 = try enc("segredo", &i)
        let virgin = r.st
        for bad: Data? in [nil, try XWing.generateSeed()] {
            var blind = r
            XCTAssertThrowsError(try DoubleRatchet.decrypt(m1, state: &blind.st, policy: .never, prekey: bad)) {
                XCTAssertEqual($0 as? RatchetError, .undecryptable)
            }
            XCTAssertEqual(blind.st, virgin, "falha não mexe no estado: a semente certa ainda abre depois")
        }
        XCTAssertThrowsError(try DoubleRatchet.decrypt(m1, state: &r.st)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
        XCTAssertEqual(try dec(m1, &r), "segredo")
    }

    func testPublicDecrypt_withPrekeySeed_andBadSize() throws {
        var (i, r, ids) = try pair()
        let m1 = try enc("pela API pública", &i)
        XCTAssertThrowsError(try DoubleRatchet.decrypt(m1, state: &r.st, prekeySeed: Data(count: 31))) {
            XCTAssertEqual($0 as? RatchetError, .malformed)
        }
        XCTAssertEqual(try DoubleRatchet.decrypt(m1, state: &r.st, prekeySeed: ids.r.prekey), Data("pela API pública".utf8))
        // `nil` é o `decrypt` de sempre.
        let m2 = try DoubleRatchet.encrypt(Data("volta".utf8), state: &r.st)
        XCTAssertEqual(try DoubleRatchet.decrypt(m2, state: &i.st, prekeySeed: nil), Data("volta".utf8))
        // Fora do único momento em que seria usada, uma semente de tamanho errado é irrelevante:
        // não pode derrubar uma conversa em andamento.
        let m3 = try DoubleRatchet.encrypt(Data("segue".utf8), state: &i.st)
        XCTAssertEqual(try DoubleRatchet.decrypt(m3, state: &r.st, prekeySeed: Data(count: 5)), Data("segue".utf8))
    }

    /// Pré-chave do tamanho certo que NÃO é uma chave X-Wing (QR ou link corrompido): a conversa
    /// tem de existir mesmo assim. Nasce clássica e eleva na primeira resposta.
    func testInvalidPeerPrekey_conversationStartsClassical_insteadOfFailing() throws {
        for junk in [Data(count: XWing.publicKeyLength), Data(repeating: 0xFF, count: XWing.publicKeyLength)] {
            let ids = try identities()
            var i = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                          peerIdentityPublicKey: ids.r.pk, peerPQPublicKey: junk),
                         sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey)
            var r = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk, peerPQPublicKey: junk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
            XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(i.st))
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(i.st), .classical)
            let m1 = try enc("clássica", &i)
            XCTAssertTrue(m1.hasPrefix("BLKH01E.1."))
            XCTAssertEqual(try dec(m1, &r), "clássica")
            XCTAssertEqual(try dec(try enc("resposta", &r), &i), "resposta")
            XCTAssertEqual(try dec(try enc("fecho", &i), &r), "fecho")
            for st in [i.st, r.st] {
                XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established)
                XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(st))
            }
        }
        // Tamanho errado continua sendo erro de quem chama, nos dois papéis.
        let ids = try identities()
        for (me, peer) in [(ids.i, ids.r), (ids.r, ids.i)] {
            XCTAssertThrowsError(try DoubleRatchet.initialize(identityPrivateKey: me.sk, identityPublicKey: me.pk,
                                                              peerIdentityPublicKey: peer.pk, peerPQPublicKey: Data(count: 100)))
        }
    }

    // MARK: - 2. A pré-chave do iniciador nunca é usada

    /// O respondedor recebe a pré-chave do iniciador (o app passa sempre, sem saber o papel) e NÃO
    /// pode encapsular para ela: o iniciador não guarda a semente estática no estado.
    func testResponderIgnoresThePeerPrekey() throws {
        let ids = try identities()
        let r = try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                             peerIdentityPublicKey: ids.i.pk, peerPQPublicKey: ids.i.prekeyPub)
        XCTAssertNil(r.pqPeerPub)
        XCTAssertEqual(r, try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                       peerIdentityPublicKey: ids.i.pk),
                       "para o respondedor, ter ou não a pré-chave do par dá o MESMO estado")
        // Na troca simétrica da 1.9.0 (os dois entregam semente) ela continua guardada.
        let sym = try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                               peerIdentityPublicKey: ids.i.pk,
                                               pqSeed: ids.r.prekey, peerPQPublicKey: ids.i.prekeyPub)
        XCTAssertEqual(sym.pqPeerPub, ids.i.prekeyPub)
    }

    /// Troca simétrica da 1.9.0 (os dois lados inicializam com semente e pública) num cofre que
    /// TAMBÉM tem pré-chave: a semente que está no estado é a que o iniciador mirou, e ela vence a
    /// pré-chave entregue na decifragem.
    func testSymmetricPairing_theSeedInTheStateWinsOverThePrekey() throws {
        let ids = try identities()
        let iSeed = try XWing.generateSeed(), rSeed = try XWing.generateSeed()
        var i = try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                             peerIdentityPublicKey: ids.r.pk,
                                             pqSeed: iSeed, peerPQPublicKey: try XWing.publicKey(seed: rSeed))
        var r = try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                             peerIdentityPublicKey: ids.i.pk,
                                             pqSeed: rSeed, peerPQPublicKey: try XWing.publicKey(seed: iSeed))
        let m1 = try DoubleRatchet.encrypt(Data("simétrica".utf8), state: &i)
        XCTAssertEqual(try DoubleRatchet.decrypt(m1, state: &r, prekeySeed: ids.r.prekey), Data("simétrica".utf8))
        let m2 = try DoubleRatchet.encrypt(Data("volta".utf8), state: &r)
        XCTAssertEqual(try DoubleRatchet.decrypt(m2, state: &i, prekeySeed: ids.i.prekey), Data("volta".utf8))
        // Também aqui a primeira mensagem saiu elevada: "desde a primeira" vale nos dois lados.
        XCTAssertTrue(DoubleRatchet.postQuantumFromFirstMessage(i))
        XCTAssertTrue(DoubleRatchet.postQuantumFromFirstMessage(r))
    }

    /// A semente estática do INICIADOR não abre nada nem quando ele não tem chave nenhuma
    /// pendente. Um respondedor hostil mira a pré-chave do iniciador na primeira resposta; o
    /// iniciador entrega a própria semente em toda decifragem, como o app faz, e mesmo assim
    /// recusa — a pré-chave só vale para quem RESPONDE, na primeira cadeia que recebe.
    func testInitiatorPrekey_isNeverAccepted_evenWithNothingPending() throws {
        for initiatorPQ in [false, true] {
            let ids = try identities()
            var i = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                          peerIdentityPublicKey: ids.r.pk, postQuantum: initiatorPQ),
                         sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey)
            var r = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
            // Com o PQ ligado o iniciador anunciaria uma efêmera; mandamos a 1ª sem espaço para o
            // anúncio, para ele ficar sem NADA pendente nos dois casos.
            let m1 = try DoubleRatchet.encrypt(Data("oi".utf8), state: &i.st, maxTokenChars: 600, policy: .never)
            XCTAssertNil(i.st.pqSeed, "premissa: nada pendente")
            r.st.pqPeerPub = ids.i.prekeyPub              // o respondedor hostil mira a estática do iniciador
            XCTAssertEqual(try dec(m1, &r), "oi")
            let hostile = try enc("encapsulado para a pré-chave do iniciador", &r)
            XCTAssertTrue(hostile.hasPrefix("BLKH01E.2."), "premissa: encapsulou")
            let before = i.st
            XCTAssertThrowsError(try dec(hostile, &i), "iniciador com PQ ligado? \(initiatorPQ)") {
                XCTAssertEqual($0 as? RatchetError, .undecryptable)
            }
            XCTAssertEqual(i.st, before)
        }
    }

    /// A resposta só abre com a semente EFÊMERA do iniciador. Um adversário com tudo o que é
    /// clássico do iniciador E a semente da pré-chave dele (estática, do cofre) não a abre.
    func testTheReplyIsBoundToTheEphemeralKey_notToTheInitiatorPrekey() throws {
        var (i, r, ids) = try pair()
        XCTAssertEqual(try dec(try enc("oi", &i), &r), "oi")
        let reply = try enc("resposta", &r)
        for seed in [ids.i.prekey, try XWing.generateSeed()] {
            var thief = i
            thief.st.pqSeed = seed
            XCTAssertThrowsError(try dec(reply, &thief)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
        }
        XCTAssertEqual(try dec(reply, &i), "resposta")
    }

    // MARK: - 3. A semente estática só vale na primeira cadeia

    /// Conversa que começou CLÁSSICA (o iniciador não tinha a pré-chave): o respondedor entrega a
    /// semente em toda decifragem e ela nunca é usada. A elevação segue a de sempre, com chaves
    /// efêmeras — em particular, o respondedor NÃO anuncia a pública estática.
    func testClassicalStart_thePrekeyIsNeverUsed_andIsNotAdvertised() throws {
        var (i, r, ids) = try pair(iKnows: false)
        let m1 = try enc("clássica", &i)
        XCTAssertTrue(m1.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(try dec(m1, &r), "clássica")
        let m2 = try enc("elevo na resposta", &r)
        XCTAssertTrue(m2.hasPrefix("BLKH01E.2."))
        let advertised = try XCTUnwrap(r.st.pqSeed, "o respondedor anunciou uma chave nesta resposta")
        XCTAssertNotEqual(advertised, ids.r.prekey, "efêmera, desta conversa — não a pré-chave")
        XCTAssertEqual(try dec(m2, &i), "elevo na resposta")
        let m3 = try enc("fecho", &i)
        XCTAssertEqual(try dec(m3, &r), "fecho")
        for st in [i.st, r.st] {
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established); XCTAssertNil(st.pqSeed)
            XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(st), "elevou depois: não pode dizer \"desde a primeira\"")
        }
        // E segue falso por mais que a conversa renove: o que conta é como ela COMEÇOU.
        let fast = RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 2)
        for k in 0..<6 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i, policy: fast), &r, policy: fast), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r, policy: fast), &i, policy: fast), "r\(k)")
        }
        XCTAssertGreaterThan(DoubleRatchet.postQuantumMixCount(i.st), 2, "premissa: renovou")
        for st in [i.st, r.st] { XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(st)) }
    }

    /// Depois da primeira cadeia, um texto cifrado endereçado à pré-chave não abre: aceitar a chave
    /// estática mais tarde só serviria de oráculo a um contato. Aqui o "contato" reinicia a sessão
    /// dele (como quem remove e adiciona de novo) conhecendo a pré-chave, e o respondedor — que já
    /// tem a conversa em andamento — recusa sem alterar nada.
    func testPrekeyIsNotAcceptedAfterTheFirstChain() throws {
        var (i, r, ids) = try pair(iKnows: false)
        XCTAssertEqual(try dec(try enc("começo clássico", &i), &r), "começo clássico")
        let before = r.st
        var restarted = try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                     peerIdentityPublicKey: ids.r.pk, peerPQPublicKey: ids.r.prekeyPub)
        let m = try DoubleRatchet.encrypt(Data("sessão reiniciada".utf8), state: &restarted)
        XCTAssertTrue(m.hasPrefix("BLKH01E.2."))
        XCTAssertThrowsError(try dec(m, &r)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
        XCTAssertEqual(r.st, before)
        // Um respondedor que ainda não recebeu nada abre a mesma mensagem: a recusa acima é pela
        // posição na conversa, não pelo bloco.
        var fresh = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        XCTAssertEqual(try dec(m, &fresh), "sessão reiniciada")
    }

    /// O mesmo, com um contato que segue a conversa CERTA (raiz em dia) e, no meio dela, encapsula
    /// para a pré-chave em vez de para uma chave anunciada. Sem a trava da primeira cadeia isto
    /// abriria — e daria ao contato um jeito de forçar misturas (e zerar o relógio da renovação)
    /// sem que este lado tenha anunciado nada. Vale para conversa que começou pela pré-chave e
    /// para a que começou clássica.
    func testMidConversationEncapsulationToThePrekey_isRefused() throws {
        for iKnows in [true, false] {
            var (i, r, ids) = try pair(iKnows: iKnows)
            for k in 0..<3 {
                XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
                XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
            }
            let mixes = DoubleRatchet.postQuantumMixCount(r.st)
            // O contato "esquece" que já elevou e passa a mirar a pré-chave do respondedor. Para
            // ele abrir uma cadeia de envio nova (é nela que se encapsula), a conversa dá uma volta.
            XCTAssertEqual(try dec(try enc("vai", &i), &r), "vai")
            i.st.pqSent = nil
            i.st.pqPeerPub = ids.r.prekeyPub
            XCTAssertEqual(try dec(try enc("gira a cadeia", &r), &i), "gira a cadeia")
            let hostile = try enc("encapsulado para a pré-chave", &i)
            XCTAssertTrue(hostile.hasPrefix("BLKH01E.2."), "premissa: o contato encapsulou")
            let before = r.st
            XCTAssertThrowsError(try dec(hostile, &r), "começo pela pré-chave? \(iKnows)") {
                XCTAssertEqual($0 as? RatchetError, .undecryptable)
            }
            XCTAssertEqual(r.st, before)
            XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r.st), mixes)
        }
    }

    /// Estado de respondedor gravado por uma versão anterior (sem nenhum campo novo), ainda sem ter
    /// recebido nada: a pré-chave vem na decifragem, então ele abre a primeira leva elevada.
    func testResponderStateWrittenBy190_opensAPrekeyFirstFlight() throws {
        let ids = try identities()
        let old = try Legacy190DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                        peerIdentityPublicKey: ids.i.pk)
        var r = Side(st: try JSONDecoder().decode(RatchetState.self, from: try JSONEncoder().encode(old)),
                     sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        var i = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                      peerIdentityPublicKey: ids.r.pk, peerPQPublicKey: ids.r.prekeyPub),
                     sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey)
        XCTAssertEqual(try dec(try enc("para um estado antigo", &i), &r), "para um estado antigo")
        XCTAssertEqual(try dec(try enc("resposta", &r), &i), "resposta")
        for st in [i.st, r.st] { XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established) }
    }

    // MARK: - 4. Conhecimento assimétrico e contato em versão anterior

    /// Só um dos lados tem a pré-chave do outro (o outro recebeu a chave por um caminho antigo, ou
    /// pela lista de um grupo). Nenhuma combinação pode custar mensagem, e todas terminam elevadas.
    func testAsymmetricKnowledge_neverCostsAMessage() throws {
        for (iKnows, rKnows) in [(true, false), (false, true), (false, false), (true, true)] {
            var (i, r, _) = try pair(iKnows: iKnows, rKnows: rKnows)
            for k in 0..<4 {
                XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)", "i sabe=\(iKnows) r sabe=\(rKnows)")
                XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)", "i sabe=\(iKnows) r sabe=\(rKnows)")
            }
            for st in [i.st, r.st] {
                XCTAssertEqual(DoubleRatchet.postQuantumFromFirstMessage(st), iKnows, "só conta o que o INICIADOR sabia")
                XCTAssertEqual(DoubleRatchet.postQuantumStatus(st), .established, "i sabe=\(iKnows) r sabe=\(rKnows)")
                XCTAssertNil(st.pqSeed); XCTAssertNil(st.pqPeerPub)
                XCTAssertEqual(DoubleRatchet.postQuantumMixCount(st), 2)
            }
        }
    }

    /// O contato está na 1.9.0 (não conhece pré-chave, não publica uma): nada muda para ele. O lado
    /// novo entrega a própria semente em toda decifragem e ela nunca é usada.
    func testPeerOn190_inBothRoles_unaffected() throws {
        for newIsInitiator in [true, false] {
            let ids = try identities()
            let mine = newIsInitiator ? ids.i : ids.r, theirs = newIsInitiator ? ids.r : ids.i
            var new = Side(st: try DoubleRatchet.initialize(identityPrivateKey: mine.sk, identityPublicKey: mine.pk,
                                                            peerIdentityPublicKey: theirs.pk),
                           sk: mine.sk, pk: mine.pk, prekey: mine.prekey)
            var old = try Legacy190DoubleRatchet.initialize(identityPrivateKey: theirs.sk, identityPublicKey: theirs.pk,
                                                            peerIdentityPublicKey: mine.pk)
            func oldEnc(_ s: String) throws -> String { try Legacy190DoubleRatchet.encrypt(Data(s.utf8), state: &old) }
            func oldDec(_ b: String) throws -> String { String(decoding: try Legacy190DoubleRatchet.decrypt(b, state: &old), as: UTF8.self) }
            for k in 0..<5 {
                if newIsInitiator {
                    XCTAssertEqual(try oldDec(try enc("n\(k)", &new)), "n\(k)")
                    XCTAssertEqual(try dec(try oldEnc("o\(k)"), &new), "o\(k)")
                } else {
                    XCTAssertEqual(try dec(try oldEnc("o\(k)"), &new), "o\(k)")
                    XCTAssertEqual(try oldDec(try enc("n\(k)", &new)), "n\(k)")
                }
            }
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(new.st), .established, "novo inicia? \(newIsInitiator)")
            XCTAssertEqual(Legacy190DoubleRatchet.postQuantumStatus(old), .established)
        }
    }

    /// Iniciador com o caminho pós-quântico DESLIGADO não usa a pré-chave: a conversa nasce em v1,
    /// e o respondedor (que entrega a semente em toda decifragem) lê normalmente.
    func testInitiatorWithPostQuantumOff_startsClassical() throws {
        let ids = try identities()
        var i = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                      peerIdentityPublicKey: ids.r.pk, postQuantum: false,
                                                      peerPQPublicKey: ids.r.prekeyPub),
                     sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey)
        var r = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                      peerIdentityPublicKey: ids.i.pk),
                     sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        XCTAssertFalse(DoubleRatchet.postQuantumFromFirstMessage(i.st), "não usou a pré-chave: não pode dizer \"desde a primeira\"")
        let m1 = try enc("desligado", &i)
        XCTAssertTrue(m1.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(wireBytes(m1), base)
        for k in 0..<3 {
            XCTAssertEqual(try dec(k == 0 ? m1 : try enc("i\(k)", &i), &r), k == 0 ? "desligado" : "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
        }
    }

    // MARK: - 5. Perda, fora de ordem, primeira leva longa

    /// Primeira leva LONGA, lida de trás para a frente (a ordem é do transporte, e uma fila
    /// acumulada pode chegar com a mais nova primeiro). Toda mensagem dela leva o anúncio da chave
    /// efêmera — sem o teto de 8 das cadeias comuns — para que a resposta encapsule seja qual for
    /// a primeira que o respondedor abrir.
    func testLongFirstFlight_readNewestFirst_theReplyStillUsesTheEphemeralKey() throws {
        var (i, r, _) = try pair()
        var flight: [String] = []
        for k in 0..<12 { flight.append(try enc("m\(k)", &i)) }
        for b in flight { XCTAssertEqual(wireBytes(b), base + kemCt + advert, "toda a primeira leva anuncia") }
        XCTAssertEqual(try dec(flight[11], &r), "m11")
        let reply = try enc("li a última primeiro", &r)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.2."), "encapsulou para a efêmera mesmo lendo a 12ª primeiro")
        for k in (0..<11).reversed() { XCTAssertEqual(try dec(flight[k], &r), "m\(k)") }
        XCTAssertEqual(try dec(reply, &i), "li a última primeiro")
        XCTAssertNil(i.st.pqSeed, "a efêmera foi usada e apagada já na primeira resposta")
        for st in [i.st, r.st] { XCTAssertEqual(DoubleRatchet.postQuantumMixCount(st), 2) }
        // O anúncio sem teto é só da primeira leva: a cadeia seguinte volta ao tamanho de sempre.
        XCTAssertEqual(wireBytes(try enc("depois", &i)), base)
    }

    /// O anúncio sem teto vale só para a conversa que nasceu pela pré-chave. Começo clássico
    /// continua com o teto de 8 por cadeia (contato que não responde não custa 1,3 KB por
    /// mensagem para sempre).
    func testClassicalStart_keepsTheAdvertCap() throws {
        var (i, _, _) = try pair(iKnows: false)
        var sizes: [Int] = []
        for k in 0..<10 { sizes.append(wireBytes(try enc("m\(k)", &i))) }
        XCTAssertEqual(sizes, Array(repeating: base + advert, count: 8) + [base, base])
    }

    /// O limite que sobra: a primeira mensagem que o respondedor abre não tinha ESPAÇO para o
    /// anúncio (a poucos bytes do teto de tamanho). Ele responde sem encapsular — a raiz tem só o
    /// segredo da pré-chave (uma mistura) — e a direção dele eleva na troca seguinte. Nada se
    /// perde, nada volta a ser clássico; o que muda é que, até ali, a conversa se apoia na chave
    /// estática. `postQuantumMixCount` é o que distingue.
    func testFirstReadHadNoRoomForTheAdvert_staticOnlyUntilTheNextExchange() throws {
        var (i, r, _) = try pair()
        let tight = try DoubleRatchet.encrypt(Data("sem espaço".utf8), state: &i.st, maxTokenChars: 2000, policy: .never)
        XCTAssertEqual(wireBytes(tight), base + kemCt, "premissa: elevada, mas sem o anúncio")
        XCTAssertEqual(try dec(tight, &r), "sem espaço")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r.st), .established)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r.st), 1, "só a pré-chave, por enquanto")
        let reply = try enc("respondo sem chave sua", &r)
        XCTAssertTrue(reply.hasPrefix("BLKH01E.1."))
        XCTAssertEqual(try dec(reply, &i), "respondo sem chave sua")
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(i.st), 1)
        for k in 0..<2 {
            XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
            XCTAssertEqual(try dec(try enc("r\(k)", &r), &i), "r\(k)")
        }
        for st in [i.st, r.st] {
            XCTAssertEqual(DoubleRatchet.postQuantumMixCount(st), 2, "a chave efêmera entrou na troca seguinte")
            XCTAssertNil(st.pqSeed)
        }
    }

    /// O freio de quem RESPONDE não pode custar a primeira leva: com o caminho pós-quântico
    /// desligado ele não anuncia nem encapsula, mas lê o que foi encapsulado para a pré-chave dele.
    func testResponderWithPostQuantumOff_stillReadsThePrekeyFirstFlight() throws {
        let ids = try identities()
        var i = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                                      peerIdentityPublicKey: ids.r.pk, peerPQPublicKey: ids.r.prekeyPub),
                     sk: ids.i.sk, pk: ids.i.pk, prekey: ids.i.prekey)
        var r = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                      peerIdentityPublicKey: ids.i.pk, postQuantum: false),
                     sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        XCTAssertEqual(try dec(try enc("para quem desligou", &i), &r), "para quem desligou")
        for k in 0..<3 {
            let b = try enc("r\(k)", &r)
            XCTAssertTrue(b.hasPrefix("BLKH01E.1."), "desligado: não encapsula")
            XCTAssertEqual(try dec(b, &i), "r\(k)")
            XCTAssertEqual(try dec(try enc("i\(k)", &i), &r), "i\(k)")
        }
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r.st), 1, "limite do freio: só o segredo da pré-chave")
        // O anúncio sem teto era só da primeira leva. Daqui em diante o iniciador segue anunciando
        // (ainda não recebeu elevação nenhuma), mas com o teto de 8 por cadeia de volta.
        DoubleRatchet.setPostQuantum(true, state: &i.st)          // desfaz o silêncio aprendido com as respostas em v1
        XCTAssertEqual(try dec(try enc("gira", &r), &i), "gira")
        var sizes: [Int] = []
        for k in 0..<10 { sizes.append(wireBytes(try enc("x\(k)", &i))) }
        XCTAssertEqual(sizes, Array(repeating: base + advert, count: 8) + [base, base])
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
        mutating func below(_ n: Int) -> Int { Int(next() % UInt64(n)) }
    }

    /// Agendas aleatórias com perda e fora de ordem, em todas as combinações de quem conhece a
    /// pré-chave de quem, com a renovação ligada em cadência agressiva. Toda mensagem ENTREGUE abre.
    func testRandomSchedules_everyDeliveredMessageOpens() throws {
        let policy = RenewalPolicy(everyTurns: 3, everySeconds: .infinity, advertPerChain: 2)
        var delivered = 0, elevatedFirst = 0, renewed = 0
        for seed in 0..<48 {
            var rng = RNG(s: UInt64(seed) &* 7919 &+ 11)
            let iKnows = seed % 4 != 3, rKnows = seed % 2 == 0
            var (i, r, _) = try pair(iKnows: iKnows, rKnows: rKnows)
            var first = true
            for round in 0..<14 {
                for fromI in [true, false] {
                    var burst: [(String, String)] = []
                    for j in 0..<(1 + rng.below(4)) {
                        let t = "s\(seed) \(fromI ? "i" : "r")\(round).\(j)"
                        let b = fromI ? try enc(t, &i, policy: policy) : try enc(t, &r, policy: policy)
                        if first { first = false; if b.hasPrefix("BLKH01E.2.") { elevatedFirst += 1 } }
                        burst.append((t, b))
                    }
                    // perde algumas (nunca a rajada inteira), embaralha o resto
                    var kept = burst.filter { _ in rng.below(5) != 0 }
                    if kept.isEmpty { kept = [burst[rng.below(burst.count)]] }
                    for k in stride(from: kept.count - 1, to: 0, by: -1) { kept.swapAt(k, rng.below(k + 1)) }
                    for (t, b) in kept {
                        let got = fromI ? try dec(b, &r, policy: policy) : try dec(b, &i, policy: policy)
                        XCTAssertEqual(got, t, "semente \(seed)")
                        delivered += 1
                    }
                }
            }
            XCTAssertNotEqual(DoubleRatchet.postQuantumStatus(i.st), .classical, "semente \(seed)")
            if DoubleRatchet.postQuantumMixCount(i.st) > 2 { renewed += 1 }
        }
        XCTAssertEqual(elevatedFirst, 36, "3 em cada 4 agendas: o iniciador conhecia a pré-chave")
        XCTAssertGreaterThan(renewed, 40, "a renovação segue funcionando depois de um começo por pré-chave")
        XCTAssertGreaterThan(delivered, 2000)
    }

    // MARK: - 6. O que a semente estática roubada entrega — e onde para

    /// O adversário gravou tudo, quebra DH (logo tem as privadas de identidade e os pares de
    /// ratchet) e um dia obtém a semente estática do RESPONDEDOR. Ele lê a primeira leva do
    /// iniciador: é o limite documentado da pré-chave. Da primeira resposta em diante a raiz leva
    /// um segredo de chave efêmera que ele não tem, e a conversa se fecha para ele.
    func testStolenResponderPrekey_readsTheFirstFlightOnly() throws {
        var (i, r, ids) = try pair()
        // O adversário monta o respondedor sozinho: é determinístico a partir da identidade.
        var thief = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        let m1 = try enc("primeira leva", &i)
        XCTAssertEqual(try dec(m1, &r), "primeira leva")
        // Ele recebe o mesmo bloco e o par de ratchet que R gerou ao responder (quebrou o DH).
        XCTAssertEqual(String(decoding: try DoubleRatchet.decrypt(m1, state: &thief.st, policy: .never,
                                                                  forcedDH: (r.st.dhSelfPriv, r.st.dhSelfPub),
                                                                  prekey: thief.prekey), as: UTF8.self),
                       "primeira leva", "limite documentado: a pré-chave é estática")
        XCTAssertEqual(try dec(try enc("resposta", &r), &i), "resposta")
        let m3 = try enc("depois da resposta", &i)
        XCTAssertEqual(try dec(m3, &r), "depois da resposta")
        XCTAssertThrowsError(try DoubleRatchet.decrypt(m3, state: &thief.st, policy: .never,
                                                       forcedDH: (r.st.dhSelfPriv, r.st.dhSelfPub), prekey: thief.prekey),
                             "o segredo encapsulado para a chave efêmera do iniciador não está ao alcance dele") {
            XCTAssertEqual($0 as? RatchetError, .undecryptable)
        }
    }

    /// O mesmo adversário, com a primeira leva LONGA e lida de trás para a frente — o caso que a
    /// revisão independente da 1.11.0 usou para derrubar a afirmação acima quando o anúncio tinha
    /// teto: o respondedor abria primeiro uma mensagem sem anúncio, respondia sem encapsular, e o
    /// ladrão seguia lendo. Com o anúncio em toda a primeira leva, ele perde a conversa na
    /// primeira resposta também aqui.
    func testStolenResponderPrekey_longFlightReadNewestFirst_stillLosesAtTheFirstReply() throws {
        var (i, r, ids) = try pair()
        var thief = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.r.prekey)
        var flight: [String] = []
        for k in 0..<12 { flight.append(try enc("m\(k)", &i)) }
        XCTAssertEqual(try dec(flight[11], &r), "m11")
        XCTAssertEqual(String(decoding: try DoubleRatchet.decrypt(flight[11], state: &thief.st, policy: .never,
                                                                  forcedDH: (r.st.dhSelfPriv, r.st.dhSelfPub),
                                                                  prekey: thief.prekey), as: UTF8.self), "m11")
        for k in 0..<11 {                                     // o resto da primeira leva: os dois leem
            XCTAssertEqual(try dec(flight[k], &r), "m\(k)")
            XCTAssertEqual(try dec(flight[k], &thief), "m\(k)")
        }
        XCTAssertEqual(try dec(try enc("resposta", &r), &i), "resposta")
        var read = 0
        for k in 0..<3 {
            let b = try enc("segunda cadeia \(k)", &i)
            XCTAssertEqual(try dec(b, &r), "segunda cadeia \(k)")
            if (try? DoubleRatchet.decrypt(b, state: &thief.st, policy: .never,
                                           forcedDH: (r.st.dhSelfPriv, r.st.dhSelfPub), prekey: thief.prekey)) != nil { read += 1 }
        }
        XCTAssertEqual(read, 0, "da primeira resposta em diante, nada")
    }

    /// A semente estática do INICIADOR não abre nada: nenhuma mistura da conversa a usa.
    func testStolenInitiatorPrekey_opensNothing() throws {
        var (i, r, ids) = try pair()
        let m1 = try enc("um", &i)
        var thief = Side(st: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                                          peerIdentityPublicKey: ids.i.pk),
                         sk: ids.r.sk, pk: ids.r.pk, prekey: ids.i.prekey)
        XCTAssertThrowsError(try dec(m1, &thief)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
        XCTAssertEqual(try dec(m1, &r), "um")
    }

    // MARK: - 7. A guarda da semente no cofre

    @MainActor
    func testVaultKeepsThePrekeySeed_underTheMasterKey() throws {
        let vault = Vault(device: SoftwareDeviceKeystore(key: SymmetricKey(data: Data(repeating: 7, count: 32))))
        let (_, session) = try vault.create(password: "s3nha", kdf: .testFast())
        let blobs = InMemoryBlobStore()
        let store = try VaultStore(session: session, blobs: blobs)
        XCTAssertNil(try store.messagePrekeySeed())
        XCTAssertThrowsError(try store.setMessagePrekeySeed(Data(count: 5)), "tamanho errado, mesmo sem nada gravado") {
            XCTAssertEqual($0 as? VaultError, .invalidArgument)
        }
        XCTAssertNil(try store.messagePrekeySeed())
        let seed = try XWing.generateSeed()
        try store.setMessagePrekeySeed(seed)
        XCTAssertEqual(try store.messagePrekeySeed(), seed)
        // Não interfere na identidade (blob separado: a identidade segue com os 64 bytes de sempre).
        XCTAssertNil(try store.messageIdentity())
        try store.setMessageIdentity(Data(repeating: 1, count: 64))
        XCTAssertEqual(try store.messageIdentity()?.count, 64)
        XCTAssertEqual(try store.messagePrekeySeed(), seed)
        let raw = try XCTUnwrap(try blobs.get(try session.storageKey("msg-pq-prekey")))
        XCTAssertNil(raw.range(of: seed), "no disco só existe cifrada")
        // Cifrada com o identificador DELA: o blob da pré-chave não abre como se fosse a identidade.
        let (wf, ct) = try XCTUnwrap(VaultStore.unpackBlob(raw))
        XCTAssertEqual(try session.decryptFile(wrappedFileKey: wf, ciphertext: ct, fileID: "__msg_pq_prekey__"), seed)
        XCTAssertThrowsError(try session.decryptFile(wrappedFileKey: wf, ciphertext: ct, fileID: "__msg_identity__"))
        // Grava UMA vez: trocar deixaria sem leitura a 1ª mensagem de quem já tem a pública antiga.
        XCTAssertNoThrow(try store.setMessagePrekeySeed(seed), "regravar a mesma é inofensivo")
        XCTAssertThrowsError(try store.setMessagePrekeySeed(try XWing.generateSeed())) { XCTAssertEqual($0 as? VaultError, .invalidArgument) }
        XCTAssertThrowsError(try store.setMessagePrekeySeed(Data(count: 5))) { XCTAssertEqual($0 as? VaultError, .invalidArgument) }
        XCTAssertEqual(try store.messagePrekeySeed(), seed)
    }
}
