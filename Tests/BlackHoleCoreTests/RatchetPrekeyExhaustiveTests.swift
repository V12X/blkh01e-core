import XCTest
import CryptoKit
@testable import BlackHoleCore

/// TODA agenda curta de uma conversa que começa pela PRÉ-CHAVE (a busca de `RatchetExhaustiveTests`
/// nunca passa `peerPQPublicKey`). Escrita pela revisão adversarial independente da 1.11.0 e
/// trazida para a suíte quase sem alteração. Operações: enviar (com ou sem espaço para o anúncio),
/// entregar qualquer bloco pendente, perder qualquer bloco pendente, trancar/reabrir (JSON), ligar
/// e desligar o caminho pós-quântico. Todo bloco ENTREGUE tem de abrir, a semente estática nunca
/// pode aparecer no estado, e toda folha tem de fechar limpa: depois de idas e voltas sem perda,
/// os dois lados elevados, "desde a primeira mensagem" verdadeiro e pelo menos DUAS misturas — a
/// segunda é a da chave efêmera; com uma só a conversa estaria apoiada apenas na chave estática.
final class RatchetPrekeyExhaustiveTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    /// O padrão cabe no CI; `BLKH01E_DEEP=1` vai um nível além (cerca de um minuto).
    private var deep: Bool { ProcessInfo.processInfo.environment["BLKH01E_DEEP"] == "1" }
    private struct Ident { let sk: Data, pk: Data, seed: Data, pub: Data }
    private func idents() throws -> (i: Ident, r: Ident) {
        func one() throws -> Ident {
            let (sk, pk) = SecureMessage.generateIdentity()
            let seed = try XWing.generateSeed()
            return Ident(sk: sk, pk: pk, seed: seed, pub: try XWing.publicKey(seed: seed))
        }
        func lexLess(_ a: Data, _ b: Data) -> Bool {
            for (x, y) in zip(a, b) where x != y { return x < y }
            return a.count < b.count
        }
        let a = try one(), b = try one()
        return lexLess(b.pk, a.pk) ? (a, b) : (b, a)
    }

    struct Msg { let text: String; let block: String; let toR: Bool }
    struct Node {
        var i: RatchetState, r: RatchetState
        var pending: [Msg] = []
        var sentI = 0, sentR = 0, drops = 0, toggles = 0, counter = 0
        var trace: [String] = []
    }
    struct Limits { let depth: Int; let sends: Int; let drops: Int; let toggles: Int; let noRoom: Bool; let policy: RenewalPolicy }

    var leaves = 0, opsDone = 0
    var failures: [String] = []
    var iSeed = Data(), rSeed = Data()
    var lim = Limits(depth: 0, sends: 0, drops: 0, toggles: 0, noRoom: false, policy: .never)
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func send(_ n: inout Node, fromI: Bool, cap: Int) -> Bool {
        n.counter += 1
        let text = "\(fromI ? "i" : "r")\(n.counter)"
        do {
            let b = fromI
                ? try DoubleRatchet.encrypt(Data(text.utf8), state: &n.i, maxTokenChars: cap, policy: lim.policy, now: now)
                : try DoubleRatchet.encrypt(Data(text.utf8), state: &n.r, maxTokenChars: cap, policy: lim.policy, now: now)
            n.pending.append(Msg(text: text, block: b, toR: fromI))
            n.trace.append("S\(fromI ? "I" : "R")\(cap < 5000 ? "*" : "")")
            return true
        } catch RatchetError.notReady where !fromI {
            return false
        } catch {
            failures.append("encrypt threw \(error): \(n.trace.joined(separator: " "))")
            return false
        }
    }
    func deliver(_ n: inout Node, _ k: Int) -> Bool {
        let m = n.pending.remove(at: k)
        n.trace.append("D\(k)\(m.toR ? "→R" : "→I")")
        do {
            let p = m.toR
                ? try DoubleRatchet.decrypt(m.block, state: &n.r, policy: lim.policy, now: now, prekey: rSeed)
                : try DoubleRatchet.decrypt(m.block, state: &n.i, policy: lim.policy, now: now, prekey: iSeed)
            if p != Data(m.text.utf8) { failures.append("wrong text: \(n.trace.joined(separator: " "))"); return false }
            if n.r.pqSeed == rSeed || n.i.pqSeed == iSeed { failures.append("static seed in state: \(n.trace.joined(separator: " "))"); return false }
            return true
        } catch {
            failures.append("did not open (\(error)): \(n.trace.joined(separator: " "))")
            return false
        }
    }
    func close(_ node: Node) {
        var n = node
        leaves += 1
        n.trace.append("|")
        // everything in the air arrives late, newest first
        while !n.pending.isEmpty { if !deliver(&n, n.pending.count - 1) { return } }
        DoubleRatchet.setPostQuantum(true, state: &n.i); DoubleRatchet.setPostQuantum(true, state: &n.r)
        for _ in 0..<4 {
            guard send(&n, fromI: true, cap: DoubleRatchet.maxTokenChars), deliver(&n, 0) else {
                if failures.isEmpty { failures.append("close: I could not send: \(n.trace.joined(separator: " "))") }
                return
            }
            guard send(&n, fromI: false, cap: DoubleRatchet.maxTokenChars), deliver(&n, 0) else {
                if failures.count < 20 { failures.append("close: R could not send/open: \(n.trace.joined(separator: " "))") }
                return
            }
        }
        for (name, st) in [("I", n.i), ("R", n.r)] {
            if DoubleRatchet.postQuantumStatus(st) != .established { failures.append("close: \(name) not established: \(n.trace.joined(separator: " "))") }
            if !DoubleRatchet.postQuantumFromFirstMessage(st) { failures.append("close: \(name) pqFirst false: \(n.trace.joined(separator: " "))") }
            if DoubleRatchet.postQuantumMixCount(st) < 2 { failures.append("close: \(name) only \(DoubleRatchet.postQuantumMixCount(st)) mix (static only): \(n.trace.joined(separator: " "))") }
        }
    }
    func explore(_ n: Node, depth: Int) {
        guard failures.count < 12 else { return }
        if depth == 0 { close(n); return }
        opsDone += 1
        var moved = false
        for fromI in [true, false] {
            guard (fromI ? n.sentI : n.sentR) < lim.sends else { continue }
            for cap in lim.noRoom ? [DoubleRatchet.maxTokenChars, 2000] : [DoubleRatchet.maxTokenChars] {
                var c = n
                if fromI { c.sentI += 1 } else { c.sentR += 1 }
                if send(&c, fromI: fromI, cap: cap) { moved = true; explore(c, depth: depth - 1) }
            }
        }
        for k in n.pending.indices {
            var c = n
            if deliver(&c, k) { moved = true; explore(c, depth: depth - 1) } else { return }
            if n.drops < lim.drops {
                var d = n
                d.trace.append("X\(k)"); d.pending.remove(at: k); d.drops += 1
                moved = true; explore(d, depth: depth - 1)
            }
        }
        if n.toggles < lim.toggles {
            for side in 0..<2 {
                var c = n
                c.toggles += 1
                let on = (side == 0 ? c.i.pqOff : c.r.pqOff) == true
                if side == 0 { DoubleRatchet.setPostQuantum(on, state: &c.i) } else { DoubleRatchet.setPostQuantum(on, state: &c.r) }
                c.trace.append("PQ\(side == 0 ? "I" : "R")=\(on)")
                // lock/reopen at the same time: the JSON round trip must be invisible
                c.i = try! JSONDecoder().decode(RatchetState.self, from: try! JSONEncoder().encode(c.i))
                c.r = try! JSONDecoder().decode(RatchetState.self, from: try! JSONEncoder().encode(c.r))
                moved = true; explore(c, depth: depth - 1)
            }
        }
        if !moved { close(n) }
    }

    func search(_ name: String, _ l: Limits, iKnows: Bool = true, rKnows: Bool = true) throws {
        lim = l; leaves = 0; opsDone = 0; failures = []
        let ids = try idents()
        iSeed = ids.i.seed; rSeed = ids.r.seed
        let root = Node(
            i: try DoubleRatchet.initialize(identityPrivateKey: ids.i.sk, identityPublicKey: ids.i.pk,
                                            peerIdentityPublicKey: ids.r.pk, peerPQPublicKey: iKnows ? ids.r.pub : nil),
            r: try DoubleRatchet.initialize(identityPrivateKey: ids.r.sk, identityPublicKey: ids.r.pk,
                                            peerIdentityPublicKey: ids.i.pk, peerPQPublicKey: rKnows ? ids.i.pub : nil))
        explore(root, depth: l.depth)
    }

    func testEveryShortSchedule_prekeyStart_noRenewal() throws {
        try search("sem renovação", Limits(depth: deep ? 7 : 6, sends: 3, drops: 1, toggles: 0, noRoom: true, policy: .never))
        XCTAssertEqual(failures, [])
        XCTAssertGreaterThan(leaves, 1_500, "a busca encolheu: \(leaves) folhas")
    }

    func testEveryShortSchedule_prekeyStart_renewalOnEveryChain() throws {
        try search("renovação a cada cadeia", Limits(depth: deep ? 8 : 7, sends: 3, drops: 1, toggles: 0, noRoom: false,
                                                     policy: RenewalPolicy(everyTurns: 1, everySeconds: .infinity, advertPerChain: 1)))
        XCTAssertEqual(failures, [])
        XCTAssertGreaterThan(leaves, 1_000, "a busca encolheu: \(leaves) folhas")
    }

    /// Com o freio ligado e desligado no meio. Aqui a entrega continua obrigatória, mas o fecho
    /// não: um lado que ficou com o caminho desligado enquanto a conversa nascia só recebe um
    /// segredo de chave efêmera na renovação (limite documentado do freio), e quatro idas e voltas
    /// não bastam. As falhas de fecho ("close:") são, por isso, toleradas neste teste — e só neste.
    func testEveryShortSchedule_prekeyStart_killSwitchToggles_neverCostAMessage() throws {
        try search("freio", Limits(depth: deep ? 6 : 5, sends: 2, drops: 1, toggles: 2, noRoom: true,
                                   policy: RenewalPolicy(everyTurns: 2, everySeconds: .infinity, advertPerChain: 1)))
        XCTAssertEqual(failures.filter { !$0.hasPrefix("close:") }, [])
        XCTAssertGreaterThan(leaves, 400, "a busca encolheu: \(leaves) folhas")
    }
}
