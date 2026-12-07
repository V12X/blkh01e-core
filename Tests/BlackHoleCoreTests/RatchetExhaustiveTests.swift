import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Busca EXAUSTIVA de agendas pequenas, com o ratchet 1.8.0 de verdade como ORÁCULO.
///
/// As agendas aleatórias (RatchetPQTests, RatchetLegacy180Tests) cobrem conversas longas por
/// amostragem. Aqui é o contrário: conversas curtas, mas TODAS — toda intercalação de enviar,
/// entregar em qualquer ordem, perder para sempre e entregar em dobro, até uma profundidade fixa.
/// Um defeito de máquina de estados que dependa de uma ordem específica de 5 ou 6 eventos não
/// escapa por sorte.
///
/// O oráculo: uma conversa 1.8.0 (cópia congelada) vive a MESMA agenda em paralelo. Regra única:
///   • o que o 1.8.0 entrega, o núcleo novo entrega, com o mesmo texto;
///   • o que o 1.8.0 recusa (replay), o núcleo novo recusa — sem mexer no estado;
///   • quem não pode enviar no 1.8.0 (respondedor antes da 1ª) não pode no novo.
/// Em cada folha a conversa é levada a um fecho limpo: tem de terminar ELEVADA nos dois lados, as
/// mensagens que ainda estavam "no ar" têm de abrir atrasadas, e o tamanho tem de voltar ao normal.
final class RatchetExhaustiveTests: XCTestCase {

    override func setUpWithError() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
    }

    private struct Msg { let new: String; let old: String; let text: String; let toR: Bool }

    private struct Node {
        var ni: RatchetState, nr: RatchetState                       // núcleo novo
        var oi: Legacy180RatchetState, or: Legacy180RatchetState     // oráculo 1.8.0
        var pending: [Msg] = []
        var delivered: [Msg] = []
        var sentI = 0, sentR = 0, counter = 0
        var dups = 0, drops = 0
    }

    private struct Limits {
        let depth: Int; let sendsPerSide: Int; let dups: Int; let drops: Int
        /// Cadência da renovação nesta busca. `.never` fixa a elevação inicial e o tamanho em regime;
        /// a agressiva faz chaves novas nascerem e serem usadas dentro das agendas curtas.
        var policy: RenewalPolicy = .never
    }
    private var policy = RenewalPolicy.never

    private func root(pqI: Bool, pqR: Bool) throws -> Node {
        var (aSK, aPK) = SecureMessage.generateIdentity()
        var (bSK, bPK) = SecureMessage.generateIdentity()
        if lexLess(aPK, bPK) { swap(&aSK, &bSK); swap(&aPK, &bPK) }                       // a = iniciador
        return Node(
            ni: try DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK, postQuantum: pqI),
            nr: try DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK, postQuantum: pqR),
            oi: try Legacy180DoubleRatchet.initialize(identityPrivateKey: aSK, identityPublicKey: aPK, peerIdentityPublicKey: bPK),
            or: try Legacy180DoubleRatchet.initialize(identityPrivateKey: bSK, identityPublicKey: bPK, peerIdentityPublicKey: aPK))
    }
    private func lexLess(_ a: Data, _ b: Data) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }
    private func wireBytes(_ block: String) -> Int {
        var b = String(block.split(separator: ".")[2])
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!.count
    }

    private struct Violation: Error, CustomStringConvertible { let description: String }

    /// Envia de um lado nos dois mundos. `nil` = aquele lado ainda não pode enviar (nos DOIS mundos).
    private func send(_ n: inout Node, fromI: Bool, trail: String) throws -> Msg? {
        n.counter += 1
        let text = (fromI ? "i" : "r") + "\(n.counter)"
        let old: String?
        if fromI { old = try? Legacy180DoubleRatchet.encrypt(Data(text.utf8), state: &n.oi) }
        else { old = try? Legacy180DoubleRatchet.encrypt(Data(text.utf8), state: &n.or) }
        let new: String?
        if fromI { new = try? DoubleRatchet.encrypt(Data(text.utf8), state: &n.ni, maxTokenChars: DoubleRatchet.maxTokenChars, policy: policy) }
        else { new = try? DoubleRatchet.encrypt(Data(text.utf8), state: &n.nr, maxTokenChars: DoubleRatchet.maxTokenChars, policy: policy) }
        guard (old == nil) == (new == nil) else {
            throw Violation(description: "poder enviar diverge do 1.8.0 (1.8.0=\(old != nil), novo=\(new != nil)) em [\(trail)]")
        }
        guard let old, let new else { return nil }
        return Msg(new: new, old: old, text: text, toR: fromI)
    }

    /// Entrega nos dois mundos e compara. Devolve se foi aceita.
    @discardableResult
    private func deliver(_ m: Msg, _ n: inout Node, trail: String) throws -> Bool {
        let oldOut: Data?
        if m.toR { oldOut = try? Legacy180DoubleRatchet.decrypt(m.old, state: &n.or) }
        else { oldOut = try? Legacy180DoubleRatchet.decrypt(m.old, state: &n.oi) }
        let before = m.toR ? n.nr : n.ni
        let newOut: Data?
        if m.toR { newOut = try? DoubleRatchet.decrypt(m.new, state: &n.nr, policy: policy) }
        else { newOut = try? DoubleRatchet.decrypt(m.new, state: &n.ni, policy: policy) }
        if let oldOut {
            guard newOut == oldOut, newOut == Data(m.text.utf8) else {
                throw Violation(description: "1.8.0 entrega '\(m.text)' e o novo não (\(newOut.map { "\($0.count) B" } ?? "recusou")) em [\(trail)]")
            }
            return true
        }
        guard newOut == nil else { throw Violation(description: "1.8.0 recusa '\(m.text)' e o novo ACEITA em [\(trail)]") }
        guard (m.toR ? n.nr : n.ni) == before else { throw Violation(description: "recusa de '\(m.text)' mexeu no estado em [\(trail)]") }
        return false
    }

    /// Fecho limpo a partir de qualquer estado alcançável.
    private func close(_ start: Node, expectElevation: Bool, trail: String) throws {
        var n = start
        for _ in 0..<3 {
            if let m = try send(&n, fromI: true, trail: trail + " fecho") { try deliver(m, &n, trail: trail + " fecho") }
            if let m = try send(&n, fromI: false, trail: trail + " fecho") { try deliver(m, &n, trail: trail + " fecho") }
        }
        if expectElevation {
            guard DoubleRatchet.postQuantumStatus(n.ni) == .established, DoubleRatchet.postQuantumStatus(n.nr) == .established else {
                throw Violation(description: "não elevou no fecho (i=\(DoubleRatchet.postQuantumStatus(n.ni)), r=\(DoubleRatchet.postQuantumStatus(n.nr))) em [\(trail)]")
            }
        } else {
            guard DoubleRatchet.postQuantumStatus(n.ni) == .classical, DoubleRatchet.postQuantumStatus(n.nr) == .classical else {
                throw Violation(description: "elevou com um lado desligado em [\(trail)]")
            }
        }
        for m in n.pending { try deliver(m, &n, trail: trail + " atrasada") }          // o que estava no ar chega tarde
        n.pending = []
        for fromI in [true, false] {
            guard let m = try send(&n, fromI: fromI, trail: trail + " fim") else { throw Violation(description: "sem envio no fim em [\(trail)]") }
            // Tamanho de volta ao normal só faz sentido sem renovação (com ela, sempre pode haver uma em curso).
            guard policy != .never || (m.new.hasPrefix("BLKH01E.1.") && wireBytes(m.new) == 329) else {
                throw Violation(description: "depois do fecho o bloco não voltou ao normal (\(m.new.prefix(10)), \(wireBytes(m.new)) B) em [\(trail)]")
            }
            try deliver(m, &n, trail: trail + " fim")
        }
        if policy == .never {
            guard n.ni.pqSeed == nil || !expectElevation, n.nr.pqSeed == nil || !expectElevation else {
                throw Violation(description: "semente do KEM sobrou no estado depois do fecho em [\(trail)]")
            }
        } else if expectElevation {
            // Com renovação: houve mais misturas que as 2 iniciais, e os dois lados concordam na conta.
            // Diferença de 1 é legítima: quem encapsula conta ao ABRIR a cadeia; o outro, ao recebê-la.
            let (a, b) = (DoubleRatchet.postQuantumMixCount(n.ni), DoubleRatchet.postQuantumMixCount(n.nr))
            guard abs(a - b) <= 1, min(a, b) > 2 else { throw Violation(description: "misturas i=\(a) r=\(b) depois do fecho em [\(trail)]") }
        }
    }

    private func explore(_ n: Node, _ lim: Limits, depth: Int, expectElevation: Bool, trail: String, nodes: inout Int) throws {
        nodes += 1
        try close(n, expectElevation: expectElevation, trail: trail)                 // todo estado alcançável fecha bem
        guard depth > 0 else { return }
        for fromI in [true, false] where (fromI ? n.sentI : n.sentR) < lim.sendsPerSide {
            var c = n
            let step = trail + (fromI ? " Si" : " Sr")
            guard let m = try send(&c, fromI: fromI, trail: step) else { continue }
            if fromI { c.sentI += 1 } else { c.sentR += 1 }
            c.pending.append(m)
            try explore(c, lim, depth: depth - 1, expectElevation: expectElevation, trail: step, nodes: &nodes)
        }
        for k in n.pending.indices {
            var c = n
            let m = c.pending.remove(at: k)
            let step = trail + " D(\(m.text))"
            try deliver(m, &c, trail: step)
            c.delivered.append(m)
            try explore(c, lim, depth: depth - 1, expectElevation: expectElevation, trail: step, nodes: &nodes)
        }
        if n.drops < lim.drops {
            for k in n.pending.indices {
                var c = n
                let m = c.pending.remove(at: k); c.drops += 1
                try explore(c, lim, depth: depth - 1, expectElevation: expectElevation, trail: trail + " X(\(m.text))", nodes: &nodes)
            }
        }
        if n.dups < lim.dups {
            for m in n.delivered {
                var c = n
                c.dups += 1
                let step = trail + " DD(\(m.text))"
                try deliver(m, &c, trail: step)                                         // o oráculo recusa; o novo tem de recusar
                try explore(c, lim, depth: depth - 1, expectElevation: expectElevation, trail: step, nodes: &nodes)
            }
        }
    }

    private func run(pqI: Bool, pqR: Bool, _ lim: Limits) throws -> Int {
        policy = lim.policy
        defer { policy = .never }
        var nodes = 0
        do {
            try explore(try root(pqI: pqI, pqR: pqR), lim, depth: lim.depth, expectElevation: pqI && pqR, trail: "", nodes: &nodes)
        } catch let v as Violation {
            XCTFail(v.description)
        }
        return nodes
    }

    /// Profundidade da busca. O padrão cabe no CI; `BLKH01E_DEEP=1` vai dois níveis além (minutos),
    /// para rodar à mão antes de uma mudança de protocolo.
    private var deep: Bool { ProcessInfo.processInfo.environment["BLKH01E_DEEP"] == "1" }

    func testEveryShortSchedule_bothPostQuantum_matchesThe180Oracle() throws {
        let nodes = try run(pqI: true, pqR: true, Limits(depth: deep ? 9 : 7, sendsPerSide: 3, dups: 1, drops: 1))
        XCTAssertGreaterThan(nodes, 3_500, "a busca encolheu: \(nodes) estados")
        print("RatchetExhaustive (PQ nos dois): \(nodes) estados")
    }

    func testEveryShortSchedule_oneSideClassic_matchesThe180Oracle() throws {
        var total = 0
        let lim = Limits(depth: deep ? 8 : 6, sendsPerSide: 3, dups: 1, drops: 1)
        total += try run(pqI: true, pqR: false, lim)
        total += try run(pqI: false, pqR: true, lim)
        XCTAssertGreaterThan(total, 1_500, "a busca encolheu: \(total) estados")
        print("RatchetExhaustive (um lado clássico): \(total) estados")
    }

    /// A mesma busca com a renovação em cadência AGRESSIVA: dentro de agendas de poucos eventos
    /// nascem chaves novas, anúncios se perdem, chegam atrasados e em dobro, e a troca se repete.
    /// O 1.8.0 continua de oráculo para a entrega; no fecho os dois lados concordam nas misturas.
    /// Duas cadências, de propósito: com 1 um lado só gera todas as chaves (quem encapsula zera o
    /// próprio relógio a cada cadeia); com 2 os dois lados geram e as renovações se cruzam.
    func testEveryShortSchedule_withAggressiveRenewal_matchesThe180Oracle() throws {
        var total = 0
        for turns: UInt32 in [1, 2] {
            let p = RenewalPolicy(everyTurns: turns, everySeconds: .infinity, advertPerChain: 2)
            total += try run(pqI: true, pqR: true, Limits(depth: deep ? 8 : 6, sendsPerSide: 4, dups: 1, drops: 1, policy: p))
        }
        XCTAssertGreaterThan(total, 1_500, "a busca encolheu: \(total) estados")
        print("RatchetExhaustive (renovação agressiva): \(total) estados")
    }
}
