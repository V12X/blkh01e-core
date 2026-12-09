import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Conjunto de backup INCREMENTAL (formato v2). O que estes testes fixam:
///  1. o que se restaura é o cofre do instante do último backup concluído, em outro aparelho;
///  2. cada atualização grava só o que mudou (fatias novas e a última; nunca o que já subiu);
///  3. NENHUMA interrupção ou falha de gravação estraga o que já era restaurável, e a cópia
///     interrompida continua de onde parou;
///  4. apagar um item no cofre tira a chave dele do backup (o índice antigo não sobra em lugar algum);
///  5. fatia ausente, truncada ou alterada é acusada antes de qualquer conteúdo ser entregue;
///  6. o conjunto é o retrato de UM cofre (o falso não vaza para o backup do real, nem o contrário).
@MainActor
final class VaultBackupSetTests: XCTestCase {

    // MARK: - Apoio

    /// Destino em memória que anota cada gravação e pode FALHAR na n-ésima — é o que simula o app
    /// morrendo, a rede caindo ou o iCloud recusando no meio de uma cópia.
    final class MemorySet: BackupSetStore {
        var files: [String: Data] = [:]
        var writes: [String] = []           // nomes gravados, em ordem
        var deletes: [String] = []
        var failAtWrite: Int?               // 1 = a próxima gravação falha
        var readFails = false
        var failReadOf: Set<String> = []    // nomes cuja leitura falha (arquivo fora do aparelho, rede)
        var listFails = false
        struct Fault: Error {}
        func read(_ name: String) throws -> Data? {
            if readFails || failReadOf.contains(name) { throw Fault() }
            return files[name]
        }
        func write(_ name: String, _ data: Data) throws {
            if let n = failAtWrite { if n <= 1 { failAtWrite = nil; throw Fault() } else { failAtWrite = n - 1 } }
            files[name] = data; writes.append(name)
        }
        func delete(_ name: String) throws { files[name] = nil; deletes.append(name) }
        func list() throws -> [String] { if listFails { throw Fault() }; return Array(files.keys) }
        var generations: Set<String> { Set(segmentNames.map { String($0.split(separator: "-")[1]) }) }
        var segmentBytes: Int { files.filter { $0.key.hasPrefix("seg-") }.reduce(0) { $0 + $1.value.count } }
        var segmentNames: [String] { files.keys.filter { $0.hasPrefix("seg-") }.sorted() }
        func copy() -> MemorySet { let c = MemorySet(); c.files = files; return c }
    }

    private func deviceA() -> DeviceKeystore { SoftwareDeviceKeystore(key: SymmetricKey(data: Data(repeating: 0xA1, count: 32))) }
    private func deviceB() -> DeviceKeystore { SoftwareDeviceKeystore(key: SymmetricKey(data: Data(repeating: 0xB2, count: 32))) }

    /// Fatias minúsculas para um item atravessar várias e a compactação caber num teste.
    private var small: VaultBackupSet.Options {
        var o = VaultBackupSet.Options()
        o.segmentBytes = 1000; o.checkpointEverySegments = 2
        o.compactDeadFraction = 0.25; o.compactMinDeadBytes = 1500
        return o
    }

    private struct World {
        let vault: Vault, session: VaultSession, store: VaultStore, blobs: InMemoryBlobStore
    }
    private func world() throws -> World {
        let vault = Vault(device: deviceA())
        let (_, session) = try vault.create(password: "senha-real", kdf: .testFast())
        let blobs = InMemoryBlobStore()
        return World(vault: vault, session: session, store: try VaultStore(session: session, blobs: blobs), blobs: blobs)
    }
    private func content(_ seed: Int, _ n: Int) -> Data { Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ seed &* 7) }) }
    @discardableResult
    private func add(_ w: World, _ id: String, _ n: Int, seed: Int = 1) throws -> VaultItem {
        try w.store.add(content: content(seed, n), kind: .photo, drawer: .photosVideos, name: "\(id).jpg", createdAt: 1, id: id)
    }
    @discardableResult
    private func backup(_ w: World, into set: MemorySet, options: VaultBackupSet.Options? = nil,
                        passphrase: String = "frase do backup", cancelled: (() -> Bool)? = nil,
                        progress: ((Int, Int) -> Bool)? = nil) throws -> VaultBackupSet.Outcome {
        let snap = try w.store.archiveSnapshot()
        return try VaultBackupSet.update(session: w.session, items: snap.items, indexBlob: snap.indexBlob, blobs: w.blobs,
                                         passphrase: passphrase, into: set, options: options ?? small,
                                         params: .testFast(), cancelled: cancelled, progress: progress)
    }
    /// Restaura em "outro aparelho" e devolve {nome do item: conteúdo} — o que o dono veria.
    private func restored(_ set: MemorySet, passphrase: String = "frase do backup") throws -> [String: Data] {
        let blobs = InMemoryBlobStore()
        let (_, session) = try VaultBackupSet.restore(from: set, passphrase: passphrase, into: blobs, device: deviceB(),
                                                      newPassword: "codigo-novo", kdf: .testFast(), progress: nil)
        let store = try VaultStore(session: session, blobs: blobs)
        var out: [String: Data] = [:]
        for item in store.items() { out[item.name] = try store.read(item) }
        return out
    }
    private func state(_ w: World) throws -> [String: Data] {
        var out: [String: Data] = [:]
        for item in w.store.items() { out[item.name] = try w.store.read(item) }
        return out
    }

    // MARK: - 1. Ida e volta

    func testBackupAndRestore_onAnotherDevice() throws {
        let w = try world()
        try add(w, "a", 300); try add(w, "b", 2600, seed: 2); try add(w, "c", 10, seed: 3)   // "b" atravessa 3 fatias
        let set = MemorySet()
        let r = try backup(w, into: set)
        XCTAssertTrue(r.changed); XCTAssertFalse(r.compacted)
        XCTAssertEqual(r.written, set.segmentBytes)
        XCTAssertEqual(try restored(set), try state(w))
        XCTAssertEqual(set.writes.last, VaultBackupSet.manifestName, "o manifesto é sempre o último a ser gravado")
        XCTAssertTrue(set.segmentNames.dropLast().allSatisfy { set.files[$0]?.count == 1000 }, "toda fatia cheia, menos a última")
        let s = try XCTUnwrap(VaultBackupSet.summary(of: set, session: w.session))
        XCTAssertTrue(s.hasCompleteCopy); XCTAssertEqual(s.liveBytes, r.total); XCTAssertEqual(s.storedBytes, set.segmentBytes)
        XCTAssertEqual(s.pendingBytes, 0)
    }

    func testEmptyVault_roundTrips() throws {
        let w = try world()
        let set = MemorySet()
        XCTAssertTrue(try backup(w, into: set).changed)
        XCTAssertEqual(set.segmentNames, [])
        XCTAssertEqual(try restored(set), [:])
    }

    func testWrongPassphrase_isTheUnifiedError_andEmptyIsRejected() throws {
        let w = try world(); try add(w, "a", 300)
        let set = MemorySet(); try backup(w, into: set)
        XCTAssertThrowsError(try restored(set, passphrase: "outra frase")) { XCTAssertEqual($0 as? ArchiveError, .wrongPassphraseOrCorrupt) }
        XCTAssertThrowsError(try restored(set, passphrase: "")) { XCTAssertEqual($0 as? ArchiveError, .emptyPassphrase) }
        XCTAssertThrowsError(try restored(MemorySet())) { XCTAssertEqual($0 as? ArchiveError, .malformed) }
    }

    /// A frase do backup é independente do código do cofre, e o envelope restaurado é do aparelho novo.
    func testRestore_bindsToTheNewDevice() throws {
        let w = try world(); try add(w, "a", 300)
        let set = MemorySet(); try backup(w, into: set)
        let blobs = InMemoryBlobStore()
        let (env, _) = try VaultBackupSet.restore(from: set, passphrase: "frase do backup", into: blobs, device: deviceB(),
                                                  newPassword: "codigo-novo", kdf: .testFast(), progress: nil)
        XCTAssertNoThrow(try Vault(device: deviceB()).open(envelope: env, password: "codigo-novo"))
        XCTAssertThrowsError(try Vault(device: deviceA()).open(envelope: env, password: "codigo-novo"))
        XCTAssertThrowsError(try Vault(device: deviceB()).open(envelope: env, password: "senha-real"))
    }

    // MARK: - 2. Só o que mudou

    func testNoChange_writesNothing() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        set.writes = []
        let r = try backup(w, into: set)
        XCTAssertEqual(r, VaultBackupSet.Outcome(changed: false, written: 0, total: r.total, compacted: false))
        XCTAssertEqual(set.writes, [], "nem o manifesto: nada mudou")
    }

    func testNewItem_rewritesOnlyTheTailAndNewSegments() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        let before = set.files
        let names = set.segmentNames
        XCTAssertEqual(names.count, 3)
        set.writes = []
        try add(w, "b", 1500, seed: 2)
        let r = try backup(w, into: set)
        XCTAssertEqual(set.writes.count, 4, "o progresso, a última fatia antiga, uma nova e o manifesto: \(set.writes)")
        XCTAssertEqual(set.writes.first, VaultBackupSet.progressName, "o progresso vai antes de qualquer fatia")
        XCTAssertEqual(set.writes[1], names[2], "começa regravando a fatia que estava pela metade")
        XCTAssertEqual(set.writes.last, VaultBackupSet.manifestName)
        XCTAssertNil(set.files[VaultBackupSet.progressName], "cópia fechada: o progresso some")
        for n in names.prefix(2) { XCTAssertEqual(set.files[n], before[n], "fatia cheia não é tocada") }
        let oldTail = try XCTUnwrap(before[names[2]])
        XCTAssertEqual(set.files[names[2]]?.prefix(oldTail.count), oldTail, "os bytes que o manifesto antigo conhecia ficam idênticos")
        XCTAssertLessThan(r.written, r.total, "não regravou o que já estava lá")
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// Mudança que só toca o índice (renomear, mover): nenhuma fatia é regravada, só o manifesto.
    func testRename_rewritesOnlyTheManifest() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        set.writes = []
        try w.store.rename("a", to: "renomeado.jpg")
        let r = try backup(w, into: set)
        XCTAssertTrue(r.changed); XCTAssertEqual(r.written, 0)
        XCTAssertEqual(set.writes, [VaultBackupSet.manifestName])
        XCTAssertEqual(Array(try restored(set).keys), ["renomeado.jpg"])
    }

    /// Item regravado com o MESMO id e o MESMO tamanho (conteúdo novo): o backup não pode achar que
    /// "já tem" — o que identifica a versão é a chave do arquivo, não o nome nem o tamanho.
    func testSameIdSameSize_newContent_isBackedUpAgain() throws {
        let w = try world(); try add(w, "a", 1500, seed: 1); try add(w, "b", 400, seed: 2)
        let set = MemorySet(); try backup(w, into: set)
        try w.store.delete("a")
        try add(w, "a", 1500, seed: 77)
        let r = try backup(w, into: set)
        XCTAssertGreaterThanOrEqual(r.written, 1500)
        XCTAssertEqual(try restored(set), try state(w))
        XCTAssertEqual(try restored(set)["a.jpg"], content(77, 1500))
    }

    /// O tamanho da fatia é da GERAÇÃO: mudar a opção não bagunça um fluxo em andamento.
    func testSegmentSize_belongsToTheGeneration() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        var other = small; other.segmentBytes = 333
        try add(w, "b", 900, seed: 2)
        try backup(w, into: set, options: other)
        XCTAssertTrue(set.segmentNames.dropLast().allSatisfy { set.files[$0]?.count == 1000 })
        XCTAssertEqual(try restored(set), try state(w))
    }

    // MARK: - 3. Apagar de verdade, e compactar

    /// Item apagado no cofre: o backup seguinte não guarda mais a chave dele. O índice antigo (que a
    /// tinha) não sobra em arquivo nenhum do conjunto — nem como lixo numa fatia.
    func testDeletedItem_itsKeyLeavesTheBackup() throws {
        let w = try world()
        try add(w, "fica", 700); let gone = try add(w, "some", 900, seed: 2)
        let set = MemorySet(); try backup(w, into: set)
        let oldIndex = try XCTUnwrap(try w.blobs.get(try w.session.storageKey("index")))
        XCTAssertNotNil(set.files[VaultBackupSet.manifestName]?.range(of: oldIndex), "premissa: o índice viaja no manifesto")
        for seg in set.segmentNames { XCTAssertNil(set.files[seg]?.range(of: oldIndex.prefix(48)), "e nunca numa fatia") }

        try w.store.delete(gone.id)
        set.writes = []
        try backup(w, into: set)
        XCTAssertEqual(set.writes, [VaultBackupSet.manifestName], "apagar só regrava o manifesto")
        for (name, data) in set.files {
            XCTAssertNil(data.range(of: oldIndex), "o índice antigo sobrou em \(name)")
            XCTAssertNil(data.range(of: oldIndex.prefix(48)), "nem um pedaço dele, em \(name)")
        }
        XCTAssertEqual(Array(try restored(set).keys), ["fica.jpg"])
        // O conteúdo cifrado do item apagado segue nas fatias (sem chave) até a compactação.
        let s = try XCTUnwrap(VaultBackupSet.summary(of: set, session: w.session))
        XCTAssertGreaterThan(s.storedBytes, s.liveBytes)
    }

    func testCompaction_dropsTheGarbage_inANewGeneration() throws {
        let w = try world()
        try add(w, "fica", 800)
        for k in 0..<4 { try add(w, "lixo\(k)", 1200, seed: 10 + k) }
        let set = MemorySet(); try backup(w, into: set)
        let oldSegs = set.segmentNames
        for k in 0..<4 { try w.store.delete("lixo\(k)") }
        let r = try backup(w, into: set)
        XCTAssertTrue(r.compacted)
        XCTAssertTrue(Set(set.segmentNames).isDisjoint(with: oldSegs), "geração nova: nenhum nome reaproveitado")
        XCTAssertEqual(set.segmentBytes, r.total, "sem lixo")
        XCTAssertEqual(try restored(set), try state(w))
        // Pouco lixo não compacta (não vale regravar tudo por ninharia).
        try add(w, "pequeno", 200, seed: 3)
        try backup(w, into: set)
        try w.store.delete("pequeno")
        XCTAssertFalse(try backup(w, into: set).compacted)
    }

    /// "Regravar mesmo assim": sem mudança nenhuma no cofre, uma geração nova é gravada inteira —
    /// e a cópia anterior segue restaurável até ela fechar (interrompida no meio, nada se perde).
    func testStartOver_rewritesEverything_keepingThePreviousCopyUntilItCloses() throws {
        let w = try world(); try add(w, "a", 1700); try add(w, "b", 2600, seed: 2)
        let set = MemorySet(); try backup(w, into: set)
        let oldSegs = Set(set.segmentNames)
        let good = try state(w)
        var again = small; again.startOver = true
        var calls = 0
        XCTAssertThrowsError(try backup(w, into: set, options: again) { _, _ in calls += 1; return calls < 2 })
        XCTAssertEqual(try restored(set), good, "interrompido: a cópia anterior é a que se restaura")
        let r = try backup(w, into: set, options: again)
        XCTAssertTrue(r.changed); XCTAssertTrue(r.compacted)
        XCTAssertTrue(Set(set.segmentNames).isDisjoint(with: oldSegs), "geração nova, arquivos novos")
        XCTAssertEqual(try restored(set), good)
        // Sem a opção, e sem mudança, continua não gravando nada.
        set.writes = []
        XCTAssertFalse(try backup(w, into: set).changed)
        XCTAssertEqual(set.writes, [])
    }

    // MARK: - 4. Interrupção e falha nunca estragam o que já era restaurável

    /// Falha na n-ésima gravação, para TODO n, em três situações (primeira cópia, acréscimo,
    /// compactação). Depois de cada falha o conjunto tem de restaurar o estado do último backup
    /// concluído — ou dizer que a primeira cópia não terminou; e a tentativa seguinte tem de fechar.
    func testFailureAtEveryWrite_neverBreaksTheLastGoodCopy() throws {
        enum Phase: CaseIterable { case first, append, compaction }
        for phase in Phase.allCases {
            var n = 1
            while true {
                let w = try world()
                let set = MemorySet()
                var good: [String: Data]? = nil
                try add(w, "a", 1700); try add(w, "b", 2400, seed: 2)
                if phase != .first {
                    try backup(w, into: set); good = try state(w)
                    if phase == .append { try add(w, "c", 3100, seed: 3); try w.store.rename("a", to: "a2.jpg") }
                    else { try w.store.delete("b"); try add(w, "d", 500, seed: 4) }
                }
                set.failAtWrite = n
                let failed: Bool
                do { try backup(w, into: set); failed = false } catch { failed = true }
                if !failed {
                    XCTAssertEqual(try restored(set), try state(w), "\(phase), sem falha")
                    break                                           // n passou do número de gravações: acabou
                }
                // Depois da falha: o último estado bom, intacto.
                if let good {
                    XCTAssertEqual(try restored(set), good, "\(phase): falha na gravação \(n) estragou a cópia anterior")
                } else {
                    XCTAssertThrowsError(try restored(set), "\(phase), gravação \(n)") { e in
                        XCTAssertTrue([.incomplete, .malformed].contains(e as? ArchiveError), "\(e)")
                    }
                }
                // E a tentativa seguinte fecha, com o estado NOVO.
                try backup(w, into: set)
                XCTAssertEqual(try restored(set), try state(w), "\(phase): não fechou depois da falha na gravação \(n)")
                n += 1
                XCTAssertLessThan(n, 60, "laço sem fim")
            }
            XCTAssertGreaterThan(n, 3, "\(phase): poucas gravações para o teste valer")
        }
    }

    /// Primeira cópia interrompida pelo chamador (o app indo para segundo plano): o progresso fica
    /// salvo e a chamada seguinte grava só o que faltava.
    func testInterruptedFirstCopy_resumesWhereItStopped() throws {
        let w = try world()
        for k in 0..<6 { try add(w, "i\(k)", 1900, seed: k) }
        let set = MemorySet()
        var calls = 0
        XCTAssertThrowsError(try backup(w, into: set) { _, _ in calls += 1; return calls < 7 }) {
            XCTAssertEqual($0 as? ArchiveError, .interrupted)
        }
        XCTAssertThrowsError(try restored(set)) { XCTAssertEqual($0 as? ArchiveError, .incomplete) }
        let mid = try XCTUnwrap(VaultBackupSet.summary(of: set, session: w.session))
        XCTAssertFalse(mid.hasCompleteCopy); XCTAssertGreaterThanOrEqual(mid.pendingBytes, 6000)
        let already = Set(set.segmentNames)

        set.writes = []
        let r = try backup(w, into: set)
        XCTAssertLessThan(r.written, r.total - 4000, "regravou quase tudo: não aproveitou o que já estava lá")
        XCTAssertTrue(Set(set.writes).isDisjoint(with: already), "nenhuma fatia já gravada é regravada, nem a do item que estava pela metade: \(set.writes)")
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// Interrompido, e o cofre MUDA antes de continuar (um item do começo é apagado): o que foi
    /// aproveitado tem de continuar certo, e o resultado é o cofre de agora.
    func testInterruptedCopy_thenTheVaultChanges_stillEndsRight() throws {
        for victim in [0, 2, 5] {
            let w = try world()
            for k in 0..<6 { try add(w, "i\(k)", 1900, seed: k) }
            let set = MemorySet()
            var calls = 0
            XCTAssertThrowsError(try backup(w, into: set) { _, _ in calls += 1; return calls < 5 })
            try w.store.delete("i\(victim)")
            try add(w, "novo", 700, seed: 99)
            try backup(w, into: set)
            XCTAssertEqual(try restored(set), try state(w), "apagado: i\(victim)")
        }
    }

    /// Acréscimo interrompido: a cópia anterior segue restaurável durante TODO o intervalo.
    func testInterruptedAppend_keepsThePreviousCopyRestorable_thenResumes() throws {
        let w = try world()
        try add(w, "a", 1700)
        let set = MemorySet(); try backup(w, into: set)
        let good = try state(w)
        for k in 0..<5 { try add(w, "n\(k)", 1800, seed: 20 + k) }
        var calls = 0
        XCTAssertThrowsError(try backup(w, into: set) { _, _ in calls += 1; return calls < 5 })
        XCTAssertEqual(try restored(set), good, "no meio do acréscimo, o backup anterior ainda é o que se restaura")
        set.writes = []
        let r = try backup(w, into: set)
        XCTAssertLessThan(r.written, 9000 - 3000)
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// O destino está fora do ar (não dá para LER o manifesto): a atualização falha — não conclui
    /// que não havia backup, o que a faria recomeçar do zero e apagar o que estava lá.
    func testUnreadableDestination_failsInsteadOfStartingOver() throws {
        let w = try world(); try add(w, "a", 1700)
        let set = MemorySet(); try backup(w, into: set)
        let before = set.files
        set.readFails = true
        try add(w, "b", 500, seed: 2)
        XCTAssertThrowsError(try backup(w, into: set))
        XCTAssertEqual(set.files, before)
    }

    // MARK: - 5. Fatia ausente, truncada ou alterada

    /// Cada fatia é conferida (SHA-256 dos bytes que o manifesto descreve) antes de qualquer byte
    /// dela ser usado: fatia ruim faz a restauração falhar com `.damaged`, nunca entregar lixo.
    func testDamagedSegments_makeTheRestoreFail() throws {
        let w = try world(); try add(w, "a", 2700); try add(w, "b", 900, seed: 2)
        let set = MemorySet(); try backup(w, into: set)
        for name in set.segmentNames {
            let flipped = set.copy(); flipped.files[name]![5] ^= 0x01
            XCTAssertThrowsError(try restored(flipped), "byte trocado em \(name)") { XCTAssertEqual($0 as? ArchiveError, .damaged) }
            let cut = set.copy(); cut.files[name] = cut.files[name]!.dropLast(1)
            XCTAssertThrowsError(try restored(cut), "truncada: \(name)") { XCTAssertEqual($0 as? ArchiveError, .damaged) }
            let missing = set.copy(); missing.files[name] = nil
            XCTAssertThrowsError(try restored(missing), "ausente: \(name)") { XCTAssertEqual($0 as? ArchiveError, .damaged) }
            // Bytes A MAIS no fim de uma fatia não fazem mal: só os que o manifesto descreve contam.
            let longer = set.copy(); longer.files[name]!.append(Data(repeating: 7, count: 13))
            XCTAssertEqual(try restored(longer), try state(w))
        }
    }

    func testTamperedManifest_neverOpens() throws {
        let w = try world(); try add(w, "a", 700)
        let set = MemorySet(); try backup(w, into: set)
        let m = try XCTUnwrap(set.files[VaultBackupSet.manifestName])
        for i in stride(from: 0, to: m.count, by: max(1, m.count / 97)) {
            let t = set.copy(); t.files[VaultBackupSet.manifestName]![i] ^= 0x80
            XCTAssertThrowsError(try restored(t), "byte \(i) do manifesto") { e in
                XCTAssertTrue([.wrongPassphraseOrCorrupt, .malformed, .unsupportedVersion].contains(e as? ArchiveError), "\(i): \(e)")
            }
        }
        let cut = set.copy(); cut.files[VaultBackupSet.manifestName] = m.dropLast(3)
        XCTAssertThrowsError(try restored(cut)) { XCTAssertEqual($0 as? ArchiveError, .malformed) }
    }

    /// Custo de KDF forjado acima do padrão é recusado antes de derivar (anti-DoS, como no v1).
    func testForgedKDFCost_isRefused() throws {
        let w = try world(); try add(w, "a", 700)
        let set = MemorySet(); try backup(w, into: set)
        var m = try XCTUnwrap(set.files[VaultBackupSet.manifestName])
        m.replaceSubrange(6..<10, with: [0x7F, 0xFF, 0xFF, 0xFF])
        set.files[VaultBackupSet.manifestName] = m
        XCTAssertThrowsError(try restored(set)) { XCTAssertEqual($0 as? ArchiveError, .malformed) }
    }

    /// Alguém repõe um manifesto ANTIGO com as fatias de agora: restaura o estado antigo, inteiro.
    /// (Voltar no tempo é o limite de qualquer backup; o que não pode é virar lixo.)
    func testOldManifestWithNewerSegments_restoresTheOldState() throws {
        let w = try world(); try add(w, "a", 1700)
        let set = MemorySet(); try backup(w, into: set)
        let oldManifest = set.files[VaultBackupSet.manifestName]
        let old = try state(w)
        try add(w, "b", 2100, seed: 2)
        try backup(w, into: set)
        set.files[VaultBackupSet.manifestName] = oldManifest
        XCTAssertEqual(try restored(set), old)
    }

    /// A última fatia sumiu do destino (ou não é a que o manifesto descreve). O backup seguinte
    /// regrava, a partir do cofre, o que dependia dela — e volta a restaurar tudo.
    func testLostTailSegment_isRepairedByTheNextBackup() throws {
        for damage in ["ausente", "alterada"] {
            let w = try world(); try add(w, "a", 1700); try add(w, "b", 600, seed: 2)
            let set = MemorySet(); try backup(w, into: set)
            let tail = try XCTUnwrap(set.segmentNames.last)
            if damage == "ausente" { set.files[tail] = nil } else { set.files[tail]![0] ^= 1 }
            XCTAssertThrowsError(try restored(set)) { XCTAssertEqual($0 as? ArchiveError, .damaged) }
            try add(w, "c", 400, seed: 3)
            try backup(w, into: set)
            XCTAssertEqual(try restored(set), try state(w), "fatia \(damage)")
        }
    }

    // MARK: - 6. Um cofre por conjunto

    /// O destino tem o conjunto de OUTRO cofre (o falso e o real dividem a pasta, como dividiam o
    /// arquivo único): o nosso backup o substitui inteiro, sem aproveitar nem deixar nada dele.
    func testForeignSet_isReplaced_andNothingOfItIsLeft() throws {
        let other = try world(); try add(other, "do-outro", 2500, seed: 9)
        let set = MemorySet(); try backup(other, into: set)
        let foreign = Set(set.segmentNames)
        let w = try world(); try add(w, "meu", 1300)
        XCTAssertNil(VaultBackupSet.summary(of: set, session: w.session), "sem a chave do outro cofre, o conjunto dele não é legível")
        let r = try backup(w, into: set)
        XCTAssertEqual(r.written, set.segmentBytes)
        XCTAssertTrue(Set(set.segmentNames).isDisjoint(with: foreign))
        XCTAssertEqual(Array(try restored(set).keys), ["meu.jpg"])
    }

    /// Cofre real e cofre falso no MESMO armazenamento: o backup do real não leva nada do falso.
    func testBackupOfTheRealVault_carriesNothingOfTheDecoy() throws {
        let vault = Vault(device: deviceA())
        let (env, real) = try vault.create(password: "senha-real", kdf: .testFast())
        let blobs = InMemoryBlobStore()
        let realStore = try VaultStore(session: real, blobs: blobs)
        try realStore.add(content: content(1, 900), kind: .text, drawer: .textsDocs, name: "real", createdAt: 1, id: "r1")
        let (_, decoy) = try vault.setDecoy(envelope: env, password: "senha-real", decoyPassword: "senha-falsa")
        let decoyStore = try VaultStore(session: decoy, blobs: blobs)
        try decoyStore.add(content: content(2, 5000), kind: .text, drawer: .textsDocs, name: "falso", createdAt: 1, id: "d1")

        let set = MemorySet()
        let snap = try realStore.archiveSnapshot()
        let r = try VaultBackupSet.update(session: real, items: snap.items, indexBlob: snap.indexBlob, blobs: blobs,
                                          passphrase: "frase do backup", into: set, options: small, params: .testFast(), progress: nil)
        XCTAssertLessThan(r.total, 1200, "só o conteúdo do real")
        XCTAssertEqual(Array(try restored(set).keys), ["real"])
        XCTAssertNil(VaultBackupSet.summary(of: set, session: decoy), "o falso não enxerga o backup do real como dele")
    }

    func testBackup_containsNoPlaintext_andNoItemNames() throws {
        let w = try world()
        let secret = Data("conteúdo em claro que não pode aparecer".utf8)
        try w.store.add(content: secret + content(5, 900), kind: .text, drawer: .textsDocs, name: "nome-revelador.txt", createdAt: 1, id: "id-revelador")
        let set = MemorySet(); try backup(w, into: set)
        for (name, data) in set.files {
            XCTAssertNil(data.range(of: secret), name)
            XCTAssertNil(data.range(of: Data("nome-revelador".utf8)), name)
            XCTAssertNil(data.range(of: Data("id-revelador".utf8)), "o rótulo do item vai selado: \(name)")
        }
        XCTAssertTrue(set.files.keys.allSatisfy { $0 == VaultBackupSet.manifestName || $0.hasPrefix("seg-") })
    }

    // MARK: - 7. Modelo aleatório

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

    /// Sequências aleatórias de acrescentar, apagar, renomear e fazer backup — com interrupções e
    /// falhas de gravação no meio. Depois de CADA backup, concluído ou não, o conjunto tem de
    /// restaurar exatamente o cofre do último backup concluído.
    func testRandomHistories_theSetAlwaysRestoresTheLastCompletedBackup() throws {
        // O padrão cabe no CI; `BLKH01E_DEEP=1` roda quase o triplo de históricos.
        let deep = ProcessInfo.processInfo.environment["BLKH01E_DEEP"] == "1"
        var backups = 0, failures = 0, compactions = 0
        for seed in 0..<(deep ? 40 : 14) {
            var rng = RNG(s: UInt64(seed) &* 104729 &+ 7)
            let w = try world()
            let set = MemorySet()
            var good: [String: Data]? = nil
            var ids: [String] = [], counter = 0
            for _ in 0..<30 {
                switch rng.below(10) {
                case 0..<4:
                    counter += 1; let id = "s\(seed)-\(counter)"
                    try add(w, id, 1 + rng.below(3200), seed: counter); ids.append(id)
                case 4..<6 where !ids.isEmpty:
                    try w.store.delete(ids.remove(at: rng.below(ids.count)))
                case 6 where !ids.isEmpty:
                    try w.store.rename(ids[rng.below(ids.count)], to: "r\(rng.below(1000)).jpg")
                default:
                    let mode = rng.below(4)
                    var calls = 0
                    let stopAt = 1 + rng.below(4)
                    if mode == 1 { set.failAtWrite = 1 + rng.below(5) }
                    do {
                        let r = try backup(w, into: set, progress: mode == 2 ? { _, _ in calls += 1; return calls < stopAt } : nil)
                        good = try state(w); backups += 1
                        if r.compacted { compactions += 1 }
                    } catch { failures += 1 }
                    set.failAtWrite = nil
                    if let good { XCTAssertEqual(try restored(set), good, "semente \(seed)") }
                }
            }
            try backup(w, into: set)
            XCTAssertEqual(try restored(set), try state(w), "semente \(seed), fecho")
            // Nada de outra geração sobra; uma fatia pode ter bytes além do que o manifesto conta
            // (resto de um acréscimo interrompido cujo item foi apagado antes de continuar) — lixo
            // sem chave, que o próximo acréscimo sobrescreve.
            let s = try XCTUnwrap(VaultBackupSet.summary(of: set, session: w.session))
            XCTAssertGreaterThanOrEqual(set.segmentBytes, s.storedBytes, "semente \(seed): fatia faltando")
            XCTAssertLessThanOrEqual(Set(set.segmentNames.map { $0.split(separator: "-")[1] }).count, 1, "semente \(seed): fatia de outra geração sobrando")
        }
        print("históricos: \(backups) backups concluídos, \(failures) interrompidos, \(compactions) compactações")
        XCTAssertGreaterThan(backups, deep ? 100 : 30); XCTAssertGreaterThan(failures, deep ? 25 : 8)
        XCTAssertGreaterThan(compactions, 0)
    }

    // MARK: - 8. Vetor congelado

    /// Um conjunto gravado UMA vez por este código e colado aqui (dois backups: o segundo apagou um
    /// item e acrescentou outro, então o fluxo tem lixo). Se deixar de restaurar, o formato v2 mudou
    /// — e isso inutiliza o backup de quem já tem um. NUNCA "conserte" regenerando.
    func testFrozenSet_stillRestores() throws {
        let set = MemorySet()
        for (name, b64) in Self.frozen { set.files[name] = try XCTUnwrap(Data(base64Encoded: b64)) }
        let blobs = InMemoryBlobStore()
        let (_, session) = try VaultBackupSet.restore(from: set, passphrase: "frase congelada", into: blobs, device: deviceB(),
                                                      newPassword: "codigo-novo", kdf: .testFast(), progress: nil)
        let store = try VaultStore(session: session, blobs: blobs)
        let items = store.items().sorted { $0.id < $1.id }
        XCTAssertEqual(items.map(\.id), ["v2", "v3"], "o item apagado antes do segundo backup não volta")
        XCTAssertEqual(try store.read(items[0]), Data((0..<300).map { UInt8($0 % 251) }))
        XCTAssertEqual(try store.read(items[1]), Data("segundo backup".utf8))
        XCTAssertEqual(items.map(\.name), ["foto.jpg", "depois"])
        // O cabeçalho, byte a byte: magic, versão, reservado.
        let m = try XCTUnwrap(set.files[VaultBackupSet.manifestName])
        XCTAssertEqual(Array(m.prefix(6)), [0x42, 0x48, 0x41, 0x32, 2, 0])
        XCTAssertThrowsError(try VaultBackupSet.restore(from: set, passphrase: "outra", into: InMemoryBlobStore(), device: deviceB(),
                                                        newPassword: "x", kdf: .testFast(), progress: nil)) {
            XCTAssertEqual($0 as? ArchiveError, .wrongPassphraseOrCorrupt)
        }
    }
    private static let frozen: [String: String] = [
        "manifest.blkh01e": "QkhBMgIAAAAAAgQAAADiUrfEHiP3RmZRDJqvZfVjAAAAPFPaCL2uLSeZFGa0TRJh2u1BM2AweDFVvdx5UUeAt8mihrapYzcGobg6CfBqg8yUoLlX/gjvCnyGsT6W9QAAAet8DIsdxIyjb6Kz0ITQo3d/XcnxDWCDMAgqckW20Ew8ABaL+2K0dcgFfpv+pUTxnaJ9WnBMN1FMGCvjgKq68kslQCGtLFaeIqDDi3EUXnC+Srp+tNiIQ/jTmmBRSaUH5kulEtx5S+X5MyIRdaBAkUfGLha4iaBb+oZAhye/lONemWd938oNdI5dEfg4HYM2Jv08Nb8kO8j+RqMjLzM5O6XgOZCBSzfXJFPZFrI0QlrhU7Aa02URLXwGXxsKERVsc3P61HnERMNp+U4/6hYCsg8I39oTrK3Lc14t+lJ9Y2wTJrKzT8BE4F1gplU/njvpXOawO41OJ5Inh+9vUMQOOKY7t4cQ/0o9uTGxmHsi1mvjZk53kGbnnERFtcxbmzMb0STG+UzZRUvBIwGTszAPOY6xEvREteBuLC+7vFO2v2UiDG6xxZ3vQ/K0vwDS4vsu7p+fjHGI6kqBJOgJXuI7hLfDMiKogcv7r4UMkR/CE1jUaM56VgMrvVDPh9qlLV2BRDX9iw+RaQPP10J1zW/6fOzN5otNU//Qn3vk3DL09BGc8fBrlFO2cxI4NgXJnGmwYcFUrC/QAsSWsmx4v/UL0FEdGe28j7g/1X4hpkHI88NSBJTCbQ06kXPIlDH1gUaQ8x4qXSb4IWvp77XEHgAAAdsAAAA8ZY5m5U0hmbC5cknH5WnEMS9tXhB9mqSRrcGOfONW6M809k3HasdgxD0WtSbMFRCpXtiqvZAxM9WZtazmePMOmjMFHtIhMz2JFbBdf6JJ/iSa5gc5BIMJq6/qlNq8faZZS/mMr1ahB7/eTCT6CExR0Fxc2E5bspw9X9tbn6xytFXtsKkujB093OE4E3N+GuZVIaP6DTIZ6Stu5SPs67WRXJQDSGg+iEssiiQ+Ed4msB3LTfO0OLFfK+oqIBoO93OLB9P1tGoKBjNdq3OXkWlNfc7t3KYbdsEhrfnaaua3b8S8hONnslaoKtOHlm4d9pcowFZhvwttHVIa9zrDaoi8mz3SFJzGjgF5IkJ2Zrm/Z7WVPXy4/ZMg4ByOfIA7AvzkqDDRgQ0ECQRuOHPrMfsVzxIvLlrwcXmxmJtq42j2uVRpdKAQPDUNeHWqlIUoiGPDeWCSSEhQuaWa/DPGivUVNSfpY7Eu/g61L8rx3VP8vfOvWq8fe/fgRSzG4bybMKQIkdzNZWqe8SVXlYG7rVECEZKRoTIOxbPVrS2Ep1fRMvfDqr/PMIqIeJ2q+mIKgf4GBXcWdPsrpQ7HZAtmbINbURIDNx/Y0boagMp5JdP5hBmeLsKpKclB",
        "seg-364301974afd-000000": "YfKGeQuVt8eXP9R1rMsxsbHcEv98dR2jmwHZH5h4euV6aXVQey/As6kZ1H2Pt+D1rjqZ/tkQFOyzY6t+VP/ZqKGYNwvMfryjWLPeG7A6jvNqaVFZm1i5isLqDyuf3zTEQ9ZeGAS7gocXA9Igpal7w5k8EJNJKArUFkzd+GePkHgfmv4oHy/oGoTdHaEsb9r/F5PLQ7qinwzi13+823VoCGD92Sk/iUneK4CAmhlBe2mzM4XsdJRZ3WSHsCbde7eoFn8Hipeh+pw=",
        "seg-364301974afd-000001": "y8M+2fBVJ7OgYRWA4+vlEbpBG+NNKvF64jR8oKFGfIJUglwJVZCcA+51L6ZaYZ3LFGCS095qJSicVc9doJiBu7OIpa0w3X7pDwWfVUzIymsxYQOaBxJv1FmuI+VN5WJJQ7bzjKknEmGZyCdNdFsQ1QjeCBAxowa75LlNiORkqVsNgQB8UutLezXvTssWCTCuHhVXY8TZ+Ti4hePHZSB6owM1wIScwMEhpqTvF03eg/TAjpRoKPCGM+hylluZx+bKvk6jlcYzAR4=",
        "seg-364301974afd-000002": "DEtUJSkQ+4fMskM4eAvpgBDCNtI/3xW3ckBc87nf10le2kMRnDk=",
    ]

    // MARK: - 9. Em disco, e o tamanho para a conferência de espaço

    // MARK: - 9. Achados da revisão independente (2026-12-08)

    /// Reativar o backup gera uma frase nova. Se o cofre não mudou, o manifesto ainda assim tem de
    /// passar a abrir com ELA — senão a pessoa anota uma frase que não abre o que está no iCloud.
    func testNewPassphrase_onAnUnchangedVault_rewrapsTheManifestOnly() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set, passphrase: "frase antiga")
        let segsBefore = set.files.filter { $0.key.hasPrefix("seg-") }
        set.writes = []
        let r = try backup(w, into: set, passphrase: "frase nova")
        XCTAssertEqual(r, VaultBackupSet.Outcome(changed: true, written: 0, total: r.total, compacted: false))
        XCTAssertEqual(set.writes, [VaultBackupSet.manifestName], "só o manifesto")
        XCTAssertEqual(set.files.filter { $0.key.hasPrefix("seg-") }, segsBefore)
        XCTAssertEqual(try restored(set, passphrase: "frase nova"), try state(w))
        XCTAssertThrowsError(try restored(set, passphrase: "frase antiga")) {
            XCTAssertEqual($0 as? ArchiveError, .wrongPassphraseOrCorrupt)
        }
        set.writes = []
        XCTAssertFalse(try backup(w, into: set, passphrase: "frase nova").changed)
        XCTAssertEqual(set.writes, [], "com a frase certa, em dia continua sendo não gravar nada")
    }

    /// ABANDONAR (backup desativado, cofre destruído) não é parar: nada mais vai para o destino,
    /// nem o progresso. Sem isso, desativar no meio de uma cópia recriava arquivos no iCloud.
    func testCancelled_writesNothingMore_notEvenTheProgress() throws {
        let w = try world()
        for k in 0..<6 { try add(w, "i\(k)", 1900, seed: k) }

        let untouched = MemorySet()
        XCTAssertThrowsError(try backup(w, into: untouched, cancelled: { true })) {
            XCTAssertEqual($0 as? ArchiveError, .interrupted)
        }
        XCTAssertEqual(untouched.writes, []); XCTAssertEqual(untouched.deletes, [])

        // No meio: a pasta é esvaziada (o app desativou o backup) e a cópia em curso é abandonada.
        for alsoStop in [false, true] {
            let set = MemorySet()
            var abandon = false
            XCTAssertThrowsError(try backup(w, into: set, cancelled: { abandon }) { written, _ in
                if written >= 4000, !abandon { set.files = [:]; set.writes = []; abandon = true; return !alsoStop }
                return true
            }) { XCTAssertEqual($0 as? ArchiveError, .interrupted) }
            XCTAssertTrue(abandon)
            XCTAssertEqual(set.files, [:], "nada reaparece no destino depois do abandono (parar junto: \(alsoStop))")
            XCTAssertEqual(set.writes, [])
        }

        // Sem ponto de progresso por perto (cadência longa): o abandono é visto ANTES da próxima
        // fatia, não só quando o progresso fosse salvo.
        do {
            var rare = small; rare.checkpointEverySegments = 1000
            let set = MemorySet()
            var abandon = false
            XCTAssertThrowsError(try backup(w, into: set, options: rare, cancelled: { abandon }) { written, _ in
                if written >= 3000, !abandon { set.writes = []; abandon = true }
                return true
            }) { XCTAssertEqual($0 as? ArchiveError, .interrupted) }
            XCTAssertEqual(set.writes, [], "nenhuma fatia depois do abandono")
        }

        // Abandono que chega junto com a ÚLTIMA fatia: o manifesto final não é gravado.
        do {
            let set = MemorySet()
            var abandon = false
            XCTAssertThrowsError(try backup(w, into: set, cancelled: { abandon }) { written, total in
                if written == total { abandon = true }
                return true
            }) { XCTAssertEqual($0 as? ArchiveError, .interrupted) }
            XCTAssertNil(set.files[VaultBackupSet.manifestName], "abandonada, a cópia não fecha")
        }

        // Num conjunto completo: abandonar uma atualização deixa a cópia anterior valendo, e nem
        // as sobras são varridas.
        let set = MemorySet(); try backup(w, into: set)
        let before = try state(w)
        try add(w, "novo", 5000, seed: 50)
        var abandon = false
        XCTAssertThrowsError(try backup(w, into: set, cancelled: { abandon }) { written, _ in
            if written >= 2000 { abandon = true }
            return true
        })
        XCTAssertEqual(try restored(set), before)
        set.files["seg-0123456789ab-000000"] = Data([1])
        set.deletes = []
        XCTAssertThrowsError(try backup(w, into: set, cancelled: { true }))
        XCTAssertEqual(set.deletes, [])
    }

    /// O progresso salvo lista fatias pelo nome. Se outra passada, com outro plano, sobrescreve
    /// essas fatias e morre antes de salvar o próprio progresso, o progresso antigo não pode mais
    /// ser aproveitado — senão a cópia "fecha" com fatias que não são as que ele descrevia.
    func testStaleProgress_isNotTrustedAfterItsSegmentsWereOverwritten() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)            // fatias 0, 1 e 2 (a última com 300)
        let gen = try XCTUnwrap(set.generations.first)
        for k in 0..<5 { try add(w, "n\(k)", 1900, seed: 10 + k) }
        // 1) Cópia interrompida depois de algumas fatias: fica o progresso (plano: segue na fatia 2).
        var calls = 0
        XCTAssertThrowsError(try backup(w, into: set) { _, _ in calls += 1; return calls < 6 })
        // 2) A leitura da fatia 2 falha (transitória): o plano muda — pula para a fatia 3 e tudo
        //    desloca. A passada sobrescreve fatias que o progresso listava e morre antes de salvar.
        var rare = small; rare.checkpointEverySegments = 1000
        set.failReadOf = [VaultBackupSet.segmentName(gen: gen, 2)]
        set.failAtWrite = 5
        XCTAssertThrowsError(try backup(w, into: set, options: rare))
        // 3) A leitura volta, e o plano é de novo o do progresso antigo.
        set.failReadOf = []
        try backup(w, into: set)
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// Fatia que o manifesto descreve e que sumiu do destino: a atualização seguinte grava de novo
    /// o que dependia dela — mesmo que o cofre não tenha mudado — em vez de responder "em dia".
    func testLostSegments_areWrittenAgain_evenWhenTheVaultDidNotChange() throws {
        for lost in [[0], [1], [2], [0, 2], [0, 1, 2]] {
            let w = try world()
            try add(w, "a", 1200, seed: 1); try add(w, "b", 900, seed: 2); try add(w, "c", 600, seed: 3)
            let set = MemorySet(); try backup(w, into: set)
            let names = set.segmentNames
            XCTAssertEqual(names.count, 3)
            for k in lost { set.files[names[k]] = nil }
            XCTAssertThrowsError(try restored(set), "\(lost)") { XCTAssertEqual($0 as? ArchiveError, .damaged) }
            let r = try backup(w, into: set)
            XCTAssertTrue(r.changed, "\(lost)")
            XCTAssertEqual(try restored(set), try state(w), "\(lost)")
            XCTAssertFalse(try backup(w, into: set).changed, "\(lost): depois do conserto, em dia")
            XCTAssertEqual(try restored(set), try state(w), "\(lost)")
        }
    }

    func testUnlistableDestination_failsWithoutWriting() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        set.writes = []; set.listFails = true
        XCTAssertThrowsError(try backup(w, into: set))
        try add(w, "b", 800, seed: 2)
        XCTAssertThrowsError(try backup(w, into: set))
        XCTAssertEqual(set.writes, [], "sem saber o que há no destino, não grava por cima")
        set.listFails = false
        try backup(w, into: set)
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// Alguém com acesso à pasta (sem chave nenhuma) repõe um manifesto de ANTES de uma
    /// compactação: ele abre com a nossa chave, mas as fatias daquela geração já foram apagadas.
    func testRolledBackManifest_fromADeletedGeneration_isRebuilt() throws {
        let w = try world(); try add(w, "a", 2000, seed: 1); try add(w, "b", 2000, seed: 2)
        let set = MemorySet(); try backup(w, into: set)
        let oldManifest = try XCTUnwrap(set.files[VaultBackupSet.manifestName])
        let oldGen = set.generations
        try w.store.delete("a")
        XCTAssertTrue(try backup(w, into: set).compacted)
        XCTAssertTrue(set.generations.isDisjoint(with: oldGen))
        set.files[VaultBackupSet.manifestName] = oldManifest
        XCTAssertThrowsError(try restored(set))
        try add(w, "c", 500, seed: 3)
        try backup(w, into: set)
        XCTAssertEqual(try restored(set), try state(w))
        XCTAssertEqual(set.generations.count, 1)
    }

    /// O destino tem a cópia completa de OUTRO cofre. A nossa só a substitui quando fecha: uma
    /// cópia interrompida não pode deixar os dois sem backup.
    func testAnotherVaultsCopy_staysRestorableUntilOursCloses() throws {
        let x = try world(); try add(x, "x1", 2500, seed: 5)
        let set = MemorySet(); try backup(x, into: set, passphrase: "frase de X")
        let y = try world()
        for k in 0..<4 { try add(y, "y\(k)", 1900, seed: 20 + k) }
        XCTAssertTrue(try VaultBackupSet.holdsForeignCopy(set, session: y.session))
        XCTAssertFalse(try VaultBackupSet.holdsForeignCopy(set, session: x.session))
        XCTAssertFalse(try VaultBackupSet.holdsForeignCopy(MemorySet(), session: y.session))
        XCTAssertNil(VaultBackupSet.summary(of: set, session: y.session))

        var calls = 0
        XCTAssertThrowsError(try backup(y, into: set, passphrase: "frase de Y") { _, _ in calls += 1; return calls < 5 })
        XCTAssertEqual(try restored(set, passphrase: "frase de X"), try state(x), "a cópia de X segue inteira")
        XCTAssertTrue(try VaultBackupSet.holdsForeignCopy(set, session: y.session))
        let mid = try XCTUnwrap(VaultBackupSet.summary(of: set, session: y.session))
        XCTAssertFalse(mid.hasCompleteCopy); XCTAssertGreaterThan(mid.pendingBytes, 0)
        // O progresso não serve a quem só tem a frase: não leva a chave embrulhada nem o índice.
        XCTAssertThrowsError(try restored(set, passphrase: "frase de Y"))

        set.writes = []
        let r = try backup(y, into: set, passphrase: "frase de Y")
        XCTAssertLessThan(r.written, r.total, "continuou de onde parou")
        XCTAssertEqual(try restored(set, passphrase: "frase de Y"), try state(y))
        XCTAssertThrowsError(try restored(set, passphrase: "frase de X"))
        XCTAssertEqual(set.generations.count, 1, "o que era de X foi apagado só agora")
        XCTAssertNil(set.files[VaultBackupSet.progressName])
        XCTAssertFalse(try VaultBackupSet.holdsForeignCopy(set, session: y.session))
    }

    /// Desativar o backup tira do destino só o que é DESTE cofre. A cópia completa de outro cofre
    /// na mesma pasta fica — e, sendo nossa a pasta, não sobra nada.
    func testRemove_takesOnlyWhatBelongsToThisVault() throws {
        // (a) A cópia completa é nossa: tudo o que é do conjunto sai; o resto da pasta fica.
        let w = try world(); try add(w, "a", 2300)
        let ours = MemorySet(); try backup(w, into: ours)
        ours.files["anotacao.txt"] = Data([1])
        try VaultBackupSet.remove(from: ours, session: w.session)
        XCTAssertEqual(Array(ours.files.keys), ["anotacao.txt"])

        // (b) A cópia completa é de OUTRO cofre e a nossa está pela metade: sai só a nossa.
        let x = try world(); try add(x, "x1", 2500, seed: 5)
        let shared = MemorySet(); try backup(x, into: shared, passphrase: "frase de X")
        let xFiles = shared.files
        let y = try world()
        for k in 0..<4 { try add(y, "y\(k)", 1900, seed: 20 + k) }
        var calls = 0
        XCTAssertThrowsError(try backup(y, into: shared, passphrase: "frase de Y") { _, _ in calls += 1; return calls < 5 })
        XCTAssertGreaterThan(shared.files.count, xFiles.count)
        try VaultBackupSet.remove(from: shared, session: y.session)
        XCTAssertEqual(shared.files, xFiles, "ficou exatamente a cópia de X")
        XCTAssertEqual(try restored(shared, passphrase: "frase de X"), try state(x))

        // (c) Nada nosso na pasta: nada muda.
        try VaultBackupSet.remove(from: shared, session: y.session)
        XCTAssertEqual(shared.files, xFiles)

        // (d) Só a nossa cópia em andamento, sem manifesto de ninguém: tudo sai.
        let half = MemorySet()
        calls = 0
        XCTAssertThrowsError(try backup(y, into: half) { _, _ in calls += 1; return calls < 5 })
        XCTAssertFalse(half.files.isEmpty)
        try VaultBackupSet.remove(from: half, session: y.session)
        XCTAssertEqual(half.files, [:])
    }

    /// Primeira cópia que falha por ERRO antes de salvar progresso: cada nova tentativa continua
    /// na mesma geração, em vez de largar uma geração órfã por tentativa.
    func testFailedFirstCopies_keepUsingOneGeneration() throws {
        let w = try world()
        for k in 0..<4 { try add(w, "i\(k)", 1900, seed: k) }
        var rare = small; rare.checkpointEverySegments = 1000
        let set = MemorySet()
        for _ in 0..<5 {
            set.failAtWrite = 4
            XCTAssertThrowsError(try backup(w, into: set, options: rare))
        }
        XCTAssertEqual(set.generations.count, 1)
        XCTAssertLessThanOrEqual(set.segmentNames.count, 2)
        try backup(w, into: set, options: rare)
        XCTAssertEqual(try restored(set), try state(w))
        XCTAssertEqual(set.generations.count, 1)
    }

    /// Sobras de uma atualização que morreu entre o manifesto final e a limpeza somem na atualização
    /// seguinte, mesmo que nada tenha mudado. Só o que é do conjunto é tocado.
    func testLeftovers_areSwept_evenWhenNothingChanged() throws {
        let w = try world(); try add(w, "a", 2300)
        let set = MemorySet(); try backup(w, into: set)
        set.files["seg-0123456789ab-000000"] = Data([1, 2, 3])
        set.files[VaultBackupSet.progressName] = Data("progresso de uma copia que ja fechou".utf8)
        set.files["anotacao-do-usuario.txt"] = Data([9])
        set.writes = []
        let r = try backup(w, into: set)
        XCTAssertFalse(r.changed); XCTAssertEqual(set.writes, [])
        XCTAssertNil(set.files["seg-0123456789ab-000000"])
        XCTAssertNil(set.files[VaultBackupSet.progressName])
        XCTAssertNotNil(set.files["anotacao-do-usuario.txt"])
        XCTAssertEqual(try restored(set), try state(w))
    }

    /// Retomada: um item com o mesmo id e o mesmo tamanho, mas conteúdo NOVO, não aproveita as
    /// fatias que o progresso tinha do conteúdo antigo.
    func testResume_doesNotTrustAnItemWhoseContentChanged() throws {
        let w = try world(); try add(w, "big", 7500, seed: 1)
        let set = MemorySet()
        var calls = 0
        XCTAssertThrowsError(try backup(w, into: set) { _, _ in calls += 1; return calls < 5 })
        try w.store.delete("big")
        try add(w, "big", 7500, seed: 99)
        let r = try backup(w, into: set)
        XCTAssertEqual(r.written, r.total, "nada do conteúdo antigo é reaproveitado")
        XCTAssertEqual(try restored(set)["big.jpg"], content(99, 7500))
    }

    /// Custo de KDF acima do padrão do app (mas dentro do que o libsodium aceita): recusado ANTES
    /// de derivar — o arquivo vem de fora e não escolhe quanto de memória o aparelho gasta.
    func testKDFCost_aboveTheStandard_isRefused() throws {
        let w = try world(); try add(w, "a", 700)
        let set = MemorySet(); try backup(w, into: set)
        var m = try XCTUnwrap(set.files[VaultBackupSet.manifestName])
        var mem = UInt32(KDFParams.sensitive().memLimit).bigEndian
        m.replaceSubrange(10..<14, with: withUnsafeBytes(of: &mem) { Data($0) })
        set.files[VaultBackupSet.manifestName] = m
        XCTAssertThrowsError(try restored(set)) { XCTAssertEqual($0 as? ArchiveError, .malformed) }
    }

    // Manifesto montado à mão por quem tem a chave (logo, por quem escolheu a frase): o leitor
    // tem de recusar números absurdos sem estourar conta nem reservar memória por eles.
    private func forged(_ dir: VaultBackupSet.Directory, mk: SymmetricKey, index: Data = Data()) throws -> Data {
        let params = KDFParams.testFast()
        let salt = try KeyDerivation.newSalt()
        func u32(_ v: Int) -> Data { var be = UInt32(v).bigEndian; return withUnsafeBytes(of: &be) { Data($0) } }
        var header = Data("BHA2".utf8); header.append(2); header.append(0)
        header.append(u32(params.opsLimit)); header.append(u32(params.memLimit)); header.append(contentsOf: salt)
        let ek = try KeyDerivation.deriveKey(password: "p", salt: salt, params: params)
        let wrapped = try AEAD.seal(mk.withUnsafeBytes { Data($0) }, key: ek, aad: header)
        let dk = HKDF<SHA256>.deriveKey(inputKeyMaterial: mk, salt: header,
                                        info: Data("BLKH01E/backup-set-dir-v2".utf8), outputByteCount: 32)
        let sealed = try AEAD.seal(try JSONEncoder().encode(dir), key: dk, aad: header)
        return header + u32(wrapped.count) + wrapped + u32(sealed.count) + sealed + u32(index.count) + index
    }

    func testForgedDirectory_absurdNumbers_areRefusedWithoutCrashing() throws {
        typealias L = VaultBackupSet.Layout
        typealias E = VaultBackupSet.Entry
        typealias S = VaultBackupSet.Seg
        let mk = SymmetricKey(data: Data(repeating: 7, count: 32))
        let seg = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let h = Data(SHA256.hash(data: seg)), h0 = Data(repeating: 0, count: 32), t = Data(repeating: 0, count: 16)
        let emptyIndexHash = Data(SHA256.hash(data: Data()))
        func restore(_ l: L) -> Result<Void, Error> {
            Result {
                let set = MemorySet()
                set.files["seg-ab-000000"] = seg
                set.files[VaultBackupSet.manifestName] = try forged(
                    VaultBackupSet.Directory(current: VaultBackupSet.State(layout: l, indexHash: emptyIndexHash), pending: nil), mk: mk)
                _ = try VaultBackupSet.restore(from: set, passphrase: "p", into: InMemoryBlobStore(), device: deviceB(),
                                               newPassword: "n", kdf: .testFast(), progress: nil)
            }
        }
        // Sanidade: um conjunto honesto montado pelo mesmo caminho restaura.
        if case .failure(let e) = restore(L(gen: "ab", seg: 8, len: 8, entries: [E(l: "content/x", o: 1, s: 3, t: t)], segs: [S(n: 8, h: h)])) {
            XCTFail("o forjador não produz um conjunto válido: \(e)")
        }
        let big40 = 1 << 40, big62 = (1 << 62) - 1
        let hostile: [(String, L)] = [
            ("len = Int.max", L(gen: "ab", seg: 2, len: Int.max, entries: [], segs: [])),
            ("seg = Int.max", L(gen: "ab", seg: Int.max, len: 2, entries: [], segs: [S(n: 1, h: h0)])),
            ("fatia de 2^40", L(gen: "ab", seg: big40, len: big40, entries: [E(l: "content/x", o: 0, s: big40, t: t)], segs: [S(n: big40, h: h0)])),
            ("entrada de 2^62", L(gen: "ab", seg: big62, len: big62, entries: [E(l: "content/x", o: 0, s: big62, t: t)], segs: [S(n: big62, h: h0)])),
            ("entradas sobrepostas", L(gen: "ab", seg: 8, len: 8, entries: [E(l: "content/x", o: 0, s: 8, t: t), E(l: "content/y", o: 2, s: 5, t: t)], segs: [S(n: 8, h: h)])),
            ("rótulo que não é de conteúdo", L(gen: "ab", seg: 8, len: 8, entries: [E(l: "index", o: 0, s: 3, t: t)], segs: [S(n: 8, h: h)])),
            ("rótulo repetido", L(gen: "ab", seg: 8, len: 8, entries: [E(l: "content/x", o: 0, s: 2, t: t), E(l: "content/x", o: 4, s: 2, t: t)], segs: [S(n: 8, h: h)])),
            ("entrada além do fluxo", L(gen: "ab", seg: 8, len: 8, entries: [E(l: "content/x", o: 5, s: 4, t: t)], segs: [S(n: 8, h: h)])),
            ("número negativo", L(gen: "ab", seg: 8, len: 8, entries: [E(l: "content/x", o: -1, s: 2, t: t)], segs: [S(n: 8, h: h)])),
            ("geração com barra", L(gen: "../x", seg: 8, len: 8, entries: [], segs: [S(n: 8, h: h)])),
        ]
        for (name, l) in hostile {
            guard case .failure(let e) = restore(l) else { XCTFail("\(name): aceito"); continue }
            XCTAssertEqual(e as? ArchiveError, .wrongPassphraseOrCorrupt, name)
        }
    }

    /// O mesmo no arquivo de PROGRESSO, que a atualização e o resumo leem com o cofre aberto: um
    /// progresso absurdo é ignorado, e a cópia segue do zero.
    func testForgedProgress_isIgnored() throws {
        let w = try world(); try add(w, "a", 2300)
        let mk = try w.session.masterKeyForArchive()
        let bad = VaultBackupSet.Layout(gen: "ab", seg: Int.max, len: 2, entries: [],
                                        segs: [VaultBackupSet.Seg(n: 1, h: Data(repeating: 0, count: 32))])
        let set = MemorySet()
        set.files[VaultBackupSet.progressName] = try forged(VaultBackupSet.Directory(current: nil, pending: bad), mk: mk)
        XCTAssertNil(VaultBackupSet.summary(of: set, session: w.session))
        try backup(w, into: set)
        XCTAssertEqual(try restored(set), try state(w))
        XCTAssertNil(set.files[VaultBackupSet.progressName])
    }

    func testFolderStore_roundTrips_andRefusesNamesOutsideTheFolder() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("blkh-set-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let folder = try FolderBackupSetStore(directory: dir)
        let w = try world(); try add(w, "a", 2600)
        let snap = try w.store.archiveSnapshot()
        _ = try VaultBackupSet.update(session: w.session, items: snap.items, indexBlob: snap.indexBlob, blobs: w.blobs,
                                      passphrase: "frase do backup", into: folder, options: small, params: .testFast(), progress: nil)
        let blobs = InMemoryBlobStore()
        let (_, session) = try VaultBackupSet.restore(from: folder, passphrase: "frase do backup", into: blobs, device: deviceB(),
                                                      newPassword: "codigo-novo", kdf: .testFast(), progress: nil)
        XCTAssertEqual(try VaultStore(session: session, blobs: blobs).items().map(\.name), ["a.jpg"])
        XCTAssertNil(try folder.read("nao-existe"))
        XCTAssertThrowsError(try folder.write("../fora", Data([1])))
        XCTAssertThrowsError(try folder.read("a/b"))
    }

    func testArchiveByteCount_isIndexPlusContent() throws {
        let w = try world()
        XCTAssertEqual(try w.store.archiveByteCount(), 0, "cofre que nunca gravou item não tem nem índice")
        try add(w, "a", 5000)
        let withItem = try w.store.archiveByteCount()
        XCTAssertGreaterThan(withItem, 5000, "conteúdo + índice")
        XCTAssertLessThan(withItem, 5000 + 1200)
        XCTAssertEqual(try w.store.exportArchive(passphrase: "x").count > withItem, true, "o arquivo é isso mais cabeçalho e diretório")
    }
}
