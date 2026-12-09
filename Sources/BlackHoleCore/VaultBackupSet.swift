import Foundation
import CryptoKit

/// Onde um CONJUNTO de backup mora: uma pasta de arquivos com nome. No app é uma pasta do iCloud
/// Drive do usuário; nos testes, memória ou um diretório. CONTRATO: `write` é atômico (o arquivo
/// antigo ou o novo, nunca um pela metade) e substitui; `read` de nome ausente devolve `nil`.
public protocol BackupSetStore {
    func read(_ name: String) throws -> Data?
    func write(_ name: String, _ data: Data) throws
    func delete(_ name: String) throws
    func list() throws -> [String]
}

/// Backup INCREMENTAL do cofre: em vez de um arquivo só, regravado inteiro a cada vez (o `.blkh01e`
/// do `VaultArchive`), um conjunto de FATIAS de tamanho fixo mais um manifesto pequeno. Cada
/// atualização grava só as fatias novas e a última; o que já subiu não sobe de novo.
///
/// ================== FORMATO v2 — CONGELADO ==================
/// Arquivos do conjunto:
///   `manifest.blkh01e` = a última cópia COMPLETA:
///                        header | [u32 BE len][MK embrulhada] | [u32 len][diretório selado]
///                               | [u32 len][blob do índice do cofre, como está no disco]
///   `progress.blkh01e` = o progresso de uma cópia EM ANDAMENTO (some quando ela fecha): o mesmo
///                        contêiner, com a MK embrulhada e o índice VAZIOS (comprimento 0) e, no
///                        diretório, só `pending`. Sem a MK não se lê; a frase não o abre.
///   `seg-<geração>-<n>`  = a n-ésima fatia do FLUXO da geração (n com 6 dígitos, a partir de 0)
///
///   header    = magic "BHA2"(4) | version(1)=2 | reserved(1)=0 | opsLimit(u32 BE) | memLimit(u32 BE)
///               | salt(16)                                                        [30 bytes]
///   MK embrulhada   = AEAD(MK, key = EK, aad = header)          EK = Argon2id(frase, salt)
///   diretório selado = AEAD(JSON, key = DK, aad = header)       DK = HKDF-SHA256(ikm = MK,
///                                              salt = header, info = "BLKH01E/backup-set-dir-v2")
///   diretório (JSON) = { "current": Estado?, "pending": Leiaute? }
///     Estado  = { "layout": Leiaute, "indexHash": SHA-256 do blob do índice }
///     Leiaute = { "gen": texto, "seg": tamanho da fatia, "len": comprimento do fluxo,
///                 "entries": [ { "l": rótulo, "o": posição no fluxo, "s": tamanho, "t": marca } ],
///                 "segs":    [ { "n": bytes válidos da fatia, "h": SHA-256 desses bytes } ] }
///   O terceiro pedaço do manifesto (o índice) é vazio para um cofre sem índice gravado. O
///   manifesto leva `current`; o arquivo de progresso leva `pending` (um leitor ignora `pending`
///   dentro do manifesto, salvo para retomar a cópia de uma versão de desenvolvimento anterior).
///   Em `pending` — e só nele — uma entrada pode passar de `len`: é o item que estava sendo
///   copiado quando o progresso foi salvo. `current` nunca tem entrada fora do fluxo.
///   Limites que o leitor exige: `seg` ≤ 1 GiB, rótulos `content/…` sem repetição, entradas que
///   não se sobrepõem.
///
/// O FLUXO é a concatenação dos blobs de conteúdo do cofre (que já são ciphertext sob a MK), cada um
/// na posição `o`. A fatia n guarda os bytes [n·seg, n·seg + segs[n].n) do fluxo. Bytes do fluxo que
/// nenhuma entrada cobre são lixo (itens apagados, ou zeros): sem a chave do item, que só existe no
/// índice, são ruído. `t` = 16 primeiros bytes do SHA-256 da `wrappedFileKey` do item — identifica a
/// VERSÃO do conteúdo sem ler o blob (conteúdo recifrado tem chave de arquivo nova).
/// Qualquer mudança neste layout exige `version` novo. AAD = header inteiro.
/// ============================================================
///
/// **Por que fatias, e não um arquivo por item:** com um arquivo por item, quem enxerga a pasta
/// (a Apple; quem tiver a conta do iCloud) saberia quantos itens o cofre tem e o tamanho de cada
/// um. Com fatias de tamanho fixo só aparece o total — o mesmo que o arquivo único já mostrava.
///
/// **Por que o índice fica no manifesto, fora das fatias:** apagar um item é destruir a chave dele,
/// que mora no índice. Se versões antigas do índice ficassem nas fatias como lixo, quem tivesse a
/// frase poderia garimpá-las e reabrir o que foi apagado. O manifesto é regravado a cada backup e
/// leva só o índice ATUAL; o conteúdo do item apagado fica nas fatias sem chave, até a compactação.
///
/// **Sempre restaurável:** nenhuma gravação estraga o que o manifesto em disco descreve. Fatia nova
/// tem nome novo; a única regravada é a última, e os bytes que o manifesto antigo conhece dela são
/// preservados (a conferência é sobre `n` bytes, não sobre o arquivo inteiro). O manifesto vai por
/// último e só é gravado quando a cópia fecha: até lá, o que está no destino — inclusive a cópia
/// completa de OUTRO cofre — continua restaurável. Uma cópia interrompida deixa o progresso no
/// arquivo próprio, que a tentativa seguinte aproveita.
///
/// **O que "sempre restaurável" supõe:** que o destino não perde nem altera arquivo por conta
/// própria. A cada atualização confere-se pelo NOME que as fatias da cópia atual estão lá, e o
/// que dependia de uma fatia ausente é gravado de novo; o CONTEÚDO só é conferido (SHA-256) na
/// restauração. Fatia truncada ou alterada no destino só aparece ao restaurar — "regravar tudo"
/// (`Options.startOver`) é a saída.
///
/// **Apagar um item** tira a chave dele do backup na próxima atualização que FECHAR: enquanto uma
/// cópia grande estiver em andamento, o manifesto anterior (com o índice anterior) segue lá.
///
/// **Teto honesto** (o mesmo do `VaultArchive`): o conjunto é protegido pela FRASE sozinha, sem o
/// fator-dispositivo. E é o retrato de UM cofre — só os blobs que o índice dele alcança.
public enum VaultBackupSet {
    public static let manifestName = "manifest.blkh01e"
    public static let progressName = "progress.blkh01e"
    /// Teto do tamanho de fatia que um leitor aceita (e que um gravador pode pedir).
    public static let maxSegmentBytes = 1 << 30
    private static let maxSegments = 1 << 22
    private static let magic = Data("BHA2".utf8)
    private static let version2: UInt8 = 2
    private static let headerLen = 4 + 1 + 1 + 4 + 4 + 16   // 30
    private static let dirInfo = Data("BLKH01E/backup-set-dir-v2".utf8)

    /// Parâmetros de quem GRAVA. Não fazem parte do formato: o tamanho da fatia viaja no leiaute, e
    /// os demais só decidem quando salvar progresso e quando compactar.
    public struct Options {
        /// Tamanho da fatia. Vale para uma geração nova; uma geração em andamento mantém o seu.
        public var segmentBytes = 16 * 1024 * 1024
        /// Salva o progresso (manifesto com `pending`) a cada tantas fatias gravadas.
        public var checkpointEverySegments = 8
        /// Compacta (regrava tudo numa geração nova, sem o lixo) quando o lixo passa desta fração
        /// do fluxo E deste tamanho — os dois, para não regravar um cofre pequeno por ninharia.
        public var compactDeadFraction = 0.25
        public var compactMinDeadBytes = 32 * 1024 * 1024
        /// Regrava TUDO numa geração nova, mesmo sem mudança no cofre (o "regravar mesmo assim" da
        /// interface: a saída para quem desconfia do que está no destino). A cópia atual continua
        /// restaurável até a nova fechar, como numa compactação.
        public var startOver = false
        public init() {}
    }

    /// O que uma atualização fez. `written` = bytes de fatia gravados nesta chamada (é o que sobe).
    public struct Outcome: Equatable {
        public let changed: Bool          // false = o conjunto já estava em dia; nada foi gravado
        public let written: Int
        public let total: Int             // bytes de conteúdo vivo no conjunto
        public let compacted: Bool
    }

    /// O que dá para saber de um conjunto com o cofre aberto, sem a frase.
    public struct Summary: Equatable {
        public let hasCompleteCopy: Bool
        public let liveBytes: Int         // conteúdo que uma restauração traria de volta
        public let storedBytes: Int       // o que as fatias ocupam (inclui lixo ainda não compactado)
        public let pendingBytes: Int      // progresso salvo de uma cópia em andamento
    }

    struct Entry: Codable, Equatable {
        var l: String
        var o: Int
        var s: Int
        var t: Data
    }
    struct Seg: Codable, Equatable {
        var n: Int
        var h: Data
    }
    struct Layout: Codable, Equatable {
        var gen: String
        var seg: Int
        var len: Int
        var entries: [Entry]
        var segs: [Seg]
    }
    struct State: Codable, Equatable {
        var layout: Layout
        var indexHash: Data
    }
    struct Directory: Codable, Equatable {
        var current: State?
        var pending: Layout?
    }

    static func segmentName(gen: String, _ n: Int) -> String { "seg-\(gen)-" + String(format: "%06d", n) }
    static func tag(_ wrappedFileKey: Data) -> Data { Data(SHA256.hash(data: wrappedFileKey).prefix(16)) }
    private static func sha(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
    private static func dirKey(_ mk: SymmetricKey, header: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: mk, salt: header, info: dirInfo, outputByteCount: 32)
    }

    // MARK: - Atualizar

    /// Leva o conjunto em `set` ao estado do cofre. `items` e `indexBlob` têm de ser do MESMO
    /// instante (`VaultStore.archiveSnapshot`): um índice mais novo que a lista de itens faria o
    /// backup prometer conteúdo que não gravou.
    ///
    /// `progress` recebe os bytes de fatia já gravados e o total a gravar, e devolve `false` para
    /// PARAR: o progresso é salvo e a próxima chamada continua dali (`ArchiveError.interrupted`).
    /// `cancelled` é para ABANDONAR (backup desativado, cofre destruído): consultado antes de cada
    /// gravação ou remoção no destino; quando devolve `true`, nada mais é gravado — nem o
    /// progresso — e sai `ArchiveError.interrupted`.
    public static func update(session: VaultSession, items: [VaultItem], indexBlob: Data? = nil, blobs: BlobStore,
                              passphrase: String, into set: BackupSetStore, options: Options = Options(),
                              cancelled: (() -> Bool)? = nil,
                              progress: ((_ written: Int, _ toWrite: Int) -> Bool)? = nil) throws -> Outcome {
        try update(session: session, items: items, indexBlob: indexBlob, blobs: blobs, passphrase: passphrase,
                   into: set, options: options, params: .standard(), cancelled: cancelled, progress: progress)
    }

    /// Interno: KDF arbitrário (testes usam rápido). A API pública fixa `.standard()`.
    static func update(session: VaultSession, items: [VaultItem], indexBlob givenIndex: Data? = nil, blobs: BlobStore,
                       passphrase: String, into set: BackupSetStore, options: Options, params: KDFParams,
                       cancelled: (() -> Bool)? = nil,
                       progress: ((_ written: Int, _ toWrite: Int) -> Bool)?) throws -> Outcome {
        guard !passphrase.isEmpty else { throw ArchiveError.emptyPassphrase }
        guard options.segmentBytes > 0, options.segmentBytes <= maxSegmentBytes,
              options.checkpointEverySegments > 0 else { throw ArchiveError.malformed }
        let mk = try session.masterKeyForArchive()
        // Cofre que nunca gravou item não tem blob de índice: o backup dele é um índice vazio.
        let indexBlob = try givenIndex ?? blobs.get(try session.storageKey("index")) ?? Data()
        let indexHash = sha(indexBlob)
        func checkCancelled() throws { if cancelled?() == true { throw ArchiveError.interrupted } }

        // O que já existe no destino — só vale se for DESTE cofre (o diretório abre com a nossa MK).
        // Manifesto de outro cofre, ilegível ou adulterado = começar do zero numa geração nova; os
        // arquivos antigos só são apagados depois que o nosso manifesto estiver gravado.
        // Falha ao LER (destino fora do ar) é erro e sobe: tratá-la como "não há conjunto" faria
        // recomeçar do zero uma cópia que só estava inalcançável. O mesmo vale para a listagem.
        let rawManifest = try set.read(manifestName)
        let old = rawManifest.flatMap { openDirectory($0, mk: mk) }
        let current = old?.dir.current
        // Progresso de uma cópia em andamento: no arquivo próprio. (Um manifesto gravado por uma
        // versão de desenvolvimento anterior pode trazê-lo dentro de si.)
        let pending = try set.read(progressName).flatMap { openDirectory($0, mk: mk)?.dir.pending } ?? old?.dir.pending
        let present = Set(try set.list())

        // Itens vivos, na ordem do índice, com o tamanho por `stat` (sem ler conteúdo).
        var live: [(label: String, size: Int, tag: Data)] = []
        for item in items {
            let label = "content/\(item.id)"
            guard let n = try blobs.size(try session.storageKey(label)) else { continue }
            live.append((label, n, tag(item.wrappedFileKey)))
        }
        let liveBytes = live.reduce(0) { $0 + $1.size }

        // ---- Plano: onde cada blob vivo fica no fluxo ----
        var gen = "", seg = 0, base = 0
        var kept: [Entry] = []                      // entradas que continuam onde estão
        var segs: [Seg] = []                        // fatias que ficam como estão
        var tailPrefix = Data()                     // bytes já gravados da fatia onde o fluxo continua
        var compacted = false
        var append = false                          // continua o fluxo da geração atual
        if let cur = current {
            // Fatia que o manifesto descreve e que não está mais no destino: o que dependia dela
            // deixa de contar como guardado e é gravado de novo. (Só o nome é conferido aqui; o
            // conteúdo é conferido na restauração.)
            let l = cur.layout
            let missing = Set((0..<l.segs.count).filter { !present.contains(segmentName(gen: l.gen, $0)) })
            func touchesMissing(_ e: Entry) -> Bool {
                guard !missing.isEmpty, e.s > 0 else { return false }
                return (e.o / l.seg ... (e.o + e.s - 1) / l.seg).contains { missing.contains($0) }
            }
            let byLabel = Dictionary(l.entries.map { ($0.l, $0) }, uniquingKeysWith: { a, _ in a })
            kept = live.compactMap { item -> Entry? in
                guard let e = byLabel[item.label], e.t == item.tag, e.s == item.size, !touchesMissing(e) else { return nil }
                return e
            }
            let dead = l.len - kept.reduce(0) { $0 + $1.s }
            compacted = options.startOver || (dead >= options.compactMinDeadBytes
                && Double(dead) > Double(l.len) * options.compactDeadFraction)
            append = !compacted
        }
        if append, let cur = current {
            gen = cur.layout.gen; seg = cur.layout.seg; base = cur.layout.len
            segs = cur.layout.segs
            if kept.count < live.count {
                // Há o que acrescentar. A fatia onde o fluxo continua (se a última está pela metade)
                // só pode ser regravada preservando o que o manifesto atual conhece dela. Sem
                // conseguir ler e conferir esses bytes, o fluxo pula para a fatia seguinte.
                let tail = base / seg, used = base % seg
                if used > 0 {
                    if tail < segs.count, segs[tail].n == used,
                       let data = (try? set.read(segmentName(gen: gen, tail))).flatMap({ $0 }),
                       data.count >= used, sha(data.prefix(used)) == segs[tail].h {
                        tailPrefix = Data(data.prefix(used))
                        segs = Array(segs.prefix(tail))             // a fatia `tail` será regravada
                    } else {
                        // A fatia não está lá, ou não é a que o manifesto descreve. O que dependia
                        // dela é regravado a partir dos blobs locais, na fatia seguinte em diante:
                        // o backup se conserta sozinho em vez de seguir prometendo o que perdeu.
                        base = (tail + 1) * seg
                        kept.removeAll { $0.o + $0.s > tail * seg }
                    }
                }
            }
        } else {
            // Geração nova: primeira cópia ou compactação. Se já há uma em andamento (`pending` de
            // outra geração que a atual), continua NELA — senão a cópia interrompida nunca termina.
            kept = []
            if let p = pending, p.gen != current?.layout.gen { gen = p.gen; seg = p.seg }
            else { gen = newGeneration(avoiding: [current?.layout.gen, pending?.gen]); seg = options.segmentBytes }
        }

        let keptLabels = Set(kept.map(\.l))
        var planned = kept
        var cursor = base
        var fresh: [Entry] = []                     // entradas a gravar, em ordem de fluxo
        for item in live where !keptLabels.contains(item.label) {
            let e = Entry(l: item.label, o: cursor, s: item.size, t: item.tag)
            fresh.append(e); planned.append(e); cursor += item.size
        }
        let newLen = cursor

        // ---- Cabeçalho e MK embrulhada sob a frase (uma derivação Argon2id) ----
        // Sob demanda: o caminho "já está em dia" não precisa de cabeçalho novo.
        var mkData = mk.withUnsafeBytes { Data($0) }
        defer { mkData.resetBytes(in: 0..<mkData.count) }
        func newHeader() throws -> (header: Data, wrappedMK: Data, dk: SymmetricKey) {
            let salt = try KeyDerivation.newSalt()
            let ek = try KeyDerivation.deriveKey(password: passphrase, salt: salt, params: params)
            var header = Data(capacity: headerLen)
            header.append(magic); header.append(version2); header.append(0)
            appendU32(&header, UInt32(params.opsLimit)); appendU32(&header, UInt32(params.memLimit))
            header.append(contentsOf: salt)
            return (header, try AEAD.seal(mkData, key: ek, aad: header), dirKey(mk, header: header))
        }
        func container(_ h: (header: Data, wrappedMK: Data, dk: SymmetricKey), dir: Directory,
                       wrapped: Bool, index: Data?) throws -> Data {
            let sealed = try AEAD.seal(try JSONEncoder().encode(dir), key: h.dk, aad: h.header)
            var out = Data(capacity: headerLen + h.wrappedMK.count + sealed.count + (index?.count ?? 0) + 12)
            out.append(h.header)
            appendU32(&out, UInt32(wrapped ? h.wrappedMK.count : 0)); if wrapped { out.append(h.wrappedMK) }
            appendU32(&out, UInt32(sealed.count)); out.append(sealed)
            appendU32(&out, UInt32(index?.count ?? 0)); if let index { out.append(index) }
            return out
        }
        /// Apaga o que não pertence ao estado `wanted`: fatias de outras gerações e o progresso.
        func sweep(keeping wanted: Set<String>, names: Set<String>) throws {
            for name in names.sorted() where name == progressName || (name.hasPrefix("seg-") && !wanted.contains(name)) {
                try checkCancelled()
                try? set.delete(name)
            }
        }

        // ---- Nada a gravar e o índice é o mesmo: o conjunto já está em dia ----
        if let cur = current, let old, !compacted, fresh.isEmpty, cur.indexHash == indexHash,
           kept.count == cur.layout.entries.count {
            // A frase DESTA chamada abre o que está no destino? Se não (frase trocada, backup
            // reativado), o manifesto é regravado sob a frase nova — só ele; as fatias não mudam.
            var rewrapped = false
            if !passphraseOpens(old.parsed, passphrase: passphrase, mk: mk) {
                try checkCancelled()
                try set.write(manifestName, try container(try newHeader(), dir: Directory(current: cur, pending: nil),
                                                           wrapped: true, index: indexBlob.isEmpty ? nil : indexBlob))
                rewrapped = true
            }
            // Sobras de uma atualização que morreu entre o manifesto final e a limpeza.
            let wanted = Set((0..<cur.layout.segs.count).map { segmentName(gen: cur.layout.gen, $0) })
            try sweep(keeping: wanted, names: present)
            return Outcome(changed: rewrapped, written: 0, total: liveBytes, compacted: false)
        }

        // ---- Aproveitar uma cópia interrompida ----
        // `pending` descreve um fluxo gravado até certo ponto. Vale o prefixo das entradas novas
        // que continua igual (mesmo rótulo, versão, posição e tamanho); dali para trás, as fatias
        // inteiras já estão no destino e não são regravadas.
        var resumeAt = base
        if let p = pending, p.gen == gen, p.seg == seg, !fresh.isEmpty {
            let done = Dictionary(p.entries.map { ($0.l, $0) }, uniquingKeysWith: { a, _ in a })
            for e in fresh {
                guard let d = done[e.l], d == e, e.o <= p.len else { break }
                resumeAt = min(e.o + e.s, p.len)
                if e.o + e.s > p.len { break }                      // este estava pela metade
            }
            // Só reaproveita fatia que continua no destino (pelo nome; o conteúdo é conferido na
            // restauração, como o de qualquer outra).
            var whole = segs.count
            if p.segs.count >= whole, p.segs.prefix(whole).elementsEqual(segs) {
                while whole < min(resumeAt / seg, p.segs.count),
                      p.segs[whole].n == seg, present.contains(segmentName(gen: gen, whole)) { whole += 1 }
            }
            if whole > segs.count {
                segs = Array(p.segs.prefix(whole))
                if whole * seg > base { tailPrefix = Data() }       // a fatia de `base` já foi completada
            }
        }
        let firstSeg = segs.count                    // primeira fatia a (re)gravar
        let lastSeg = fresh.isEmpty || newLen == 0 ? -1 : (newLen - 1) / seg
        let toWrite = lastSeg < firstSeg ? 0 : newLen - firstSeg * seg
        // Fluxo que pulou para a fatia seguinte sem nada a gravar nela: o comprimento fica onde
        // as fatias existentes acabam.
        let finalLen = fresh.isEmpty ? (current.map { append ? $0.layout.len : 0 } ?? 0) : newLen

        let h = try newHeader()
        /// Progresso: arquivo PRÓPRIO, sem a MK embrulhada e sem índice — só quem tem a MK o lê, e
        /// o manifesto da última cópia completa (seja de quem for) não é tocado até a nova fechar.
        func writeProgress(_ l: Layout) throws {
            try checkCancelled()
            try set.write(progressName, try container(h, dir: Directory(current: nil, pending: l), wrapped: false, index: nil))
        }

        // ---- Gravar as fatias, em ordem ----
        let writing = fresh.filter { $0.o + $0.s > firstSeg * seg }     // em ordem de posição
        var next = 0                                // próxima entrada de `writing` ainda não esgotada
        var loaded: (label: String, data: Data)?    // um blob em memória por vez
        var written = 0, sinceCheckpoint = 0
        if lastSeg >= firstSeg {
            // ANTES de gravar a primeira fatia, o progresso passa a dizer só o que continua valendo:
            // as fatias anteriores a `firstSeg`. Sem isso, um progresso antigo seguiria listando
            // fatias que esta passada vai sobrescrever — e uma retomada futura confiaria nelas pelo
            // nome. Numa geração nova, é também o que faz a próxima tentativa continuar NESTA em
            // vez de abrir outra a cada falha.
            let mark0 = firstSeg == 0 ? 0 : (firstSeg - 1) * seg + segs[firstSeg - 1].n
            try writeProgress(Layout(gen: gen, seg: seg, len: mark0,
                                     entries: planned.filter { $0.o < mark0 }.sorted { $0.o < $1.o }, segs: segs))
            for k in firstSeg...lastSeg {
                let start = k * seg
                let n = min(seg, newLen - start)
                var buf = Data(count: n)
                if k == base / seg, !tailPrefix.isEmpty, tailPrefix.count <= n {
                    buf.replaceSubrange(0..<tailPrefix.count, with: tailPrefix)
                }
                var i = next
                while i < writing.count, writing[i].o < start + n {
                    let e = writing[i]
                    if loaded?.label != e.l {
                        guard let d = try blobs.get(try session.storageKey(e.l)), d.count == e.s else {
                            throw ArchiveError.malformed          // o blob mudou ou sumiu durante a cópia
                        }
                        loaded = (e.l, d)
                    }
                    let from = max(e.o, start), to = min(e.o + e.s, start + n)
                    if to > from, let d = loaded?.data {
                        buf.replaceSubrange((from - start)..<(to - start),
                                            with: d.subdata(in: (d.startIndex + from - e.o)..<(d.startIndex + to - e.o)))
                    }
                    if e.o + e.s <= start + n { i += 1; next = i } else { break }
                }
                try checkCancelled()
                try set.write(segmentName(gen: gen, k), buf)
                if k < segs.count { segs[k] = Seg(n: n, h: sha(buf)) } else { segs.append(Seg(n: n, h: sha(buf))) }
                written += n; sinceCheckpoint += 1

                let keepGoing = progress?(written, toWrite) ?? true
                let isLast = k == lastSeg
                if !isLast, sinceCheckpoint >= options.checkpointEverySegments || !keepGoing {
                    // Progresso salvo: lista o que já está inteiro no destino. A última entrada pode
                    // estar pela metade (passa de `len`): é o que deixa a retomada reconhecer o item
                    // em andamento e não regravar as fatias dele.
                    let mark = start + n
                    try writeProgress(Layout(gen: gen, seg: seg, len: mark,
                                             entries: planned.filter { $0.o < mark }.sorted { $0.o < $1.o }, segs: segs))
                    sinceCheckpoint = 0
                }
                if !keepGoing && !isLast { throw ArchiveError.interrupted }
            }
        }
        loaded = nil

        // ---- Fechar: manifesto novo por último; só então o que sobrou vira lixo apagável ----
        let layout = Layout(gen: gen, seg: seg, len: finalLen, entries: planned.sorted { $0.o < $1.o }, segs: segs)
        try checkCancelled()
        try set.write(manifestName, try container(h, dir: Directory(current: State(layout: layout, indexHash: indexHash), pending: nil),
                                                   wrapped: true, index: indexBlob.isEmpty ? nil : indexBlob))
        let wanted = Set((0..<segs.count).map { segmentName(gen: gen, $0) })
        try sweep(keeping: wanted, names: Set((try? set.list()) ?? []))
        return Outcome(changed: true, written: written, total: liveBytes, compacted: compacted)
    }

    /// Nome de geração novo, diferente dos que estão em uso: gravar por cima da geração da cópia
    /// atual a destruiria antes de a nova fechar.
    private static func newGeneration(avoiding: [String?]) -> String {
        var rng = SystemRandomNumberGenerator()
        while true {
            let g = (0..<6).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &rng)) }.joined()
            if !avoiding.contains(g) { return g }
        }
    }

    /// A frase abre a MK embrulhada deste manifesto, e é a NOSSA MK? Custa uma derivação Argon2id,
    /// com o custo que o manifesto declara — recusado se passar do padrão (o arquivo vem de fora).
    private static func passphraseOpens(_ p: Parsed, passphrase: String, mk: SymmetricKey) -> Bool {
        guard let params = kdfParams(of: p.header) else { return false }
        let salt = Array(p.header.subdata(in: (p.header.startIndex + 14)..<(p.header.startIndex + 30)))
        guard let ek = try? KeyDerivation.deriveKey(password: passphrase, salt: salt, params: params),
              let opened = AEAD.open(p.wrappedMK, key: ek, aad: p.header) else { return false }
        return opened == mk.withUnsafeBytes { Data($0) }
    }

    /// Custo do KDF declarado no cabeçalho, se estiver na faixa aceita (até o padrão do app).
    private static func kdfParams(of header: Data) -> KDFParams? {
        let ops = Int(readU32(header.subdata(in: (header.startIndex + 6)..<(header.startIndex + 10))))
        let mem = Int(readU32(header.subdata(in: (header.startIndex + 10)..<(header.startIndex + 14))))
        let params = KDFParams(opsLimit: ops, memLimit: mem, algorithm: 1)
        let std = KDFParams.standard()
        guard params.withinSaneBounds(), params.opsLimit <= std.opsLimit, params.memLimit <= std.memLimit else { return nil }
        return params
    }

    // MARK: - Ler o manifesto

    private struct Parsed {
        let header: Data
        let wrappedMK: Data
        let sealedDir: Data
        let indexBlob: Data?
    }

    private static func parse(_ manifest: Data) -> Parsed? {
        var off = manifest.startIndex
        func take(_ n: Int) -> Data? {
            guard n >= 0, manifest.endIndex - off >= n else { return nil }
            defer { off += n }
            return manifest.subdata(in: off..<(off + n))
        }
        func chunk() -> Data? {
            guard let l = take(4) else { return nil }
            return take(Int(readU32(l)))
        }
        guard let header = take(headerLen), header.prefix(4) == magic,
              let wrappedMK = chunk(), let sealedDir = chunk(), let index = chunk(),
              off == manifest.endIndex else { return nil }
        return Parsed(header: header, wrappedMK: wrappedMK, sealedDir: sealedDir, indexBlob: index.isEmpty ? nil : index)
    }

    /// Abre o diretório com a MK (cofre aberto, sem a frase). `nil` = não é um manifesto v2, não é
    /// deste cofre, ou foi alterado — para quem grava, os três significam "começar do zero".
    private static func openDirectory(_ manifest: Data, mk: SymmetricKey)
        -> (dir: Directory, indexBlob: Data?, parsed: Parsed)? {
        guard let p = parse(manifest), p.header[p.header.startIndex + 4] == version2,
              let json = AEAD.open(p.sealedDir, key: dirKey(mk, header: p.header), aad: p.header),
              let dir = try? JSONDecoder().decode(Directory.self, from: json),
              valid(dir.current?.layout, inProgress: false), valid(dir.pending, inProgress: true) else { return nil }
        if let cur = dir.current {
            guard sha(p.indexBlob ?? Data()) == cur.indexHash else { return nil }
        }
        return (dir, p.indexBlob, p)
    }

    /// Um leiaute coerente: nenhum número negativo, toda entrada dentro dos bytes válidos das
    /// fatias que ela atravessa. É o que deixa o leitor confiar nas contas sem conferir de novo.
    /// `inProgress` (só o `pending`): uma entrada pode passar de `len` — confere-se o trecho gravado.
    private static func valid(_ l: Layout?, inProgress: Bool) -> Bool {
        guard let l else { return true }
        // Tetos primeiro: com `seg` e o número de fatias limitados, nenhuma conta abaixo estoura.
        guard l.seg > 0, l.seg <= maxSegmentBytes, l.segs.count <= maxSegments,
              l.len >= 0, l.len <= l.segs.count * l.seg, l.segs.count == (l.len + l.seg - 1) / l.seg,
              l.gen.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }), !l.gen.isEmpty, l.gen.count <= 32
        else { return false }
        for s in l.segs { guard s.n >= 0, s.n <= l.seg, s.h.count == 32 else { return false } }
        var labels = Set<String>()
        for e in l.entries {
            // Só conteúdo de item, um por rótulo: um diretório forjado não pode fazer a restauração
            // gravar por cima do índice nem de outro blob.
            guard e.l.hasPrefix("content/"), labels.insert(e.l).inserted else { return false }
            guard e.o >= 0, e.s >= 0, e.o <= l.len, e.t.count == 16, e.s <= Int.max - e.o,
                  inProgress || e.s <= l.len - e.o else { return false }
            let stop = min(e.o + e.s, l.len)
            var pos = e.o
            while pos < stop {
                let k = pos / l.seg
                let end = min(stop, (k + 1) * l.seg)
                guard end - k * l.seg <= l.segs[k].n else { return false }
                pos = end
            }
        }
        // Entradas não se sobrepõem.
        let sorted = l.entries.sorted { ($0.o, $0.s) < ($1.o, $1.s) }
        for (a, b) in zip(sorted, sorted.dropFirst()) {
            guard min(a.o + a.s, l.len) <= b.o else { return false }
        }
        return true
    }

    /// Resumo para a interface, com o cofre aberto. `nil` = não há nada deste cofre no destino
    /// (nem cópia completa, nem cópia em andamento).
    public static func summary(of set: BackupSetStore, session: VaultSession) -> Summary? {
        guard let mk = try? session.masterKeyForArchive() else { return nil }
        let mine = (try? set.read(manifestName)).flatMap({ $0 }).flatMap { openDirectory($0, mk: mk) }
        let pending = (try? set.read(progressName)).flatMap({ $0 }).flatMap { openDirectory($0, mk: mk)?.dir.pending }
            ?? mine?.dir.pending
        guard mine != nil || pending != nil else { return nil }
        let cur = mine?.dir.current
        let live = cur?.layout.entries.reduce(0) { $0 + $1.s } ?? 0
        let stored = cur?.layout.segs.reduce(0) { $0 + $1.n } ?? 0
        return Summary(hasCompleteCopy: cur != nil, liveBytes: live, storedBytes: stored,
                       pendingBytes: pending?.len ?? 0)
    }

    /// Há no destino uma cópia completa que NÃO é deste cofre (outro cofre, ou um manifesto que a
    /// nossa chave não abre)? A próxima atualização a substitui quando fechar — quem chama deve
    /// perguntar antes. `false` quando não há manifesto, ou quando ele é nosso.
    public static func holdsForeignCopy(_ set: BackupSetStore, session: VaultSession) throws -> Bool {
        let mk = try session.masterKeyForArchive()
        guard let manifest = try set.read(manifestName) else { return false }
        return openDirectory(manifest, mk: mk) == nil
    }

    /// Tira do destino o que é DESTE cofre (backup desativado): o manifesto e as fatias, se a cópia
    /// completa é nossa; o progresso e as fatias dele, se há uma cópia nossa em andamento. A cópia
    /// completa de OUTRO cofre fica onde está — desativar o backup de um cofre não apaga o do outro.
    /// Melhor esforço: o que não der para apagar agora fica, e some na próxima atualização de quem
    /// for o dono da pasta.
    public static func remove(from set: BackupSetStore, session: VaultSession) throws {
        let mk = try session.masterKeyForArchive()
        let names = try set.list()
        let mine = (try set.read(manifestName)).flatMap { openDirectory($0, mk: mk) }
        let pending = (try? set.read(progressName)).flatMap({ $0 }).flatMap { openDirectory($0, mk: mk)?.dir.pending }
            ?? mine?.dir.pending
        let foreignManifest = mine == nil && names.contains(manifestName)
        if !foreignManifest {
            // A pasta é nossa (ou não tem cópia completa de ninguém): tudo o que é do conjunto sai.
            for name in names where name == manifestName || name == progressName || name.hasPrefix("seg-") {
                try? set.delete(name)
            }
            return
        }
        // Há a cópia completa de outro cofre: só sai o que é da NOSSA cópia em andamento.
        guard let p = pending else { return }
        try? set.delete(progressName)
        let prefix = "seg-\(p.gen)-"
        for name in names where name.hasPrefix(prefix) { try? set.delete(name) }
    }

    // MARK: - Restaurar

    /// Abre o conjunto com a frase, grava os blobs no BlobStore local e cria um envelope principal
    /// NOVO para este aparelho — o mesmo resultado de `VaultArchive.restore`. Lê uma fatia por vez
    /// e confere o SHA-256 de cada uma antes de usar; o pico de memória é uma fatia mais um blob.
    public static func restore(from set: BackupSetStore, passphrase: String, into blobs: BlobStore,
                               device: DeviceKeystore, newPassword: String,
                               progress: ((_ read: Int, _ total: Int) -> Void)? = nil) throws -> (VaultEnvelope, VaultSession) {
        try restore(from: set, passphrase: passphrase, into: blobs, device: device, newPassword: newPassword,
                    kdf: .standard(), progress: progress)
    }

    static func restore(from set: BackupSetStore, passphrase: String, into blobs: BlobStore,
                        device: DeviceKeystore, newPassword: String, kdf: KDFParams,
                        progress: ((_ read: Int, _ total: Int) -> Void)?) throws -> (VaultEnvelope, VaultSession) {
        guard !passphrase.isEmpty, !newPassword.isEmpty else { throw ArchiveError.emptyPassphrase }
        guard let manifest = try set.read(manifestName) else {
            // Sem manifesto: ou não há backup, ou a primeira cópia ainda não fechou.
            if (try? set.list())?.contains(progressName) == true { throw ArchiveError.incomplete }
            throw ArchiveError.malformed
        }
        guard let p = parse(manifest) else { throw ArchiveError.malformed }
        guard p.header[p.header.startIndex + 4] == version2 else { throw ArchiveError.unsupportedVersion }

        let salt = Array(p.header.subdata(in: (p.header.startIndex + 14)..<(p.header.startIndex + 30)))
        // Anti-DoS, como no v1: o custo vem de um arquivo que pode ser hostil; teto em `.standard()`.
        guard let params = kdfParams(of: p.header) else { throw ArchiveError.malformed }
        guard let ek = try? KeyDerivation.deriveKey(password: passphrase, salt: salt, params: params),
              var mkData = AEAD.open(p.wrappedMK, key: ek, aad: p.header) else {
            throw ArchiveError.wrongPassphraseOrCorrupt
        }
        defer { mkData.resetBytes(in: 0..<mkData.count) }
        guard mkData.count == 32 else { throw ArchiveError.wrongPassphraseOrCorrupt }
        let mk = SymmetricKey(data: mkData)
        guard let (dir, indexBlob, _) = openDirectory(manifest, mk: mk) else { throw ArchiveError.wrongPassphraseOrCorrupt }
        guard let cur = dir.current else { throw ArchiveError.incomplete }

        let layout = cur.layout
        let session = VaultSession(masterKey: mk)
        let total = layout.entries.reduce(0) { $0 + $1.s }
        var read = 0
        var loaded: (k: Int, data: Data)?           // uma fatia conferida em memória por vez
        for e in layout.entries.sorted(by: { $0.o < $1.o }) {
            // O tamanho vem do diretório: reserva-se com teto, e o resto cresce com bytes REAIS de
            // fatias já conferidas — um número absurdo não vira alocação absurda.
            var out = Data(capacity: min(e.s, 1 << 26))
            var pos = e.o
            while pos < e.o + e.s {
                let k = pos / layout.seg
                if loaded?.k != k {
                    let want = layout.segs[k]
                    guard let d = try set.read(segmentName(gen: layout.gen, k)), d.count >= want.n,
                          sha(d.prefix(want.n)) == want.h else { throw ArchiveError.damaged }
                    loaded = (k, Data(d.prefix(want.n)))
                }
                let end = min(e.o + e.s, (k + 1) * layout.seg)
                if let d = loaded?.data {
                    out.append(d.subdata(in: (d.startIndex + pos - k * layout.seg)..<(d.startIndex + end - k * layout.seg)))
                }
                pos = end
            }
            try blobs.put(try session.storageKey(e.l), out)
            read += e.s
            progress?(read, total)
        }
        if let indexBlob { try blobs.put(try session.storageKey("index"), indexBlob) }

        let vault = Vault(device: device)
        let env = try vault.makeEnvelope(masterKey: mk, password: newPassword, kdf: kdf)
        return (env, session)
    }

    // MARK: - Helpers

    private static func appendU32(_ d: inout Data, _ v: UInt32) {
        var be = v.bigEndian
        withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
    }
    private static func readU32(_ d: Data) -> UInt32 {
        d.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian
    }
}

/// Conjunto de backup numa pasta do disco (escrita atômica). Serve aos testes, às ferramentas e de
/// base para o destino do app, que acrescenta a coordenação de arquivos do iCloud.
public struct FolderBackupSetStore: BackupSetStore {
    public let directory: URL
    public init(directory: URL) throws {
        self.directory = directory
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }
    private func url(_ name: String) throws -> URL {
        // Nome simples, sem separador nem "..": o conjunto nunca escreve fora da própria pasta.
        guard !name.isEmpty, !name.contains("/"), name != ".", name != ".." else { throw ArchiveError.malformed }
        return directory.appendingPathComponent(name)
    }
    public func read(_ name: String) throws -> Data? {
        let u = try url(name)
        guard FileManager.default.fileExists(atPath: u.path) else { return nil }
        return try Data(contentsOf: u)
    }
    public func write(_ name: String, _ data: Data) throws { try data.write(to: try url(name), options: [.atomic]) }
    public func delete(_ name: String) throws {
        let u = try url(name)
        if FileManager.default.fileExists(atPath: u.path) { try FileManager.default.removeItem(at: u) }
    }
    public func list() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path)
    }
}
