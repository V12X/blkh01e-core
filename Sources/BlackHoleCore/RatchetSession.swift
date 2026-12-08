import Foundation
import CryptoKit

public enum RatchetError: Error, Equatable {
    case malformed              // não é um bloco de ratchet válido / parse falhou / entrada abusiva
    case unsupportedVersion
    case undecryptable          // AEAD falhou (chave errada / adulteração / fora de sincronia)
    case notReady               // o RESPONDEDOR ainda não recebeu a 1ª mensagem, não pode enviar
    case skipLimitExceeded      // gap de mensagens fora de ordem além do teto (anti-DoS)
    case tooLarge               // o bloco passaria do teto que TODO leitor aceita: ninguém conseguiria abrir
}

/// Estado de uma SESSÃO Double Ratchet com um contato. Opaco para o app — é só guardado cifrado no
/// cofre (Codable) e passado de volta em cada `encrypt`/`decrypt`. Contém material de chave sensível;
/// vive apenas sob a MK como qualquer outro conteúdo.
public struct RatchetState: Codable, Equatable {
    var rootKey: Data           // RK — chave-raiz da cadeia
    var dhSelfPriv: Data        // DHs — nosso par de ratchet atual
    var dhSelfPub: Data
    var dhRemote: Data?         // DHr — pública de ratchet do outro (nil no responder até o 1º recv)
    var sendCK: Data?           // CKs — chain key de envio (nil no responder até o 1º recv)
    var recvCK: Data?           // CKr — chain key de recepção
    var sendN: UInt32           // Ns — nº de mensagens já enviadas na cadeia atual
    var recvN: UInt32           // Nr — nº de mensagens já recebidas na cadeia atual
    var prevN: UInt32           // PN — nº de mensagens da cadeia de envio ANTERIOR
    var skipped: [SkippedKey]   // chaves de mensagens puladas (fora de ordem), com teto

    // ---- Pós-quântico (v2). Tudo OPCIONAL: estado gravado por versões anteriores decodifica igual,
    // e um estado recém-criado serializa exatamente os campos de sempre (os pq só aparecem depois
    // do 1º envio). Versão anterior que leia um estado novo ignora estes campos — por isso VOLTAR
    // de versão no meio de uma elevação dessincroniza a conversa (ver THREAT-MODEL). ----
    var pqOff: Bool? = nil        // PQ desligado nesta sessão (clássico puro)
    var pqSeed: Data? = nil       // NOSSA semente X-Wing desta conversa; apagada ao decapsular (FS pós-quântico)
    var pqPeerPub: Data? = nil    // pública X-Wing anunciada pelo par; apagada quando encapsulamos
    var pqCt: Data? = nil         // texto cifrado do KEM que viaja no cabeçalho v2 da cadeia de envio ATUAL
    var pqSent: Bool? = nil       // já encapsulamos para o par (nossa direção está feita)
    var pqRecv: Bool? = nil       // já decapsulamos o do par (a direção dele está feita)
    var pqRecvChain: Bool? = nil  // a cadeia de recepção atual deriva de raiz com segredo do KEM
    var pqAdvFrom: UInt32? = nil  // índice a partir do qual anunciamos nossa chave na cadeia de envio atual
    var pqDormant: Bool? = nil    // o par respondeu a um anúncio completo sem elevar: paramos de anunciar

    // ---- Renovação (1.10.0): a troca de chave pós-quântica se REPETE ao longo da conversa. ----
    var pqEpoch: UInt32? = nil      // época da NOSSA chave atual (0/nil = a inicial; 1, 2… = renovações)
    var pqPeerEpoch: UInt32? = nil  // época da chave do par que está em `pqPeerPub` (nil = a inicial)
    var pqPeerUsed: UInt32? = nil   // maior época do par para a qual já encapsulamos
    var pqTurns: UInt32? = nil      // cadeias de envio nossas desde a última mistura (em qualquer direção)
    var pqLastEncap: Bool? = nil    // na última mistura, fomos nós que encapsulamos
    var pqMixedAt: Double? = nil    // quando foi a última mistura (segundos desde 1970)
    var pqMixes: UInt32? = nil      // quantos segredos do KEM já entraram na raiz
    var pqAdvCount: UInt32? = nil   // mensagens da cadeia de envio atual que levaram anúncio de chave
    var pqAdvChain: Bool? = nil     // esta cadeia de envio leva o anúncio da chave de renovação pendente
    var pqProbes: UInt32? = nil     // em quantas cadeias já anunciamos a chave de renovação pendente
    var pqProbeTurns: UInt32? = nil // cadeias de envio nossas desde o último anúncio dela

    // ---- Pré-chave (1.11.0) ----
    var pqFirst: Bool? = nil        // a 1ª cadeia da conversa já foi de elevação (nasceu pós-quântica)
}

/// Cadência da renovação pós-quântica. Interna: o app usa `.standard`; a suíte usa cadências
/// agressivas para exercitar a máquina de estados e `.never` onde quer tamanho previsível.
struct RenewalPolicy: Equatable {
    /// Renova depois de tantas cadeias de envio nossas sem mistura nova…
    var everyTurns: UInt32
    /// …ou de tanto tempo, o que vier primeiro (conferido ao abrir uma cadeia de envio).
    var everySeconds: Double
    /// Quantas mensagens do começo da cadeia levam a chave nova. Menos que no anúncio inicial: se
    /// nenhuma chegar, a renovação só atrasa uma cadeia.
    var advertPerChain: UInt32
    /// Não encapsulamos para uma chave de renovação do par antes de tantas cadeias nossas desde a
    /// última mistura. Pares honestos nunca chegam perto (o intervalo deles é muito maior); o piso
    /// impede um contato de nos fazer carregar 1,1 KB de texto cifrado em toda cadeia.
    var minTurnsBetweenMixes: UInt32 = 0

    /// Uma chave de renovação sem resposta é anunciada de novo na cadeia seguinte (o anúncio pode
    /// ter se perdido) e, daí em diante, só a cada tantas cadeias: contra um par que não renova o
    /// custo fica limitado SEM depender de adivinhar o que ele recebeu.
    var probeEvery: UInt32 { max(everyTurns / 2, 1) }

    /// Quem encapsulou por último espera METADE do intervalo para anunciar a sua vez; quem
    /// decapsulou espera o intervalo inteiro. Com isso as misturas se alternam entre as duas
    /// direções e ficam espaçadas, em vez de os dois lados renovarem juntos. Na prática: uma
    /// mistura nova a cada ~10 idas e voltas, ou a cada ~12 h de conversa viva.
    static let standard = RenewalPolicy(everyTurns: 20, everySeconds: 86_400, advertPerChain: 2, minTurnsBetweenMixes: 5)
    static let never = RenewalPolicy(everyTurns: .max, everySeconds: .infinity, advertPerChain: 2)
    var isNever: Bool { everyTurns == .max && !everySeconds.isFinite }
}

/// Onde a conversa está em relação a "colher agora, decifrar depois".
public enum PostQuantumStatus: Equatable, Sendable {
    /// Só X25519. Quem gravou o tráfego poderá lê-lo num futuro quântico.
    case classical
    /// O que VOCÊ envia já deriva de um segredo do KEM; o que chega ainda vem de uma cadeia aberta
    /// antes da elevação (vale até a próxima resposta do par).
    case outbound
    /// As duas direções derivam de raiz com segredo do KEM.
    case established
}

/// Chave de mensagem guardada para uma mensagem que ainda não chegou (fora de ordem). Identificada
/// pela pública de ratchet da cadeia + o índice.
public struct SkippedKey: Codable, Equatable {
    var dhPub: Data
    var n: UInt32
    var mk: Data
}

/// Double Ratchet (à la Signal) SEM servidor: dá forward secrecy + recuperação pós-comprometimento
/// às mensagens por contato. O bootstrap sai do QR presencial já existente (as chaves de identidade
/// X25519). O transporte segue livre — cada mensagem vira um bloco `BLKH01E.…` que você manda por
/// qualquer canal. Construído sobre as MESMAS primitivas auditadas do resto do app (X25519, HKDF-
/// SHA256, HMAC-SHA256, ChaCha20-Poly1305); a lógica de estado segue a especificação pública.
///
/// ==================== FORMATO DE FIO v1 — CONGELADO ====================
/// `BLKH01E.<versão>.<base64url(payload)>`  (linha única, robusto a copiar/colar)
///   payload = header || AEAD(ChaCha20-Poly1305)
///   header  = magic "BHR1"(4) | version(1) | dhPub(32) | PN(u32 BE) | N(u32 BE)   [45 bytes]
///   AAD     = o header inteiro (autentica a pública de ratchet e os contadores)
///   plaintext cifrado = PAD([u32 tamanhoReal] || claro || zeros) múltiplo de 256 (anti-metadado)
/// O magic `BHR1` distingue do `SecureMessage` (`BH01`); o roteamento usa `isRatchetMessage`.
/// Qualquer mudança neste layout exige `version` novo.
/// TAMANHO: quem envia não passa de 1.048.576 caracteres de bloco armado (≈ 786 KB de conteúdo),
/// o teto de leitura até a 1.8.0. A partir da 1.9.0 o LEITOR aceita até 8 MiB; o envio continua
/// no teto antigo.
/// ======================================================================
///
/// ============ EXTENSÃO v1 (compatível) — ÁREA DE EXTENSÃO NO PADDING ============
/// Depois do `claro`, antes dos zeros, o remetente PODE pôr registros TLV:
///   registro = 0xB1 | tipo(1) | tamanho(u16 BE) | valor
///   tipo 0x01 = pública X-Wing INICIAL desta conversa (1216 bytes)
///   tipo 0x02 = pública X-Wing de RENOVAÇÃO: época(u32 BE) | pública(1216)   [desde a 1.10.0]
/// Fica DENTRO do AEAD (cifrada e autenticada pelo canal que já existe; nada novo em claro).
/// Todo decodificador v1 publicado lê só `tamanhoReal` bytes e ignora o resto, então um cliente
/// antigo decifra a mensagem normalmente e nem vê o registro. Tipo desconhecido é pulado.
///
/// ==================== FORMATO DE FIO v2 — PÓS-QUÂNTICO ====================
/// `BLKH01E.2.<base64url(payload)>`
///   header  = magic "BHR1"(4) | version=2(1) | dhPub(32) | PN(u32 BE) | N(u32 BE) | ct(1120)  [1165 bytes]
///   AAD     = o header inteiro (o texto cifrado do KEM entra na autenticação de cada mensagem)
/// Usado em TODAS as mensagens de uma cadeia de envio "de elevação": a cadeia cujo passo de raiz
/// misturou um segredo X-Wing encapsulado para a chave anunciada pelo par.
///   passo de raiz clássico : (RK', CK) = HKDF(salt=RK, ikm=DH,        info="BLKH01E/ratchet-rk-v1")
///   passo de raiz elevado  : (RK', CK) = HKDF(salt=RK, ikm=DH ‖ ss,   info="BLKH01E/ratchet-rk-pq-v1")
/// O `ct` repete em cada mensagem da cadeia porque qualquer uma pode chegar primeiro. v2 só é
/// enviado a quem anunciou chave (logo, a quem sabe ler v2). Depois da primeira mistura, toda
/// cadeia seguinte — nas duas direções — herda o segredo pela raiz.
///
/// ==================== RENOVAÇÃO (1.10.0) — MESMO FIO, REPETIDO ====================
/// Uma mistura só protege contra quem GRAVOU o tráfego. Contra quem ROUBA o estado da conversa e
/// tem um computador quântico, a conversa só se cura se um segredo do KEM NOVO entrar na raiz —
/// o DH novo de cada resposta não basta, porque esse adversário quebra DH. Então a troca se repete:
///   1. de tempos em tempos (ver `RenewalPolicy`) um lado gera um par X-Wing NOVO e anuncia a
///      pública num registro de tipo 0x02, com o número da época, no começo de uma cadeia de envio;
///   2. o par encapsula para ela ao abrir a próxima cadeia dele — cabeçalho v2 e passo de raiz
///      elevado, exatamente como na primeira vez;
///   3. a semente é apagada ao decapsular. A época impede reuso: anúncio atrasado de uma chave já
///      usada (cuja semente não existe mais) é ignorado.
/// Nada muda no cabeçalho nem no KDF. Um par na 1.9.0 ignora o registro 0x02 (tipo desconhecido é
/// pulado) e nunca anuncia um: com ele a conversa fica na mistura inicial, sem quebrar.
///
/// ==================== PRÉ-CHAVE DO PAREAMENTO (1.11.0) — MESMO FIO ====================
/// Sem pré-chave, o que o iniciador envia ANTES da primeira resposta viaja só com X25519. Para a
/// mensagem nº 1 já nascer elevada, cada cofre pode ter uma chave X-Wing ESTÁTICA (a "pré-chave"),
/// cuja pública viaja junto com a identidade (QR, link). Uso:
///   • INICIADOR: `initialize(… peerPQPublicKey: préChaveDoPar)`, sem `pqSeed`. A 1ª cadeia já é
///     de elevação (cabeçalho v2) e leva, em TODAS as mensagens dela, o anúncio de uma chave
///     EFÊMERA desta conversa — a resposta do par encapsula para a efêmera, não para uma estática.
///   • RESPONDEDOR: `initialize` sem nada de pós-quântico e `decrypt(…, prekeySeed: aSuaSemente)`
///     em toda decifragem. A semente só é usada na PRIMEIRA cadeia que um respondedor recebe, e
///     só se ela vier em v2; em qualquer outro momento é ignorada. Não fica no estado da conversa.
/// Consequência honesta: a pré-chave é de longo prazo. Quem gravou o tráfego, quebra o DH e um dia
/// obtém a semente estática do RESPONDEDOR lê a primeira leva do iniciador (até a 1ª resposta).
/// Da 1ª resposta em diante a raiz leva um segredo de chave efêmera, apagada depois de usada —
/// DESDE QUE a resposta tenha encapsulado, o que exige as duas coisas: o respondedor com o
/// caminho pós-quântico ligado, e a primeira mensagem que ele abriu trazendo o anúncio (só não
/// traz a que não tem espaço para ele, a poucos bytes do teto de tamanho). Fora disso a conversa
/// segue apoiada na chave estática até a primeira renovação. `postQuantumMixCount` distingue:
/// 1 = só a pré-chave; 2 ou mais = já entrou um segredo de chave efêmera.
/// NÃO misture este caminho com a troca simétrica da 1.9.0 na mesma conversa (um lado com
/// `pqSeed`, o outro sem): o respondedor simétrico encapsularia para a estática do iniciador.
/// Nada muda no fio: é o mesmo cabeçalho v2 e o mesmo registro 0x01.
/// ===================================================================================
public enum DoubleRatchet {
    private static let magic = Data("BHR1".utf8)
    private static let version1: UInt8 = 1
    private static let version2: UInt8 = 2                  // cabeçalho com texto cifrado do KEM
    private static let headerLen = 4 + 1 + 32 + 4 + 4       // 45
    private static let headerLenV2 = headerLen + XWing.ciphertextLength   // 1165
    private static let extMarker: UInt8 = 0xB1              // abre um registro da área de extensão
    private static let extPQKey: UInt8 = 0x01               // tipo: pública X-Wing inicial da conversa
    private static let extPQRenew: UInt8 = 0x02             // tipo: época(4) | pública X-Wing de renovação
    private static let sealedMin = 12 + 16                  // nonce(12) || ct || tag(16)
    private static let padBlock = 256
    private static let maxSkip = 100                        // teto de mensagens fora de ordem (escopo A)
    /// Teto do bloco armado que o leitor aceitava até a 1.8.0 — logo, o maior bloco que abre em
    /// QUALQUER versão publicada. É o teto de quem ENVIA: `encrypt` recusa acima disto, antes de
    /// gastar a cadeia, porque do outro lado pode estar um leitor antigo.
    static let maxTokenChars = 1_048_576
    /// Tetos de quem LÊ, a partir da 1.9.0: 8 MiB de bloco armado (≈ 6,2 MB de conteúdo). O leitor
    /// passa a aceitar mais do que qualquer remetente publicado emite, DE PROPÓSITO: é a única ordem
    /// em que dá para aumentar o tamanho das mensagens sem perder nenhuma — primeiro todo mundo
    /// aprende a ler, só depois alguém passa a enviar (e só para quem já provou estar na 1.9.0+,
    /// coisa que a elevação pós-quântica demonstra). Continua sendo um teto anti-DoS.
    static let maxReadTokenChars = 8 * 1024 * 1024
    private static let maxReadArmoredBytes = 9_000_000
    /// Quantas mensagens de cada cadeia de envio levam o anúncio da chave (as primeiras). Limita o
    /// custo para um par que não responde (offline, ou que só lê num grupo): 8 × 1,3 KB por cadeia
    /// em vez de 1,3 KB por mensagem para sempre.
    private static let advertPerChain: UInt32 = 8

    // Separadores de domínio do HKDF (nunca reusar entre propósitos).
    private static let skSalt = Data("BLKH01E/ratchet-sk-v1".utf8)
    private static let rkInfo = Data("BLKH01E/ratchet-rk-v1".utf8)
    private static let rkInfoPQ = Data("BLKH01E/ratchet-rk-pq-v1".utf8)   // passo de raiz com segredo do KEM

    // MARK: - Bootstrap (a partir das chaves de identidade do QR)

    /// Inicia a sessão a partir da SUA identidade X25519 e da pública do contato (já trocadas por QR).
    /// Papel determinístico: a pública lexicograficamente MAIOR é a INICIADORA (pode enviar primeiro);
    /// a menor é a RESPONDEDORA (precisa receber a 1ª mensagem antes de enviar). Assim os dois lados
    /// derivam a mesma raiz sem mensagem extra de handshake.
    ///
    /// PÓS-QUÂNTICO: por padrão (`postQuantum: true`) a conversa nasce clássica e ELEVA sozinha nas
    /// primeiras trocas, sem etapa nova para o usuário (ver `postQuantumStatus`). `false` impede
    /// este lado de anunciar chave e de encapsular. Não o impede de LER: um respondedor que
    /// publicou pré-chave e a entrega em `decrypt` abre a primeira leva elevada do mesmo jeito
    /// (senão o freio custaria mensagens) — e a conversa passa a constar como elevada.
    ///
    /// PRÉ-CHAVE (o caminho recomendado, 1.11.0): passe em `peerPQPublicKey` a pré-chave X-Wing do
    /// contato, se a tiver, e NÃO passe `pqSeed`. Se você for o iniciador, a 1ª mensagem já nasce
    /// elevada; se for o respondedor, o parâmetro é ignorado (a chave do iniciador chega dentro da
    /// conversa) — por isso o app pode passar sempre, sem saber o papel. Quem publicou uma pré-chave
    /// entrega a semente dela em `decrypt(_:state:prekeySeed:)`. Pré-chave do tamanho certo que não
    /// é uma chave válida é ignorada (a conversa nasce clássica); tamanho errado lança `.malformed`.
    ///
    /// Troca simétrica (1.9.0, segue valendo): se os DOIS lados já trocaram públicas X-Wing por um
    /// canal próprio, passe `pqSeed` (a SUA semente, a que gerou a pública entregue ao par) e
    /// `peerPQPublicKey` (a dele). Ninguém anuncia chave dentro da conversa. ATENÇÃO: aqui quem
    /// entregou uma pública TEM de inicializar com a semente correspondente, senão não consegue ler
    /// a 1ª mensagem.
    public static func initialize(identityPrivateKey: Data, identityPublicKey: Data,
                                  peerIdentityPublicKey: Data, postQuantum: Bool = true,
                                  pqSeed: Data? = nil, peerPQPublicKey: Data? = nil) throws -> RatchetState {
        guard identityPrivateKey.count == 32, identityPublicKey.count == 32,
              peerIdentityPublicKey.count == 32 else { throw RatchetError.malformed }
        guard identityPublicKey != peerIdentityPublicKey else { throw RatchetError.malformed }
        if let s = pqSeed, s.count != XWing.seedLength { throw RatchetError.malformed }
        if let k = peerPQPublicKey, k.count != XWing.publicKeyLength { throw RatchetError.malformed }
        let pqOn = postQuantum && XWing.isAvailable
        // Troca no pareamento nos dois sentidos: ninguém precisa anunciar chave dentro da conversa.
        let paired = pqOn && pqSeed != nil && peerPQPublicKey != nil

        let sharedDH = try dh(identityPrivateKey, peerIdentityPublicKey)
        let pairInfo = lexLess(identityPublicKey, peerIdentityPublicKey)
            ? identityPublicKey + peerIdentityPublicKey
            : peerIdentityPublicKey + identityPublicKey
        let sk = hkdf(ikm: sharedDH, salt: skSalt, info: pairInfo, outputByteCount: 32)

        let isInitiator = lexLess(peerIdentityPublicKey, identityPublicKey)   // eu > par → iniciador
        if isInitiator {
            // "Alice": gera DHs fresco, DHr = identidade do par, (RK, CKs) = KDF_RK(SK, DH(DHs, DHr)).
            let (priv, pub) = generateDH()
            let dhOut = try dh(priv, peerIdentityPublicKey)
            var st = RatchetState(rootKey: sk, dhSelfPriv: priv, dhSelfPub: pub,
                                  dhRemote: peerIdentityPublicKey, sendCK: nil, recvCK: nil,
                                  sendN: 0, recvN: 0, prevN: 0, skipped: [])
            // Chave do par já conhecida: a PRIMEIRA cadeia já é de elevação. Uma pública do
            // tamanho certo que NÃO é uma chave X-Wing válida (QR ou link corrompido) não pode
            // impedir a conversa de existir: aí ela nasce clássica e eleva na primeira resposta,
            // como com um contato sem pré-chave. Quem pode corromper a chave também podia tirá-la,
            // com o mesmo efeito — não há o que proteger recusando.
            if pqOn, let peerPQ = peerPQPublicKey, let enc = try? encapsulate(to: peerPQ) {
                (st.rootKey, st.sendCK) = kdfRKPQ(rk: sk, dhOut: dhOut, ss: enc.sharedSecret)
                st.pqCt = enc.ciphertext
                st.pqSent = true
                st.pqPeerUsed = 0
                st.pqMixes = 1
                st.pqLastEncap = true
                st.pqFirst = true
            } else {
                (st.rootKey, st.sendCK) = kdfRK(rk: sk, dhOut: dhOut)
            }
            if !postQuantum { st.pqOff = true }
            st.pqSeed = pqSeed       // guardada MESMO com o PQ desligado: o par pode elevar para ela
            if paired { st.pqDormant = true }
            return st
        } else {
            // "Bob": DHs = a própria identidade, RK = SK, sem cadeias ainda (surgem no 1º recv).
            var st = RatchetState(rootKey: sk, dhSelfPriv: identityPrivateKey, dhSelfPub: identityPublicKey,
                                  dhRemote: nil, sendCK: nil, recvCK: nil,
                                  sendN: 0, recvN: 0, prevN: 0, skipped: [])
            if !postQuantum { st.pqOff = true }
            st.pqSeed = pqSeed       // idem: quem entregou uma pública tem de conseguir decapsular
            // A pública do par só serve ao respondedor na troca SIMÉTRICA (ele também entregou a
            // dele, e por isso traz `pqSeed`): aí o iniciador guarda a semente e espera por ela.
            // No caminho da pré-chave o iniciador não guarda semente estática nenhuma — anuncia uma
            // efêmera dentro da conversa — e encapsular para a pré-chave dele quebraria a resposta.
            // Guardada mesmo com o PQ desligado: religar volta a poder elevar.
            if pqSeed != nil { st.pqPeerPub = peerPQPublicKey }
            if paired { st.pqDormant = true }
            return st
        }
    }

    // MARK: - Pós-quântico: estado e controle

    /// Em que pé a conversa está contra "colher agora, decifrar depois". É o que a interface mostra.
    public static func postQuantumStatus(_ state: RatchetState) -> PostQuantumStatus {
        guard state.pqSent == true || state.pqRecv == true else { return .classical }
        return state.pqRecvChain == true ? .established : .outbound
    }

    /// A conversa NASCEU pós-quântica: a primeira cadeia dela já misturou um segredo do KEM (o
    /// iniciador tinha a pré-chave do contato). `false` = começou clássica e elevou depois — ou
    /// ainda não elevou; `postQuantumStatus` diz qual. É o que deixa a interface afirmar "desde a
    /// primeira mensagem" só onde isso é verdade.
    public static func postQuantumFromFirstMessage(_ state: RatchetState) -> Bool {
        state.pqFirst == true
    }

    /// Quantos segredos do KEM já entraram na raiz desta conversa: 0 = clássica; 1 ou 2 = a elevação
    /// inicial; daí para cima, renovações. É o que a interface usa para dizer "renovada N vezes".
    public static func postQuantumMixCount(_ state: RatchetState) -> Int {
        if let n = state.pqMixes { return Int(n) }
        return (state.pqSent == true ? 1 : 0) + (state.pqRecv == true ? 1 : 0)      // estado gravado pela 1.9.0
    }

    /// Quando foi a última mistura (nil = nunca, ou estado da 1.9.0, que não registrava).
    public static func postQuantumLastMix(_ state: RatchetState) -> Date? {
        state.pqMixedAt.map { Date(timeIntervalSince1970: $0) }
    }

    /// Liga/desliga o caminho pós-quântico desta sessão. Desligar NÃO desfaz uma elevação já feita
    /// (o segredo já está na raiz, e a cadeia de elevação em curso segue em v2): só impede anunciar
    /// chave e iniciar elevação nova. Religar volta a anunciar.
    public static func setPostQuantum(_ enabled: Bool, state: inout RatchetState) {
        state.pqOff = enabled ? nil : true
        state.pqAdvFrom = nil            // o anúncio desta cadeia deixou de ser contínuo
        if enabled { state.pqDormant = nil }
    }

    private static func pqEnabled(_ st: RatchetState) -> Bool { st.pqOff != true && XWing.isAvailable }

    // MARK: - Encriptar

    /// Cifra a próxima mensagem, avançando a cadeia de envio (forward secrecy). Devolve o bloco
    /// `BLKH01E.…`. Lança `.notReady` se você é o responder e ainda não recebeu a 1ª mensagem, e
    /// `.tooLarge` (SEM gastar a cadeia) se o bloco passaria do teto que os leitores aceitam.
    public static func encrypt(_ plaintext: Data, state: inout RatchetState) throws -> String {
        try encrypt(plaintext, state: &state, maxTokenChars: maxTokenChars)
    }

    /// A renovação está na hora? Quem encapsulou por último espera metade (ver `RenewalPolicy`).
    private static func renewalDue(_ st: RatchetState, _ policy: RenewalPolicy, now: Date) -> Bool {
        guard !policy.isNever else { return false }
        let half = st.pqLastEncap == true
        let turns = half ? policy.everyTurns / 2 : policy.everyTurns
        if (st.pqTurns ?? 0) >= max(turns, 1) { return true }
        guard policy.everySeconds.isFinite else { return false }
        // Sem registro de quando foi a última mistura (estado vindo da 1.9.0, que não guardava): a
        // regra do tempo não tem de onde contar, então renova na primeira oportunidade — senão toda
        // conversa já existente só renovaria depois de 20 cadeias, por mais dias que passassem.
        guard let at = st.pqMixedAt else { return true }
        let elapsed = now.timeIntervalSince1970 - at
        // Relógio que andou para TRÁS em relação à última mistura (estava adiantado naquela hora):
        // não dá para confiar na conta; renovar é a direção segura.
        if elapsed < -300 { return true }
        return elapsed >= (half ? policy.everySeconds / 2 : policy.everySeconds)
    }

    /// `encrypt` com o teto do bloco escolhido por quem chama. Interno: a API pública envia sempre
    /// dentro do teto que todo leitor aceita. É por aqui que a suíte prova que o leitor novo abre
    /// blocos maiores — e por onde um dia o envio maior entra, para pares já atualizados.
    static func encrypt(_ plaintext: Data, state: inout RatchetState, maxTokenChars: Int,
                        policy: RenewalPolicy = .standard, now: Date = Date()) throws -> String {
        var st = state
        guard let cks = st.sendCK else { throw RatchetError.notReady }
        let (mk, nextCK) = kdfCK(cks)
        let headerBytes = st.pqCt == nil ? headerLen : headerLenV2
        guard armoredChars(headerBytes: headerBytes, plaintext: plaintext.count, ext: 0) <= maxTokenChars else {
            throw RatchetError.tooLarge
        }

        // RENOVAÇÃO: com a elevação inicial do par já recebida e nenhuma chave nossa pendente, ao
        // abrir uma cadeia de envio conferimos se está na hora de uma chave nova. Só no começo da
        // cadeia: assim a chave vai nas primeiras mensagens e a resposta do par já pode usá-la.
        let initial = st.pqRecv != true
        if pqEnabled(st), !initial, st.sendN == 0 {
            if st.pqSeed == nil, renewalDue(st, policy, now: now), let seed = try? XWing.generateSeed() {
                st.pqSeed = seed
                st.pqEpoch = (st.pqEpoch ?? 0) &+ 1
                st.pqProbes = 0
                st.pqProbeTurns = nil
            }
            // Esta cadeia anuncia a chave pendente? As duas primeiras tentativas vão em cadeias
            // seguidas; sem resposta, só a cada `probeEvery`. A decisão é da cadeia inteira.
            if st.pqSeed != nil, (st.pqProbes ?? 0) < 2 || (st.pqProbeTurns ?? 0) >= policy.probeEvery {
                st.pqAdvChain = true
                st.pqProbes = (st.pqProbes ?? 0) &+ 1
                st.pqProbeTurns = 0
            }
        }
        // Primeira cadeia de uma conversa que nasceu pela pré-chave: o anúncio da chave efêmera
        // vai em TODAS as mensagens, sem teto. O respondedor abre a cadeia de envio dele ao ler a
        // primeira mensagem que chegar — qualquer uma, a ordem é do transporte — e só encapsula
        // para a efêmera se ESSA mensagem trouxer o anúncio. Com teto, uma primeira leva longa
        // lida fora de ordem deixava a resposta sem segredo efêmero, e a conversa presa à chave
        // estática até a renovação. O custo (1,3 KB por mensagem) dura só até a primeira resposta.
        let prekeyFlight = initial && st.pqFirst == true && st.pqCt != nil
        let cap = prekeyFlight ? UInt32.max : (initial ? advertPerChain : policy.advertPerChain)
        let recordBytes = 4 + (initial ? 0 : 4) + XWing.publicKeyLength
        let wantsAdvert = initial ? st.pqDormant != true : (st.pqSeed != nil && st.pqAdvChain == true)

        // Anúncio: enquanto o par não tiver elevado na direção dele, nossa pública X-Wing vai na
        // área de extensão (dentro do AEAD) das PRIMEIRAS mensagens de cada cadeia de envio. A
        // semente nasce aqui, sob demanda, e é desta conversa. Mensagem que só cabe sem o anúncio
        // vai sem ele: o anúncio nunca custa uma entrega.
        var ext = Data()
        if pqEnabled(st), wantsAdvert, st.sendN < cap,
           armoredChars(headerBytes: headerBytes, plaintext: plaintext.count, ext: recordBytes) <= maxTokenChars {
            if initial, st.pqSeed == nil { st.pqSeed = try? XWing.generateSeed() }
            if let seed = st.pqSeed, let pk = try? XWing.publicKey(seed: seed) {
                if initial {
                    ext = extRecord(type: extPQKey, value: pk)
                } else {
                    var v = Data(); appendU32(&v, st.pqEpoch ?? 1); v.append(pk)
                    ext = extRecord(type: extPQRenew, value: v)
                }
                if st.pqAdvFrom == nil { st.pqAdvFrom = st.sendN }
                st.pqAdvCount = (st.pqAdvCount ?? 0) &+ 1
            }
        } else if st.sendN < cap {
            st.pqAdvFrom = nil           // esta mensagem foi sem anúncio: a cadeia não está "toda anunciada"
        }

        // Cadeia de elevação → cabeçalho v2 com o texto cifrado do KEM; senão, v1 como sempre.
        let header = makeHeader(dhPub: st.dhSelfPub, pn: st.prevN, n: st.sendN, ct: st.pqCt)
        let sealed = try AEAD.seal(pad(plaintext, ext: ext), key: SymmetricKey(data: mk), aad: header)
        st.sendCK = nextCK
        st.sendN += 1
        state = st
        return "BLKH01E.\(st.pqCt == nil ? version1 : version2).\(base64urlEncode(header + sealed))"
    }

    // MARK: - Decifrar

    /// Decifra um bloco, avançando o estado. O estado SÓ é comitado se a decifragem der certo — um
    /// bloco forjado/corrompido não dessincroniza a sessão. Lida com fora de ordem (chaves puladas)
    /// e com o passo DH-ratchet quando uma pública de ratchet nova aparece.
    public static func decrypt(_ armored: String, state: inout RatchetState) throws -> Data {
        try decrypt(armored, state: &state, policy: .standard, now: Date(), forcedDH: nil)
    }

    /// `decrypt` para quem publicou uma PRÉ-CHAVE X-Wing junto com a identidade: `prekeySeed` é a
    /// semente dela. Pode (e deve) ser passada em TODA decifragem — só é usada quando um
    /// respondedor recebe a primeira cadeia da conversa e ela vem elevada (o iniciador conhecia a
    /// pré-chave). Fora disso é ignorada, e nunca entra no estado da conversa. `nil` = sem pré-chave.
    /// Uma semente de tamanho errado só é erro (`.malformed`) no momento em que seria usada: nas
    /// demais decifragens ela é irrelevante, e não pode derrubar uma conversa em andamento.
    public static func decrypt(_ armored: String, state: inout RatchetState, prekeySeed: Data?) throws -> Data {
        try decrypt(armored, state: &state, policy: .standard, now: Date(), forcedDH: nil, prekey: prekeySeed)
    }

    /// `decrypt` com relógio e cadência escolhidos. `forcedDH` existe só para a suíte modelar o
    /// adversário que quebra DH: uma cópia roubada do estado que recebe, a cada passo, o par de
    /// ratchet que a vítima gerou — tudo o que um computador quântico entregaria — e mesmo assim
    /// tem de perder a conversa na renovação seguinte.
    static func decrypt(_ armored: String, state: inout RatchetState, policy: RenewalPolicy = .standard,
                        now: Date = Date(), forcedDH: (priv: Data, pub: Data)? = nil,
                        prekey: Data? = nil) throws -> Data {
        let msg = try parse(armored)
        var st = state

        // 1) Já veio uma chave pulada para esta (cadeia, índice)? (mensagem fora de ordem que chegou depois)
        if let idx = st.skipped.firstIndex(where: { $0.dhPub == msg.dhPub && $0.n == msg.n }) {
            guard let opened = open(msg.sealed, mk: st.skipped[idx].mk, aad: msg.header) else {
                throw RatchetError.undecryptable
            }
            st.skipped.remove(at: idx)
            absorb(opened.ext, into: &st)
            state = st
            return opened.plaintext
        }

        // 2) Pública de ratchet nova → pula o resto da cadeia atual e faz a metade de RECEPÇÃO do
        //    passo DH. A metade de envio fica para DEPOIS de abrir a mensagem (ver 5).
        var newChain = false
        if st.dhRemote == nil || msg.dhPub != st.dhRemote! {
            try skipMessageKeys(&st, until: msg.pn)
            try recvStep(&st, newRemote: msg.dhPub, ct: msg.ct, now: now, prekey: prekey)
            newChain = true
        }
        // 3) Pula até o índice desta mensagem na cadeia (guardando as chaves puladas).
        try skipMessageKeys(&st, until: msg.n)
        // 4) Deriva a chave desta mensagem e abre. Comita só no sucesso.
        guard let ckr = st.recvCK else { throw RatchetError.undecryptable }
        let (mk, nextCK) = kdfCK(ckr)
        guard let opened = open(msg.sealed, mk: mk, aad: msg.header) else { throw RatchetError.undecryptable }
        st.recvCK = nextCK
        st.recvN += 1
        // 5) A mensagem é autêntica: só agora lemos a chave que o par anunciou nela e fazemos a
        //    metade de ENVIO do passo DH — assim quem responde já eleva na PRIMEIRA resposta.
        absorb(opened.ext, into: &st)
        if newChain { try sendStep(&st, policy: policy, now: now, forcedDH: forcedDH) }
        state = st
        return opened.plaintext
    }

    /// É um bloco de ratchet (magic `BHR1`)? Usado pelo app para rotear entre ratchet / SecureMessage.
    public static func isRatchetMessage(_ text: String) -> Bool {
        guard let payload = extractPayload(text)?.payload, payload.count >= 5 else { return false }
        return payload.subdata(in: 0..<4) == magic
    }

    // MARK: - Passos internos do ratchet

    /// Pula (deriva e guarda) as chaves de mensagem da cadeia de recepção até `until`, para as
    /// mensagens que ainda não chegaram. Teto anti-DoS: um gap único acima de `maxSkip` é recusado.
    private static func skipMessageKeys(_ st: inout RatchetState, until: UInt32) throws {
        guard until > st.recvN else { return }              // nada a pular (ou já passamos)
        guard until - st.recvN <= UInt32(maxSkip) else { throw RatchetError.skipLimitExceeded }
        guard var ck = st.recvCK else {                     // sem cadeia de recepção ainda
            if until > st.recvN { throw RatchetError.undecryptable }
            return
        }
        let chain = st.dhRemote ?? Data()
        while st.recvN < until {
            let (mk, next) = kdfCK(ck)
            st.skipped.append(SkippedKey(dhPub: chain, n: st.recvN, mk: mk))
            ck = next
            st.recvN += 1
        }
        st.recvCK = ck
        if st.skipped.count > maxSkip { st.skipped.removeFirst(st.skipped.count - maxSkip) }  // FIFO
    }

    /// Passo DH-ratchet, metade de RECEPÇÃO: gira a raiz com a pública nova do outro e deriva a
    /// cadeia de recepção nova. Se a mensagem trouxe texto cifrado do KEM (cabeçalho v2), o segredo
    /// decapsulado entra na raiz junto com o DH — é aqui que a direção do par vira pós-quântica.
    private static func recvStep(_ st: inout RatchetState, newRemote: Data, ct: Data?, now: Date,
                                 prekey: Data? = nil) throws {
        // Primeira cadeia que um RESPONDEDOR recebe (ele ainda não conhece pública de ratchet do
        // par): é o único momento em que o iniciador pode ter encapsulado para a pré-chave.
        let firstChain = st.dhRemote == nil
        // O par abriu cadeia nova em resposta à nossa. Se TODA mensagem dela levou o anúncio (ele
        // começou na 1ª e a cadeia não passou do teto de anúncios) e mesmo assim ele não elevou, ele
        // não sabe (ou não quer) elevar: paramos de anunciar. Um anúncio dele reativa (ver `absorb`).
        // Cadeia mais longa que o teto não permite concluir nada — ele pode ter lido só uma das
        // mensagens sem anúncio — então seguimos anunciando na próxima.
        // A conta é pelo que de fato foi enviado (`pqAdvCount`), não por um teto de política: assim
        // mudar o teto entre versões não leva a concluir errado. Só vale para a elevação INICIAL; a
        // renovação não adivinha o que o par recebeu — reanuncia com intervalo (ver `encrypt`).
        if pqEnabled(st), st.pqRecv != true, ct == nil, st.sendN > 0,
           st.pqAdvFrom == 0, st.pqAdvCount == st.sendN {
            st.pqDormant = true
        }

        st.prevN = st.sendN
        st.sendN = 0
        st.recvN = 0
        st.dhRemote = newRemote
        let dhOut = try dh(st.dhSelfPriv, newRemote)
        if let ct {
            // Só existe semente pendente se anunciamos uma chave que ainda não foi usada; texto
            // cifrado que chega sem isso (chave já gasta, par confuso) simplesmente não abre.
            // Única exceção: a PRÉ-CHAVE, na primeira cadeia do respondedor. Depois disso o par só
            // encapsula para chaves que anunciamos dentro da conversa, então aceitar a pré-chave
            // mais tarde só daria a um contato um oráculo sobre a chave estática.
            if st.pqSeed == nil, firstChain, let p = prekey, p.count != XWing.seedLength { throw RatchetError.malformed }
            guard let seed = st.pqSeed ?? (firstChain ? prekey : nil),
                  let ss = try? XWing.decapsulate(ct, seed: seed) else { throw RatchetError.undecryptable }
            (st.rootKey, st.recvCK) = kdfRKPQ(rk: st.rootKey, dhOut: dhOut, ss: ss)
            noteMix(&st, weEncapsulated: false, now: now)
            st.pqRecv = true
            if firstChain { st.pqFirst = true }      // a 1ª cadeia recebida já veio elevada
            st.pqSeed = nil              // usada uma vez e apagada: forward secrecy também contra quântico
            st.pqDormant = nil           // quem encapsulou sabe elevar
            st.pqProbes = nil
            st.pqProbeTurns = nil
        } else {
            (st.rootKey, st.recvCK) = kdfRK(rk: st.rootKey, dhOut: dhOut)
        }
        st.pqRecvChain = (st.pqSent == true || st.pqRecv == true) ? true : nil
    }

    /// Passo DH-ratchet, metade de ENVIO: gera nosso par de ratchet novo e deriva a cadeia de envio
    /// nova. Se já conhecemos a chave X-Wing do par e ainda não elevamos, encapsulamos para ela e o
    /// segredo entra na raiz; o texto cifrado viaja no cabeçalho v2 de toda mensagem desta cadeia.
    /// É o que dá recuperação pós-comprometimento.
    private static func sendStep(_ st: inout RatchetState, policy: RenewalPolicy, now: Date,
                                 forcedDH: (priv: Data, pub: Data)?) throws {
        guard let remote = st.dhRemote else { throw RatchetError.malformed }
        let (priv, pub) = forcedDH ?? generateDH()
        st.dhSelfPriv = priv
        st.dhSelfPub = pub
        let dhOut = try dh(priv, remote)
        st.pqCt = nil                    // a cadeia de elevação anterior (se era) já foi recebida
        st.pqAdvFrom = nil
        st.pqAdvCount = nil
        st.pqAdvChain = nil
        // Sem contagem ainda = nenhuma mistura feita por ESTE código (estado vindo da 1.9.0): o
        // piso entre misturas não tem o que medir e não se aplica à primeira renovação.
        let noHistory = st.pqTurns == nil
        if st.pqSent == true || st.pqRecv == true { st.pqTurns = (st.pqTurns ?? 0) &+ 1 }
        if st.pqSeed != nil, st.pqRecv == true { st.pqProbeTurns = (st.pqProbeTurns ?? 0) &+ 1 }
        // Encapsula para a chave pendente do par: a inicial (se ainda não elevamos) ou uma de
        // renovação cuja época ainda não usamos — esta, respeitando o piso entre misturas (a chave
        // fica pendente e é usada numa cadeia seguinte).
        let renewing = st.pqSent == true
        if pqEnabled(st), let peerPQ = st.pqPeerPub,
           !renewing || ((st.pqPeerEpoch ?? 0) > (st.pqPeerUsed ?? 0)
                         && (noHistory || (st.pqTurns ?? 0) >= policy.minTurnsBetweenMixes)) {
            let epoch = st.pqSent == true ? (st.pqPeerEpoch ?? 0) : 0
            st.pqPeerPub = nil           // serve uma vez; se a chave for inválida, o par anuncia de novo
            st.pqPeerEpoch = nil
            if let enc = try? encapsulate(to: peerPQ) {
                (st.rootKey, st.sendCK) = kdfRKPQ(rk: st.rootKey, dhOut: dhOut, ss: enc.sharedSecret)
                st.pqCt = enc.ciphertext
                noteMix(&st, weEncapsulated: true, now: now)
                st.pqSent = true
                st.pqPeerUsed = epoch
                return
            }
        }
        (st.rootKey, st.sendCK) = kdfRK(rk: st.rootKey, dhOut: dhOut)
    }

    /// Um segredo do KEM está entrando na raiz: conta e zera o relógio da renovação. Chamado ANTES
    /// de marcar `pqSent`/`pqRecv`, para o contador de um estado vindo da 1.9.0 (que não o tinha)
    /// sair certo das marcas.
    private static func noteMix(_ st: inout RatchetState, weEncapsulated: Bool, now: Date) {
        st.pqMixes = UInt32(postQuantumMixCount(st)) &+ 1
        st.pqTurns = 0
        st.pqLastEncap = weEncapsulated ? true : nil
        st.pqMixedAt = now.timeIntervalSince1970
    }

    /// Lê a área de extensão de uma mensagem JÁ autenticada: a chave X-Wing que o par anunciou,
    /// inicial (0x01) ou de renovação (0x02, com época).
    private static func absorb(_ ext: Data, into st: inout RatchetState) {
        guard pqEnabled(st), !ext.isEmpty else { return }
        for rec in extRecords(ext) {
            if rec.type == extPQKey, rec.value.count == XWing.publicKeyLength {
                st.pqDormant = nil                           // o par sabe elevar: voltamos a anunciar
                if st.pqSent != true { st.pqPeerPub = rec.value; st.pqPeerEpoch = nil }
            } else if rec.type == extPQRenew, rec.value.count == 4 + XWing.publicKeyLength {
                let epoch = readU32(rec.value.subdata(in: 0..<4))
                // Só depois da elevação inicial, e só época que ainda não usamos: anúncio atrasado
                // de uma chave já gasta aponta para uma semente que o par já apagou.
                guard st.pqSent == true, epoch > (st.pqPeerUsed ?? 0), epoch >= (st.pqPeerEpoch ?? 0) else { continue }
                st.pqPeerPub = rec.value.subdata(in: 4..<rec.value.count)
                st.pqPeerEpoch = epoch
            }
        }
    }

    private static func encapsulate(to pk: Data) throws -> (sharedSecret: Data, ciphertext: Data) {
        do { return try XWing.encapsulate(to: pk) } catch { throw RatchetError.malformed }
    }

    // MARK: - KDFs (sobre HKDF/HMAC-SHA256)

    /// KDF da raiz: (novaRK, chainKey) = HKDF(salt = RK, ikm = saída-DH). 64 bytes → 32 + 32.
    private static func kdfRK(rk: Data, dhOut: Data) -> (rk: Data, ck: Data) {
        let out = hkdf(ikm: dhOut, salt: rk, info: rkInfo, outputByteCount: 64)
        return (out.subdata(in: 0..<32), out.subdata(in: 32..<64))
    }

    /// KDF da raiz ELEVADO: igual ao clássico, com o segredo do KEM concatenado ao DH e rótulo
    /// próprio. Rótulo diferente = tirar o `ct` do cabeçalho nunca cai na derivação clássica.
    /// O X-Wing já amarra texto cifrado e chave pública dentro do `ss`; o cabeçalho (com o `ct`)
    /// ainda é AAD de cada mensagem.
    private static func kdfRKPQ(rk: Data, dhOut: Data, ss: Data) -> (rk: Data, ck: Data) {
        let out = hkdf(ikm: dhOut + ss, salt: rk, info: rkInfoPQ, outputByteCount: 64)
        return (out.subdata(in: 0..<32), out.subdata(in: 32..<64))
    }

    /// KDF da cadeia: chave-de-mensagem = HMAC(CK, 0x01); próxima CK = HMAC(CK, 0x02).
    private static func kdfCK(_ ck: Data) -> (mk: Data, next: Data) {
        let key = SymmetricKey(data: ck)
        let mk = Data(HMAC<SHA256>.authenticationCode(for: Data([0x01]), using: key))
        let next = Data(HMAC<SHA256>.authenticationCode(for: Data([0x02]), using: key))
        return (mk, next)
    }

    private static func hkdf(ikm: Data, salt: Data, info: Data, outputByteCount: Int) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: info,
                               outputByteCount: outputByteCount).withUnsafeBytes { Data($0) }
    }

    private static func dh(_ sk: Data, _ pk: Data) throws -> Data {
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: sk)
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: pk)
        return try priv.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
    }

    private static func generateDH() -> (priv: Data, pub: Data) {
        let sk = Curve25519.KeyAgreement.PrivateKey()
        return (sk.rawRepresentation, sk.publicKey.rawRepresentation)
    }

    // MARK: - Wire (header/parse/armor) e AEAD

    private static func makeHeader(dhPub: Data, pn: UInt32, n: UInt32, ct: Data? = nil) -> Data {
        var h = Data(capacity: ct == nil ? headerLen : headerLenV2)
        h.append(magic); h.append(ct == nil ? version1 : version2); h.append(dhPub)
        appendU32(&h, pn); appendU32(&h, n)
        if let ct { h.append(ct) }
        return h
    }

    private struct ParsedMsg {
        let dhPub: Data; let pn: UInt32; let n: UInt32
        let ct: Data?                   // texto cifrado do KEM (só no v2)
        let header: Data; let sealed: Data
    }

    /// Tamanho em caracteres do bloco armado, calculado ANTES de cifrar.
    private static func armoredChars(headerBytes: Int, plaintext: Int, ext: Int) -> Int {
        let payload = headerBytes + sealedMin + roundUp(4 + plaintext) + roundUp(ext)
        return "BLKH01E.1.".utf8.count + (payload * 4 + 2) / 3
    }

    private static func parse(_ armored: String) throws -> ParsedMsg {
        guard let (label, payload) = extractPayload(armored) else { throw RatchetError.malformed }
        guard payload.count >= headerLen + sealedMin else { throw RatchetError.malformed }
        guard payload.subdata(in: 0..<4) == magic else { throw RatchetError.malformed }
        let hLen: Int
        switch payload[4] {
        case version1: hLen = headerLen
        case version2: hLen = headerLenV2
        default: throw RatchetError.unsupportedVersion
        }
        guard payload.count >= hLen + sealedMin else { throw RatchetError.malformed }
        // O número em claro no rótulo tem de dizer o mesmo que o byte de versão autenticado. Só o
        // v2 é conferido: o v1 sempre foi lido sem olhar o rótulo, e continua.
        if payload[4] == version2, label != "2" { throw RatchetError.malformed }
        let dhPub = payload.subdata(in: 5..<37)
        let pn = readU32(payload.subdata(in: 37..<41))
        let n = readU32(payload.subdata(in: 41..<45))
        let ct = hLen == headerLenV2 ? payload.subdata(in: headerLen..<headerLenV2) : nil
        let header = payload.subdata(in: 0..<hLen)
        let sealed = payload.subdata(in: hLen..<payload.count)
        return ParsedMsg(dhPub: dhPub, pn: pn, n: n, ct: ct, header: header, sealed: sealed)
    }

    private static func open(_ sealed: Data, mk: Data, aad: Data) -> (plaintext: Data, ext: Data)? {
        guard let padded = AEAD.open(sealed, key: SymmetricKey(data: mk), aad: aad) else { return nil }
        return unpad(padded)
    }

    private static func extractPayload(_ text: String) -> (label: String, payload: Data)? {
        guard let token = SecureMessage.extractToken(from: text, maxArmoredBytes: maxReadArmoredBytes,
                                                     maxTokenBytes: maxReadTokenChars) else { return nil }
        let parts = token.split(separator: ".")
        guard parts.count == 3, let payload = base64urlDecode(String(parts[2])) else { return nil }
        return (String(parts[1]), payload)
    }

    // MARK: - Padding anti-metadado (idêntico ao SecureMessage: dentro do AEAD)

    private static func pad(_ plaintext: Data, ext: Data = Data()) -> Data {
        var body = Data(capacity: 4 + plaintext.count + ext.count)
        appendU32(&body, UInt32(truncatingIfNeeded: plaintext.count))
        body.append(plaintext)
        // O balde do CLARO é calculado como sempre; a extensão soma um múltiplo FIXO de 256 por cima.
        // Assim anunciar a chave desloca o tamanho por uma constante e não muda quais comprimentos
        // de mensagem são indistinguíveis entre si.
        let target = roundUp(body.count) + roundUp(ext.count)
        body.append(ext)                // área de extensão: depois do claro, antes dos zeros
        if body.count < target { body.append(Data(count: target - body.count)) }
        return body
    }
    private static func roundUp(_ n: Int) -> Int { ((n + padBlock - 1) / padBlock) * padBlock }

    /// Devolve o claro e o que veio DEPOIS dele (área de extensão + zeros).
    private static func unpad(_ padded: Data) -> (plaintext: Data, ext: Data)? {
        guard padded.count >= 4 else { return nil }
        let len = Int(readU32(padded.subdata(in: 0..<4)))
        guard len >= 0, 4 + len <= padded.count else { return nil }
        return (padded.subdata(in: 4..<(4 + len)), padded.subdata(in: (4 + len)..<padded.count))
    }

    // MARK: - Área de extensão (TLV dentro do AEAD)

    static func extRecord(type: UInt8, value: Data) -> Data {      // interno (não privado): a suíte exercita o parser direto
        var r = Data([extMarker, type, UInt8(value.count >> 8), UInt8(value.count & 0xff)])
        r.append(value)
        return r
    }

    /// Lê os registros em sequência e para no primeiro byte que não abre registro (os zeros do
    /// padding) ou no primeiro registro truncado. Nunca lança: extensão ruim é extensão ausente.
    static func extRecords(_ ext: Data) -> [(type: UInt8, value: Data)] {
        let b = [UInt8](ext)
        var out: [(type: UInt8, value: Data)] = []
        var i = 0
        while b.count - i >= 4, b[i] == extMarker {
            let len = Int(b[i + 2]) << 8 | Int(b[i + 3])
            guard b.count - (i + 4) >= len else { break }
            out.append((b[i + 1], Data(b[(i + 4)..<(i + 4 + len)])))
            i += 4 + len
        }
        return out
    }

    // MARK: - Helpers de bytes

    private static func lexLess(_ a: Data, _ b: Data) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return a.count < b.count
    }
    private static func appendU32(_ d: inout Data, _ v: UInt32) {
        var be = v.bigEndian
        withUnsafeBytes(of: &be) { d.append(contentsOf: $0) }
    }
    private static func readU32(_ d: Data) -> UInt32 {
        d.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.bigEndian
    }
    private static func base64urlEncode(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    private static func base64urlDecode(_ s: String) -> Data? {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)
    }
}
