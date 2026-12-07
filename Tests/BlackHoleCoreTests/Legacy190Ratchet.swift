// CÓPIA CONGELADA do ratchet do núcleo 1.9.0 — `git show 1.9.0:Sources/BlackHoleCore/RatchetSession.swift`,
// com CINCO tipos renomeados (prefixo `Legacy190`) e mais nada. Não é código de produção e NÃO deve
// ser "atualizado". A 1.9.0 faz a elevação pós-quântica inicial, mas não a renovação: é o par que
// ignora o registro 0x02 e recusaria um segundo texto cifrado. A suíte conversa com ela para provar
// que a renovação nunca manda a ela o que ela não entende.
// Regerar:  git show 1.9.0:Sources/BlackHoleCore/RatchetSession.swift | sed -E 's/\\b(RatchetError|RatchetState|SkippedKey|DoubleRatchet|PostQuantumStatus)\\b/Legacy190\\1/g'
import Foundation
import CryptoKit
@testable import BlackHoleCore

public enum Legacy190RatchetError: Error, Equatable {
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
public struct Legacy190RatchetState: Codable, Equatable {
    var rootKey: Data           // RK — chave-raiz da cadeia
    var dhSelfPriv: Data        // DHs — nosso par de ratchet atual
    var dhSelfPub: Data
    var dhRemote: Data?         // DHr — pública de ratchet do outro (nil no responder até o 1º recv)
    var sendCK: Data?           // CKs — chain key de envio (nil no responder até o 1º recv)
    var recvCK: Data?           // CKr — chain key de recepção
    var sendN: UInt32           // Ns — nº de mensagens já enviadas na cadeia atual
    var recvN: UInt32           // Nr — nº de mensagens já recebidas na cadeia atual
    var prevN: UInt32           // PN — nº de mensagens da cadeia de envio ANTERIOR
    var skipped: [Legacy190SkippedKey]   // chaves de mensagens puladas (fora de ordem), com teto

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
}

/// Onde a conversa está em relação a "colher agora, decifrar depois".
public enum Legacy190PostQuantumStatus: Equatable, Sendable {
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
public struct Legacy190SkippedKey: Codable, Equatable {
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
///   tipo 0x01 = pública X-Wing desta conversa (1216 bytes)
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
/// enviado a quem anunciou chave (logo, a quem sabe ler v2). Uma elevação por direção; depois da
/// primeira, toda cadeia seguinte — nas duas direções — herda o segredo pela raiz.
/// ===========================================================================
public enum Legacy190DoubleRatchet {
    private static let magic = Data("BHR1".utf8)
    private static let version1: UInt8 = 1
    private static let version2: UInt8 = 2                  // cabeçalho com texto cifrado do KEM
    private static let headerLen = 4 + 1 + 32 + 4 + 4       // 45
    private static let headerLenV2 = headerLen + XWing.ciphertextLength   // 1165
    private static let extMarker: UInt8 = 0xB1              // abre um registro da área de extensão
    private static let extPQKey: UInt8 = 0x01               // tipo: pública X-Wing da conversa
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
    /// primeiras trocas, sem etapa nova para o usuário (ver `postQuantumStatus`). `false` mantém a
    /// sessão clássica pura.
    ///
    /// Pareamento presencial (opcional): se os dois lados já trocaram as públicas X-Wing por um canal
    /// próprio, passe `pqSeed` (a SUA semente, a que gerou a pública entregue ao par) e
    /// `peerPQPublicKey` (a dele). Aí a 1ª mensagem do iniciador já nasce elevada. ATENÇÃO: quem
    /// entregou uma pública TEM de inicializar com a semente correspondente, senão não consegue ler
    /// a 1ª mensagem.
    public static func initialize(identityPrivateKey: Data, identityPublicKey: Data,
                                  peerIdentityPublicKey: Data, postQuantum: Bool = true,
                                  pqSeed: Data? = nil, peerPQPublicKey: Data? = nil) throws -> Legacy190RatchetState {
        guard identityPrivateKey.count == 32, identityPublicKey.count == 32,
              peerIdentityPublicKey.count == 32 else { throw Legacy190RatchetError.malformed }
        guard identityPublicKey != peerIdentityPublicKey else { throw Legacy190RatchetError.malformed }
        if let s = pqSeed, s.count != XWing.seedLength { throw Legacy190RatchetError.malformed }
        if let k = peerPQPublicKey, k.count != XWing.publicKeyLength { throw Legacy190RatchetError.malformed }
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
            var st = Legacy190RatchetState(rootKey: sk, dhSelfPriv: priv, dhSelfPub: pub,
                                  dhRemote: peerIdentityPublicKey, sendCK: nil, recvCK: nil,
                                  sendN: 0, recvN: 0, prevN: 0, skipped: [])
            if pqOn, let peerPQ = peerPQPublicKey {
                // Chave do par já conhecida (pareamento): a PRIMEIRA cadeia já é de elevação.
                let enc = try encapsulate(to: peerPQ)
                (st.rootKey, st.sendCK) = kdfRKPQ(rk: sk, dhOut: dhOut, ss: enc.sharedSecret)
                st.pqCt = enc.ciphertext
                st.pqSent = true
            } else {
                (st.rootKey, st.sendCK) = kdfRK(rk: sk, dhOut: dhOut)
            }
            if !postQuantum { st.pqOff = true }
            st.pqSeed = pqSeed       // guardada MESMO com o PQ desligado: o par pode elevar para ela
            if paired { st.pqDormant = true }
            return st
        } else {
            // "Bob": DHs = a própria identidade, RK = SK, sem cadeias ainda (surgem no 1º recv).
            var st = Legacy190RatchetState(rootKey: sk, dhSelfPriv: identityPrivateKey, dhSelfPub: identityPublicKey,
                                  dhRemote: nil, sendCK: nil, recvCK: nil,
                                  sendN: 0, recvN: 0, prevN: 0, skipped: [])
            if !postQuantum { st.pqOff = true }
            st.pqSeed = pqSeed       // idem: quem entregou uma pública tem de conseguir decapsular
            st.pqPeerPub = peerPQPublicKey   // guardada mesmo desligado: religar o PQ volta a poder elevar
            if paired { st.pqDormant = true }
            return st
        }
    }

    // MARK: - Pós-quântico: estado e controle

    /// Em que pé a conversa está contra "colher agora, decifrar depois". É o que a interface mostra.
    public static func postQuantumStatus(_ state: Legacy190RatchetState) -> Legacy190PostQuantumStatus {
        guard state.pqSent == true || state.pqRecv == true else { return .classical }
        return state.pqRecvChain == true ? .established : .outbound
    }

    /// Liga/desliga o caminho pós-quântico desta sessão. Desligar NÃO desfaz uma elevação já feita
    /// (o segredo já está na raiz, e a cadeia de elevação em curso segue em v2): só impede anunciar
    /// chave e iniciar elevação nova. Religar volta a anunciar.
    public static func setPostQuantum(_ enabled: Bool, state: inout Legacy190RatchetState) {
        state.pqOff = enabled ? nil : true
        state.pqAdvFrom = nil            // o anúncio desta cadeia deixou de ser contínuo
        if enabled { state.pqDormant = nil }
    }

    private static func pqEnabled(_ st: Legacy190RatchetState) -> Bool { st.pqOff != true && XWing.isAvailable }

    // MARK: - Encriptar

    /// Cifra a próxima mensagem, avançando a cadeia de envio (forward secrecy). Devolve o bloco
    /// `BLKH01E.…`. Lança `.notReady` se você é o responder e ainda não recebeu a 1ª mensagem, e
    /// `.tooLarge` (SEM gastar a cadeia) se o bloco passaria do teto que os leitores aceitam.
    public static func encrypt(_ plaintext: Data, state: inout Legacy190RatchetState) throws -> String {
        try encrypt(plaintext, state: &state, maxTokenChars: maxTokenChars)
    }

    /// `encrypt` com o teto do bloco escolhido por quem chama. Interno: a API pública envia sempre
    /// dentro do teto que todo leitor aceita. É por aqui que a suíte prova que o leitor novo abre
    /// blocos maiores — e por onde um dia o envio maior entra, para pares já atualizados.
    static func encrypt(_ plaintext: Data, state: inout Legacy190RatchetState, maxTokenChars: Int) throws -> String {
        var st = state
        guard let cks = st.sendCK else { throw Legacy190RatchetError.notReady }
        let (mk, nextCK) = kdfCK(cks)
        let headerBytes = st.pqCt == nil ? headerLen : headerLenV2
        guard armoredChars(headerBytes: headerBytes, plaintext: plaintext.count, ext: 0) <= maxTokenChars else {
            throw Legacy190RatchetError.tooLarge
        }

        // Anúncio: enquanto o par não tiver elevado na direção dele, nossa pública X-Wing vai na
        // área de extensão (dentro do AEAD) das PRIMEIRAS mensagens de cada cadeia de envio. A
        // semente nasce aqui, sob demanda, e é desta conversa. Mensagem que só cabe sem o anúncio
        // vai sem ele: o anúncio nunca custa uma entrega.
        var ext = Data()
        if pqEnabled(st), st.pqRecv != true, st.pqDormant != true, st.sendN < advertPerChain,
           armoredChars(headerBytes: headerBytes, plaintext: plaintext.count,
                        ext: 4 + XWing.publicKeyLength) <= maxTokenChars {
            if st.pqSeed == nil { st.pqSeed = try? XWing.generateSeed() }
            if let seed = st.pqSeed, let pk = try? XWing.publicKey(seed: seed) {
                ext = extRecord(type: extPQKey, value: pk)
                if st.pqAdvFrom == nil { st.pqAdvFrom = st.sendN }
            }
        } else if st.sendN < advertPerChain {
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
    public static func decrypt(_ armored: String, state: inout Legacy190RatchetState) throws -> Data {
        let msg = try parse(armored)
        var st = state

        // 1) Já veio uma chave pulada para esta (cadeia, índice)? (mensagem fora de ordem que chegou depois)
        if let idx = st.skipped.firstIndex(where: { $0.dhPub == msg.dhPub && $0.n == msg.n }) {
            guard let opened = open(msg.sealed, mk: st.skipped[idx].mk, aad: msg.header) else {
                throw Legacy190RatchetError.undecryptable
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
            try recvStep(&st, newRemote: msg.dhPub, ct: msg.ct)
            newChain = true
        }
        // 3) Pula até o índice desta mensagem na cadeia (guardando as chaves puladas).
        try skipMessageKeys(&st, until: msg.n)
        // 4) Deriva a chave desta mensagem e abre. Comita só no sucesso.
        guard let ckr = st.recvCK else { throw Legacy190RatchetError.undecryptable }
        let (mk, nextCK) = kdfCK(ckr)
        guard let opened = open(msg.sealed, mk: mk, aad: msg.header) else { throw Legacy190RatchetError.undecryptable }
        st.recvCK = nextCK
        st.recvN += 1
        // 5) A mensagem é autêntica: só agora lemos a chave que o par anunciou nela e fazemos a
        //    metade de ENVIO do passo DH — assim quem responde já eleva na PRIMEIRA resposta.
        absorb(opened.ext, into: &st)
        if newChain { try sendStep(&st) }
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
    private static func skipMessageKeys(_ st: inout Legacy190RatchetState, until: UInt32) throws {
        guard until > st.recvN else { return }              // nada a pular (ou já passamos)
        guard until - st.recvN <= UInt32(maxSkip) else { throw Legacy190RatchetError.skipLimitExceeded }
        guard var ck = st.recvCK else {                     // sem cadeia de recepção ainda
            if until > st.recvN { throw Legacy190RatchetError.undecryptable }
            return
        }
        let chain = st.dhRemote ?? Data()
        while st.recvN < until {
            let (mk, next) = kdfCK(ck)
            st.skipped.append(Legacy190SkippedKey(dhPub: chain, n: st.recvN, mk: mk))
            ck = next
            st.recvN += 1
        }
        st.recvCK = ck
        if st.skipped.count > maxSkip { st.skipped.removeFirst(st.skipped.count - maxSkip) }  // FIFO
    }

    /// Passo DH-ratchet, metade de RECEPÇÃO: gira a raiz com a pública nova do outro e deriva a
    /// cadeia de recepção nova. Se a mensagem trouxe texto cifrado do KEM (cabeçalho v2), o segredo
    /// decapsulado entra na raiz junto com o DH — é aqui que a direção do par vira pós-quântica.
    private static func recvStep(_ st: inout Legacy190RatchetState, newRemote: Data, ct: Data?) throws {
        // O par abriu cadeia nova em resposta à nossa. Se TODA mensagem dela levou o anúncio (ele
        // começou na 1ª e a cadeia não passou do teto de anúncios) e mesmo assim ele não elevou, ele
        // não sabe (ou não quer) elevar: paramos de anunciar. Um anúncio dele reativa (ver `absorb`).
        // Cadeia mais longa que o teto não permite concluir nada — ele pode ter lido só uma das
        // mensagens sem anúncio — então seguimos anunciando na próxima.
        if pqEnabled(st), st.pqRecv != true, ct == nil, st.pqAdvFrom == 0, st.sendN <= advertPerChain {
            st.pqDormant = true
        }

        st.prevN = st.sendN
        st.sendN = 0
        st.recvN = 0
        st.dhRemote = newRemote
        let dhOut = try dh(st.dhSelfPriv, newRemote)
        if let ct {
            guard st.pqRecv != true, let seed = st.pqSeed,
                  let ss = try? XWing.decapsulate(ct, seed: seed) else { throw Legacy190RatchetError.undecryptable }
            (st.rootKey, st.recvCK) = kdfRKPQ(rk: st.rootKey, dhOut: dhOut, ss: ss)
            st.pqRecv = true
            st.pqSeed = nil              // usada uma vez e apagada: forward secrecy também contra quântico
        } else {
            (st.rootKey, st.recvCK) = kdfRK(rk: st.rootKey, dhOut: dhOut)
        }
        st.pqRecvChain = (st.pqSent == true || st.pqRecv == true) ? true : nil
    }

    /// Passo DH-ratchet, metade de ENVIO: gera nosso par de ratchet novo e deriva a cadeia de envio
    /// nova. Se já conhecemos a chave X-Wing do par e ainda não elevamos, encapsulamos para ela e o
    /// segredo entra na raiz; o texto cifrado viaja no cabeçalho v2 de toda mensagem desta cadeia.
    /// É o que dá recuperação pós-comprometimento.
    private static func sendStep(_ st: inout Legacy190RatchetState) throws {
        guard let remote = st.dhRemote else { throw Legacy190RatchetError.malformed }
        let (priv, pub) = generateDH()
        st.dhSelfPriv = priv
        st.dhSelfPub = pub
        let dhOut = try dh(priv, remote)
        st.pqCt = nil                    // a cadeia de elevação anterior (se era) já foi recebida
        st.pqAdvFrom = nil
        if pqEnabled(st), st.pqSent != true, let peerPQ = st.pqPeerPub {
            st.pqPeerPub = nil           // serve uma vez; se a chave for inválida, o par anuncia de novo
            if let enc = try? encapsulate(to: peerPQ) {
                (st.rootKey, st.sendCK) = kdfRKPQ(rk: st.rootKey, dhOut: dhOut, ss: enc.sharedSecret)
                st.pqCt = enc.ciphertext
                st.pqSent = true
                return
            }
        }
        (st.rootKey, st.sendCK) = kdfRK(rk: st.rootKey, dhOut: dhOut)
    }

    /// Lê a área de extensão de uma mensagem JÁ autenticada. Hoje: a pública X-Wing do par.
    private static func absorb(_ ext: Data, into st: inout Legacy190RatchetState) {
        guard pqEnabled(st), !ext.isEmpty else { return }
        for rec in extRecords(ext) where rec.type == extPQKey && rec.value.count == XWing.publicKeyLength {
            st.pqDormant = nil                               // o par sabe elevar: voltamos a anunciar
            if st.pqSent != true { st.pqPeerPub = rec.value }
        }
    }

    private static func encapsulate(to pk: Data) throws -> (sharedSecret: Data, ciphertext: Data) {
        do { return try XWing.encapsulate(to: pk) } catch { throw Legacy190RatchetError.malformed }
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
        guard let (label, payload) = extractPayload(armored) else { throw Legacy190RatchetError.malformed }
        guard payload.count >= headerLen + sealedMin else { throw Legacy190RatchetError.malformed }
        guard payload.subdata(in: 0..<4) == magic else { throw Legacy190RatchetError.malformed }
        let hLen: Int
        switch payload[4] {
        case version1: hLen = headerLen
        case version2: hLen = headerLenV2
        default: throw Legacy190RatchetError.unsupportedVersion
        }
        guard payload.count >= hLen + sealedMin else { throw Legacy190RatchetError.malformed }
        // O número em claro no rótulo tem de dizer o mesmo que o byte de versão autenticado. Só o
        // v2 é conferido: o v1 sempre foi lido sem olhar o rótulo, e continua.
        if payload[4] == version2, label != "2" { throw Legacy190RatchetError.malformed }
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

    private static func extRecord(type: UInt8, value: Data) -> Data {
        var r = Data([extMarker, type, UInt8(value.count >> 8), UInt8(value.count & 0xff)])
        r.append(value)
        return r
    }

    /// Lê os registros em sequência e para no primeiro byte que não abre registro (os zeros do
    /// padding) ou no primeiro registro truncado. Nunca lança: extensão ruim é extensão ausente.
    private static func extRecords(_ ext: Data) -> [(type: UInt8, value: Data)] {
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
