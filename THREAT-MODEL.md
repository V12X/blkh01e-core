# Modelo de Ameaça — BlackHoleCore

*(English speakers: this is the threat model for BLKH01E's crypto core. Reports and questions in
English are welcome — see [SECURITY.md](SECURITY.md).)*

Este documento diz **o que o sistema protege, contra quem, e — com a mesma clareza — o que ele NÃO
protege**. Abrir o código sem isto convida mal-entendido nos dois sentidos: superestimar e
subestimar a proteção.

Princípio de projeto: **Kerckhoffs** — tudo aqui continua seguro com o adversário conhecendo o
código, os formatos e os algoritmos. A única coisa secreta são as chaves.

---

## 1. Arquitetura em uma tela

- **Sem servidor, sem conta.** Não existe backend do desenvolvedor. Todo dado vive no aparelho,
  cifrado. Não há o que intimar, vazar ou hackear do nosso lado.
- **Cofre local:** código numérico (mín. 8 dígitos, + palavra-chave opcional) → **Argon2id**
  (libsodium, custo *moderate* uniforme) → chave-mestra (MK) → **ChaCha20-Poly1305** em tudo.
  Chave por arquivo (FEK) embrulhada sob a MK; **apagar = destruir a chave**.
- **Fator do aparelho, em duas camadas:** a chave-mestra embrulhada pelo código é embrulhada de
  novo por uma chave que não sai do aparelho (no app: P-256 no Secure Enclave). É o que impede
  uma cópia do disco de ser atacada fora dele só com tentativas de código. Desde a 1.13.0 esse
  embrulho é coberto por uma segunda camada, **ML-KEM-768** (`DeviceHybridWrap`, formato v1
  congelado; no app a chave privada também nasce e fica no Secure Enclave). Para abrir é preciso
  desfazer as duas: se um computador quântico derrubar a P-256, a ML-KEM segura; se a ML-KEM
  tiver uma falha, a P-256 segura. A camada cobre os bytes que já estão no disco, sem pedir o
  código, e todos os slots de uma vez.
- **Cofre falso (deniability):** um segundo código abre um cofre à parte. Os *slots* do envelope
  são indistinguíveis, e **todo** caminho de abertura (real, falso, senha errada, envelope
  malformado) paga o **mesmo custo de KDF** — sem oráculo de timing. A negação é criptográfica,
  não obscuridade.
- **Mensagens** (formato de fio congelado `BLKH01E.…`):
  - **modo 1 (senha):** Argon2id → ChaCha20-Poly1305. Simétrico puro — já resistente a quântico.
  - **modo 2 (X25519):** ECDH + HKDF-SHA256 → ChaCha20-Poly1305; autentica o remetente sem
    expor a pública dele no bloco.
  - **conversas (Double Ratchet):** X25519 + HKDF/HMAC-SHA256 + ChaCha20-Poly1305, à la Signal,
    **sem servidor** — bootstrap nas identidades trocadas por QR presencial.
  - **elevação pós-quântica das conversas (fio v2):** cada lado gera, por conversa, um par
    **X-Wing** (X25519 + ML-KEM-768, implementação nativa do CryptoKit) e anuncia a pública
    **dentro** do AEAD das primeiras mensagens. Quem recebe encapsula; o segredo entra na raiz do
    ratchet junto com o DH (`HKDF(DH ‖ ss)`), e a semente é apagada depois de usada. Híbrido: se
    o ML-KEM cair, o X25519 ainda segura. Sem etapa nova para o usuário e sem servidor.
  - **renovação pós-quântica (1.10.0):** a troca acima se REPETE ao longo da conversa. De tempos
    em tempos um lado gera um par X-Wing novo e o anuncia (registro com número de época); o par
    encapsula na cadeia seguinte e o segredo novo entra na raiz. Cadência padrão: uma mistura a
    cada ~10 idas e voltas ou ~12 h de conversa viva, alternando a direção. É o que dá
    recuperação pós-comprometimento também contra quem quebra DH.
  - **pré-chave do pareamento (1.11.0):** cada cofre pode ter uma chave X-Wing **estática**, cuja
    pública viaja junto com a identidade (QR, link). O iniciador que a conhece encapsula para ela
    ao criar a conversa: a **primeira mensagem já nasce elevada** (cabeçalho v2) e toda a primeira
    leva carrega o anúncio de uma chave **efêmera** — a resposta encapsula para a efêmera, seja
    qual for a mensagem que o respondedor abrir primeiro. O respondedor
    entrega a semente da pré-chave na decifragem (`decrypt(_:state:prekeySeed:)`); ela só é usada
    na primeira cadeia que ele recebe e nunca entra no estado da conversa. Mesmo fio v2, mesmo
    registro 0x01: não há formato novo.
  - **Padding anti-metadado** em todos: o tamanho só revela o balde de 256 bytes.
- **Transporte-agnóstico:** o bloco cifrado viaja por qualquer canal (WhatsApp, AirDrop, relays
  públicos Nostr, rede local). O canal é considerado **hostil por padrão**.
- **Backup:** cifrado localmente pela frase de backup (12 palavras) antes de tocar o iCloud do
  usuário; a Apple recebe só ciphertext. Dois formatos: o **arquivo único** `.blkh01e`
  (`VaultArchive`, exportação manual) e o **conjunto em fatias** (`VaultBackupSet`, backup
  automático): um manifesto pequeno mais fatias de tamanho fixo, em que cada atualização grava só
  as fatias novas e a última. O manifesto só é regravado quando a cópia fecha; o progresso de uma
  cópia em andamento vai num arquivo à parte, que não leva a chave embrulhada nem o índice.
  Nenhum dos dois formatos tem teto de tamanho.

## 2. Ativos protegidos

1. Conteúdo do cofre (arquivos, notas, senhas, seeds de carteira).
2. Conteúdo das mensagens e a **relação remetente↔destinatário** dentro do bloco.
3. A **existência do cofre real** perante quem obteve o código do cofre falso.
4. Chaves de identidade e estados de sessão do ratchet (vivem sob a MK, como qualquer conteúdo).

## 3. Adversários considerados (em escopo)

| Adversário | Resposta do design |
|---|---|
| **Ladrão/perito com o aparelho, sem o código** | Argon2id (custo moderate) + palavra-chave opcional; backoff progressivo; opção de destruir após N erros; dados = ciphertext ChaCha20-Poly1305 |
| **Coação com entrega de código** | Cofre falso: slots indistinguíveis, custo uniforme, nada no disco ou no timing denuncia o cofre real |
| **Provedor de nuvem / intimação legal** | Não há servidor nosso; backup no iCloud é ciphertext sob a frase do usuário; a Apple não tem a chave |
| **Adversário de rede no transporte das mensagens** | AEAD fim-a-fim; AAD autentica header (anti-downgrade/adulteração); padding esconde comprimento; modo 2 não expõe a pública do remetente no bloco |
| **Remetente de blocos maliciosos (entrada hostil)** | Parsers fail-closed (fuzz exaustivo na suíte); tetos anti-DoS (tamanho, custo de KDF do header, gap de ratchet ≤ 100) |
| **Comprometimento PASSIVO do estado do ratchet** | Forward secrecy (o estado atual não reabre o passado) e **healing** após um round-trip completo — janela documentada na suíte (`RatchetPropertyTests`) |

## 4. Fora do escopo (com a mesma honestidade)

- **Aparelho comprometido.** Malware com root/jailbreak, teclado malicioso ou iOS adulterado leem
  o que o usuário lê. Com o cofre ABERTO, chaves e claros estão na RAM. Nenhum app resolve isso.
- **A outra ponta.** Print, câmera apontada pra tela, ou o telefone do contato desbloqueado nas
  mãos erradas. Cifra protege o trânsito e o repouso, não o destino.
- **Troca de QR não verificada (MITM presencial).** Se você escaneia o QR de um impostor, cifra
  para o impostor. O app oferece o **número de segurança** para conferir fora de banda — a
  verificação é o que fecha esse buraco, e é responsabilidade do usuário.
- **Camada pós-quântica do aparelho: o que cobre e o que não cobre.** O alvo é a cópia do disco
  guardada hoje para ser atacada no futuro: sem a camada, quem um dia quebrar a P-256 tira o
  fator do aparelho do caminho e fica só com o código numérico pela frente. Fronteiras:
  - **Não é autenticação pós-quântica.** Quem tem o aparelho DESBLOQUEADO e roda código como o
    app pede ao Secure Enclave para desfazer as duas camadas hoje, sem quebrar nada. A camada
    não muda isso, e a clássica também nunca mudou: é o item "aparelho comprometido" acima.
  - **Cópias anteriores à cobertura.** O mesmo conteúdo já esteve no disco só com a P-256.
    Imagens e backups do aparelho tirados antes, e restos do arquivo substituído na memória
    flash, não ganham a camada. Trocar o código não gira a chave-mestra; só um cofre novo
    (chave-mestra nova) deixa essas cópias sem valor.
  - **A chave pode se perder.** A chave ML-KEM do Enclave é guardada como um blob opaco (que só
    aquele Enclave reabre) num item do Keychain. Se o item sumir, o cofre não abre mais naquele
    aparelho e a saída é o backup. O app nunca cria outra chave por cima de um cofre coberto, e
    esse estado responde "dispositivo indisponível", que não conta como código errado.
  - **Quem escreve no Keychain do app.** Trocar aquele item desvia os embrulhos futuros para
    outra chave, tira o cofre do ar ou, com outra chave válida no lugar, faz o código certo
    responder como errado. O app guarda, lê e apaga o item só no seu grupo privado do Keychain
    (a extensão de AutoFill não o alcança), então isso exige executar código como o app: fora
    do escopo, como todo aparelho comprometido.
  - **Hardware sem ML-KEM no Enclave** segue no embrulho clássico de sempre.
  - **Identidade.** As chaves de identidade das conversas (X25519 de longo prazo) continuam
    clássicas: a elevação protege o conteúdo das conversas, não a autenticação de quem fala.
- **Computador quântico: o que a elevação cobre e o que não cobre.** O alvo é "colher agora,
  decifrar depois" sobre as **conversas**. Fronteiras:
  - **O começo, com e sem pré-chave.** Se o iniciador tem a pré-chave do contato (recebeu a
    chave dele por QR ou link numa versão que a publica), a **primeira mensagem já vai elevada**.
    Sem ela — contato em versão anterior, chave recebida pela lista de um grupo, conversa criada
    antes de a pré-chave existir — o que o iniciador envia **antes da primeira resposta** viaja
    só com X25519, e quem gravou isso poderá lê-lo num futuro quântico; da primeira resposta em
    diante, não.
  - **A pré-chave é de longo prazo.** Ela não é apagada depois de usada (outros contatos ainda
    vão usá-la). Quem gravou o tráfego, quebra DH **e** um dia obtém a semente estática do
    **respondedor** (cofre aberto) lê a primeira leva do iniciador. Da primeira resposta em
    diante a raiz leva um segredo de chave efêmera, apagada depois de usada, e ele perde a
    conversa — fixado em teste, inclusive com a primeira leva longa e lida de trás para a frente
    (o caso em que a revisão independente derrubou a primeira versão desta frase; por isso toda a
    primeira leva passou a anunciar a chave efêmera). **Duas exceções**, em que a resposta não
    encapsula e a conversa segue apoiada na chave estática até a primeira renovação:
    - o respondedor está com o caminho pós-quântico **desligado** (`postQuantum: false` /
      `setPostQuantum(false)`) — o app não oferece esse freio ao usuário;
    - a primeira mensagem que ele abriu **não tinha espaço** para o anúncio (conteúdo a menos de
      1,3 KB do teto de tamanho; o app limita o conteúdo abaixo disso, então não emite uma).
    `postQuantumMixCount` distingue: 1 = só a pré-chave; 2 ou mais = já entrou um segredo de
    chave efêmera. A semente do **iniciador** não abre nada — nem quando ele não tem chave
    pendente e um respondedor hostil mira a pré-chave dele (fixado em teste). É a mesma natureza
    da pré-chave de último recurso do PQXDH. A semente é aleatória e independente da identidade:
    derivá-la da privada X25519 a entregaria justamente a quem quebra X25519.
  - **Pré-chave trocada, errada ou tirada.** A pública da pré-chave é autenticada só pelo canal
    por onde veio (a presença, no QR; nada, no link — como a própria identidade), e o número de
    segurança **não** a cobre. Três casos:
    - *trocada por outra chave válida:* não vaza, mas a conversa **não começa** — o respondedor
      não abre a primeira leva (erro igual ao de qualquer bloco que não é para ele) e o
      iniciador não recebe resposta nem erro. Não há detecção automática; o conserto é receber a
      chave de novo. Para aquelas mensagens o efeito é X25519 puro contra quem fez a troca;
    - *corrompida* (não é uma chave X-Wing): é ignorada, e a conversa nasce clássica;
    - *tirada do link:* a conversa nasce clássica e eleva na primeira resposta, **sem falha
      nenhuma** — é um rebaixamento silencioso do começo ao que já era o comportamento da 1.10.0.
      A interface só afirma "desde a primeira mensagem" quando o estado o registra.
  - **Autenticação continua clássica.** A chave X-Wing é autenticada pelo canal X25519. Um
    adversário com computador quântico **no momento da conversa** poderia se passar pelo
    contato. Não é ataque retroativo; é a mesma escolha do PQXDH (Signal) e do PQ3 (Apple).
  - **A cura pós-quântica vem na renovação, não a cada mensagem.** Estado do ratchet roubado
    **e** capacidade de quebrar DH: o adversário acompanha a conversa **até a próxima renovação
    cuja chave nasça depois do roubo**, e a perde ali. Precisão que importa:
    - a janela é a cadência — em conversa viva, ~10 idas e voltas ou ~12 h; conversa parada não
      renova, a renovação acontece quando alguém volta a escrever;
    - se o estado é roubado com uma chave de renovação **pendente** (anunciada, ainda sem
      resposta), o ladrão leva a semente e atravessa **essa** renovação; só a seguinte o tira
      (fixado em teste). Em conversa lenta, quem escreve primeiro no dia é quem gera a chave, e
      a semente fica pendente até a resposta chegar;
    - conversa que vem da 1.9.0 (que não registrava quando misturou) renova na primeira
      oportunidade depois de os dois lados atualizarem.
    Apple (PQ3) e Signal (SPQR) fazem a mesma escolha de renovar periodicamente; o Signal dilui
    a chave em pedaços por mensagem, nós a mandamos inteira no começo de uma cadeia.
  - **Renovação exige os dois lados na 1.10.0+.** Com um par na 1.9.0 a conversa fica na mistura
    inicial (protegida contra "colher agora", sem a cura acima). O lado novo tenta em duas
    cadeias seguidas e depois uma vez a cada 10 — custo limitado sem depender de adivinhar o que
    o par recebeu. Enquanto isso a semente não usada fica no estado; se for roubada, vale o item
    da chave pendente acima.
  - **Um contato não nos faz renovar sem parar.** Não encapsulamos para uma chave de renovação
    antes de 5 cadeias de envio nossas desde a última mistura; pares honestos nunca chegam perto.
  - **Par em versão antiga (ou sistema anterior ao iOS 26):** a conversa fica clássica — e o
    estado (`postQuantumStatus`) diz isso; nada é prometido em silêncio.
  - **Modo 2** (mensagem avulsa para contato) segue clássico. Roteiro: modo 3 = DH estático +
    X-Wing. O **modo 1** e o **cofre em repouso** são simétricos e já resistem.
  - **A elevação é visível** a quem observa o canal (cabeçalho v2, mensagens ~1,2 KB maiores
    nas primeiras trocas). Revela que os dois clientes são recentes, nada além.
  - **Voltar de versão no meio da elevação quebra a conversa.** Um estado gravado pelo núcleo
    novo, aberto por um núcleo anterior (downgrade do app; backup novo restaurado numa instalação
    antiga), perde os campos da elevação: a cadeia elevada em curso deixa de abrir. O mesmo vale
    para um estado que anunciou chave e passa a rodar num sistema sem X-Wing (anterior ao
    iOS/macOS 26). Não há recuperação além de reiniciar a sessão dos dois lados. Antes da
    elevação começar e depois de ela terminar, voltar de versão é inofensivo.
  - **Publicar uma pré-chave é um contrato.** Quem entregou a pública tem de passar a semente
    correspondente em toda decifragem, enquanto a identidade existir: um iniciador que a tenha
    vai mirá-la na primeira mensagem, e sem a semente ela não abre — vale também para quem
    publicou e depois **voltou a uma versão anterior** do núcleo. O núcleo não tem como
    detectar a falta — é obrigação de quem integra guardar a semente junto da identidade
    (`VaultStore.setMessagePrekeySeed`, que grava uma vez e recusa troca). A troca simétrica da
    1.9.0 (`pqSeed` + `peerPQPublicKey` nos dois lados) segue existindo, o app não a usa, e os
    dois caminhos **não se misturam** na mesma conversa.
  - **O freio não desfaz a leitura.** Um respondedor com o caminho pós-quântico desligado ainda
    abre a primeira leva encapsulada para a pré-chave dele (senão o freio custaria mensagens), e
    a conversa consta como elevada. Religado, ele só recebe um segredo de chave efêmera na
    renovação seguinte.
- **Análise de tráfego além do comprimento.** Padding esconde o tamanho exato, não o horário,
  a frequência nem os metadados do canal escolhido (ex.: WhatsApp sabe que você enviou *algo*).
- **Zeroização completa de memória.** `Data`/`String` do Swift podem deixar cópias na RAM que não
  conseguimos zerar (limitação da plataforma). Buffers da libsodium são zerados onde possível.
  Mitigação sistêmica: auto-bloqueio, tela-para-baixo, veil de privacidade.
- **Metadados do backup.** O backup no iCloud revela existência, tamanho total e datas — não o
  conteúdo, nem quantos itens o cofre tem, nem o tamanho de cada um (as fatias têm tamanho fixo;
  só a última varia). Quem observa a pasta ao longo do tempo vê **quando** o cofre cresceu e
  **quanto** — o arquivo único já mostrava o mesmo pela diferença de tamanho entre versões.
- **Item apagado, no backup.** Apagar um item tira a chave dele do manifesto na próxima
  atualização que **fechar** — enquanto uma cópia grande estiver em andamento, o manifesto
  anterior (com o índice anterior) segue no destino. O conteúdo cifrado fica nas fatias, sem
  chave, até a compactação. O limite: se o
  provedor guardar uma **versão anterior do manifesto** (o iCloud Drive mantém versões por um
  tempo), quem tiver essa versão, as fatias e a frase reabre o item. Vale igual para o arquivo
  único. Apagar de verdade do backup = "regravar" e esperar o provedor descartar as versões.
- **O conteúdo das fatias só é conferido ao restaurar.** A cada atualização confere-se, pelo
  nome, que as fatias da cópia atual continuam no destino, e o que dependia de uma fatia ausente
  é gravado de novo. Fatia truncada ou alterada (falha do provedor, ou alguém com acesso de
  escrita à pasta) só aparece na restauração, que confere o SHA-256 de cada uma e recusa. Quem
  escreve na pasta pode estragar o backup, nunca lê-lo nem trocá-lo por outro.
- **Um backup por cofre, um aparelho por backup.** Dois aparelhos com o MESMO cofre (um
  restaurado do outro) e o backup ligado nos dois gravam na mesma pasta e se atropelam; o
  resultado pode não restaurar. Depois de restaurar num aparelho novo, o backup do antigo deve
  ser desativado.
- **Chaves puladas do ratchet.** Mensagens fora de ordem mantêm chaves derivadas em estoque
  (máx. 100, FIFO, sob a MK) até chegarem — janela deliberada de usabilidade, com teto testado.

## 4-bis. `PushRouting` — o identificador do push relay (opt-in, fora do cofre)

Desde a v1.5.0 o núcleo também deriva `PushRouting` (mesma família do `RelayRendezvous`: segredo
X25519 do par, sem handshake, cada lado calcula sozinho). Ele NÃO protege conteúdo — produz só um
identificador opaco e uma prova para um serviço opt-in de push (o "push relay") acordar o app do
destinatário com mais confiabilidade que o polling de hoje.

**O que isto muda no modelo de ameaça, com quem liga o opt-in:** um serviço de terceiro (nosso,
fora deste repositório — código em `push-relay/`, MIT) passa a saber que um identificador
específico recebeu um "acorde" em tal horário, vindo de tal IP, e que N identificadores mapeiam
para o mesmo aparelho. Ele NUNCA vê conteúdo, contatos ou os mailboxes Nostr — a garantia
criptográfica é a mesma de sempre, o que muda é que existe agora um observador a mais, e só para
quem liga a opção. Desenho completo e a decisão de produto em `docs/push-relay-design.md` no
monorepo do app; o texto exato mostrado ao usuário fica em `RecoveryUI.swift` (`PushRelaySection`).

## 5. Invariantes (contratos congelados e testados)

1. **Fail-closed:** qualquer falha (senha errada, adulteração, formato) → erro uniforme, nunca
   plaintext parcial/errado. Byte-flip em **toda** posição dos blocos falha (suíte de fuzz).
2. **Formatos de fio congelados** (`SecureMessage` v1; ratchet v1 e v2): mudanças exigem bump de
   versão com migração; vetores congelados + vetores RFC + interop Python independente na suíte
   (471 testes). A **área de extensão** do ratchet v1 (registros depois do claro, dentro do AEAD)
   é a única adição feita a um formato já congelado, e só porque todo leitor v1 publicado ignora
   o que vem depois do tamanho declarado — provado contra o ratchet 1.8.0 de verdade: uma cópia
   congelada dele roda dentro da suíte (`RatchetLegacy180Tests`), e `Tools/cross_version_check.py`
   repete a prova com os dois binários em processos separados.
2b. **A renovação nunca custa uma mensagem, e chave usada não volta.** Anúncio de renovação
   perdido, atrasado ou em dobro só atrasa a renovação; anúncio de uma época já usada (cuja
   semente foi apagada) é ignorado; um par que não sabe renovar nunca recebe um segundo texto
   cifrado. Provado por busca exaustiva de agendas curtas com renovação agressiva, com o 1.8.0
   de oráculo, e contra os ratchets 1.8.0 e 1.9.0 de verdade dentro da suíte. O registro 0x02 e
   a cadeia de renovação têm vetores congelados, escritos pelo verificador Python.
2a. **A elevação nunca custa uma mensagem.** Par antigo, atualização no meio da conversa, perda,
   fora de ordem, freio desligando o PQ: tudo o que é entregue abre (agendas aleatórias na suíte).
   v2 só é enviado a quem anunciou chave. Rebaixamento (arrancar o texto cifrado do KEM) falha
   no AEAD e na derivação — rótulo de KDF próprio. `encrypt` recusa (`tooLarge`, sem gastar a
   cadeia) o bloco que passaria do teto aceito pelos leitores, em vez de emitir algo que ninguém
   abre; e o anúncio da chave é omitido quando só sem ele a mensagem cabe. O anúncio vai nas 8
   primeiras mensagens de cada cadeia, não em todas: par que não responde não custa 1,3 KB por
   mensagem para sempre.
3. **AAD cobre o header inteiro** (modo, versão, custo de KDF): downgrade e adulteração de
   parâmetros são fechados criptograficamente.
4. **Custo de KDF uniforme** em todo caminho de abertura do cofre (real/falso/erro) — sem oráculo.
5. **Anti-DoS:** custo de Argon2id lido de header hostil é TETADO no padrão; tamanhos e gaps têm
   limites duros. No ratchet, quem ENVIA não passa de 1.048.576 caracteres de bloco armado (o que
   todo leitor publicado abre); quem LÊ aceita até 8 MiB desde a 1.9.0 — o leitor aprende antes de
   alguém enviar, que é a única ordem em que aumentar o tamanho não perde mensagem.
5a. **Fator do aparelho: nada pela metade, e indisponível não é código errado.**
   `DeviceHybridWrap` v1 é formato congelado (vetores fixos, escritos também por um verificador
   Python independente). Toda operação que regrava UM slot de um envelope (trocar o código,
   configurar o cofre falso) devolve o envelope com todos os slots no mesmo formato e do mesmo
   tamanho, ou falha sem gravar nada: um slot mais novo ao lado de um mais antigo provaria um
   segundo cofre. A cobertura de um envelope existente é tudo ou nada, não toca envelopes de
   uma versão que este núcleo não abre nem campos que ele não conhece, e não muda a impressão
   digital do conteúdo (`contentDigest`, vetor fixo). "Dispositivo indisponível" nunca depende
   de o código estar certo, em nenhum caminho (abrir, trocar o código, cofre falso), e um erro
   que o keystore não classificou é indisponibilidade, nunca "código errado". Um envelope novo
   nunca nasce com slots de tamanhos diferentes.
6. **Zero telemetria.** O núcleo não faz rede. O app só toca a rede nos transportes que o usuário
   escolhe (relays, rede local) e no iCloud do próprio usuário.

## 6. Verifique você mesmo

- `swift test` — 471 testes: vetores RFC 7748/8439/5869, vetores publicados do X-Wing, KAT
  Argon2id cruzado com a referência PHC, fuzz determinístico, propriedades do ratchet (FS, healing
  pós-comprometimento, teto FIFO das chaves puladas, fronteiras e quantização do padding) e da
  elevação pós-quântica (par clássico, atualização no meio, perda, adulteração, rebaixamento),
  da renovação e da pré-chave (primeira mensagem elevada, conhecimento assimétrico, semente
  estática roubada, busca exaustiva de agendas curtas a partir de um começo por pré-chave).
- `python3 Tools/ratchet_pq_check.py` — um ratchet inteiro em Python, com o X-Wing montado a
  partir da especificação sobre ML-KEM em Python puro: conversa com o binário Swift nos dois
  papéis e eleva junto. `python3 Tools/cross_version_check.py` — núcleo novo x núcleo 1.8.0.
- `python3 Tools/device_pq_check.py vectors Tools/device-pq-vectors.json` — a camada
  pós-quântica do aparelho refeita em Python (ML-KEM em Python puro + PyCA): abre o blob gravado
  pelo Swift e o Swift abre o dela; um byte trocado em qualquer região impede a abertura.
- `python3 Tools/interop_check.py selftest` — implementação Python 100% independente (PyCA
  `cryptography` + `argon2-cffi`) decifra blocos gerados pelo app, e o app decifra os dela.
- Histórico do repositório varrido com gitleaks (config em `.gitleaks.toml`): sem segredos.
- Encontrou algo? [SECURITY.md](SECURITY.md).