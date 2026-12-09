# BlackHoleCore

Núcleo de criptografia do **BLKH01E (Black Hole)** — um cofre criptografado que roda 100% no
aparelho, sem servidor e sem conta. Este pacote é a parte **auditável**: as primitivas e o formato
de fio que cifram o cofre e as mensagens. A regra de ouro é superfície mínima — só cripto auditada.

> Publicado aberto para que a promessa "nem nós vemos" possa ser **verificada, não apenas
> acreditada**. *Don't trust — verify.*

## O que tem aqui

- **Cofre em repouso:** Argon2id (libsodium) → ChaCha20-Poly1305 (CryptoKit), com envelope
  versionado e parâmetros de KDF persistidos.
- **Fator do aparelho em duas camadas:** o embrulho da chave-mestra feito pelo aparelho (P-256 no
  Secure Enclave, no app) é coberto por **ML-KEM-768** (`DeviceHybridWrap`): uma cópia do disco
  guardada hoje não perde a trava do aparelho se a P-256 cair para um computador quântico. Não é
  "autenticação pós-quântica": com o aparelho desbloqueado e código rodando como o app, o Enclave
  desfaz as duas camadas (ver `THREAT-MODEL.md` §4).
- **Mensagens:** identidades **X25519** trocadas por QR; conversa com **Double Ratchet** (à la
  Signal, sem servidor) — forward secrecy e recuperação pós-comprometimento.
- **Pós-quântico híbrido:** a conversa mistura um segredo **X-Wing** (X25519 + ML-KEM-768, nativo
  do CryptoKit) na raiz do ratchet, sozinha, na primeira resposta — contra "colher agora, decifrar
  depois". Sem servidor de pré-chaves: a chave viaja dentro do canal já cifrado. E a troca se
  **renova ao longo da conversa** (chave X-Wing nova de tempos em tempos, semente apagada depois
  de usada): quem rouba o estado da conversa e consegue quebrar DH perde o acesso na renovação
  seguinte. Com a **pré-chave** (1.11.0) — uma chave X-Wing do cofre cuja pública viaja junto com
  a identidade, no QR e no link — quem a recebeu já envia a **primeira mensagem** elevada.
  Limites em [`THREAT-MODEL.md`](THREAT-MODEL.md) §4.
- **Anti-metadado:** padding com quantização de 256 bytes dentro do AEAD.
- **Backup:** o cofre sai do aparelho já cifrado pela frase, em dois formatos: um arquivo único
  (`VaultArchive`) e um conjunto **incremental** em fatias de tamanho fixo (`VaultBackupSet`),
  que envia só o que mudou, continua de onde parou e nunca estraga a última cópia completa.
  Sem teto de tamanho.
- **Deniabilidade:** suporte a cofre falso com custo de KDF uniforme (sem oráculo de timing).

Detalhes de segurança e limites honestos no [`THREAT-MODEL.md`](THREAT-MODEL.md); como reportar
falhas no [`SECURITY.md`](SECURITY.md).

## Verifique você mesmo

```bash
swift test                              # 471 testes (vetores RFC e do X-Wing, fuzzing, propriedades do ratchet)
python3 Tools/interop_check.py selftest # interop independente em Python (PyCA + argon2-cffi)

# Ratchet e elevação pós-quântica, por uma implementação que não compartilha código com esta:
pip install cryptography kyber-py==1.2.0
python3 Tools/ratchet_pq_check.py selftest
swift build -c release --package-path Tools/ratchet-cli
python3 Tools/ratchet_pq_check.py interop Tools/ratchet-cli/.build/release/rcli

# Camada pós-quântica do fator-dispositivo, refeita em Python a partir da documentação do formato:
python3 Tools/device_pq_check.py vectors Tools/device-pq-vectors.json

# O núcleo novo conversa com o 1.8.0 publicado? (compila os dois e põe para conversar)
python3 Tools/cross_version_check.py
```

- **Vetores de referência (RFC):** `Tests/BlackHoleCoreTests/RFCVectorTests.swift` — X25519
  (RFC 7748), ChaCha20-Poly1305 (RFC 8439), HKDF-SHA256 (RFC 5869), Argon2id (KAT cruzado).
- **Interop independente:** `Tools/interop_check.py` — implementação Python do formato `BLKH01E.1`
  escrita só a partir da documentação; decifra blocos do app e vice-versa.
- **Fuzzing + propriedades:** `Tests/BlackHoleCoreTests/FuzzTests.swift` e `RatchetPropertyTests.swift`.
- **Pós-quântico, três âncoras:** os vetores publicados do draft do X-Wing (`XWingTests.swift`,
  `Tools/xwing-test-vectors.json`); `Tools/ratchet_pq_check.py`, um ratchet completo em Python
  (ML-KEM em Python puro, X-Wing montado a partir da especificação) que conversa e eleva junto com
  o binário Swift; e `RatchetFrozenVectorTests.swift`, blocos escritos pelo Python e congelados.
- **Busca exaustiva com oráculo:** `RatchetExhaustiveTests.swift` percorre TODAS as agendas curtas
  (enviar, entregar em qualquer ordem, perder, entregar em dobro) com o ratchet 1.8.0 vivendo a
  mesma agenda em paralelo: o que o 1.8.0 entrega o novo entrega, o que ele recusa o novo recusa
  sem mexer no estado, e toda conversa fecha elevada. `BLKH01E_DEEP=1 swift test --filter
  RatchetExhaustiveTests` vai dois níveis além. `RatchetPQFuzzTests.swift` troca cada byte dos
  blocos novos (v1 com anúncio, v2) e ataca o parser da área de extensão.
- **Renovação:** `RatchetRenewalTests.swift` — cadência e alternância; o adversário com o estado
  roubado E os segredos de DH de cada passo, que acompanha a conversa até a renovação e a perde
  ali; chave usada que não volta; e o ratchet **1.9.0** de verdade (`Legacy190Ratchet.swift`), que
  não sabe renovar e nunca recebe o que não entende. O verificador Python renova junto com o
  binário Swift, nos dois papéis.
- **Compatibilidade entre versões:** o ratchet 1.8.0, copiado sem alteração para dentro da suíte
  (`Legacy180Ratchet.swift`), conversa com o núcleo novo a cada `swift test`
  (`RatchetLegacy180Tests.swift`): lê tudo o que o novo envia, nunca recebe v2, e um estado
  gravado por ele eleva quando aberto pelo novo. `Tools/cross_version_check.py` repete com os
  dois binários em processos separados.

## Dependências

- [swift-sodium](https://github.com/jedisct1/swift-sodium) — Argon2id (libsodium). Licença ISC.
- [secp256k1.swift](https://github.com/GigaBitcoin/secp256k1.swift) — Schnorr para eventos Nostr do
  transporte ao vivo (não cifra mensagens). Licença MIT.
- CryptoKit (Apple) — X25519, ChaCha20-Poly1305, HKDF, HMAC, SHA-256.

## Licença

**GNU GPL v3.0** — ver [`LICENSE`](LICENSE).

Copyright © BLKH01E. Todos os direitos reservados sobre a obra original.

O detentor do copyright (BLKH01E) **retém todos os direitos** e disponibiliza também este código
sob termos proprietários para uso no aplicativo BLKH01E fechado. A licença GPL vale para
**terceiros**: quem incorporar o BlackHoleCore precisa liberar o trabalho derivado sob GPL-3.0.
Para uso comercial sob outros termos, fale com contato@blkh01e.com.
