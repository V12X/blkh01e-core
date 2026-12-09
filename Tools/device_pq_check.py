#!/usr/bin/env python3
"""
device_pq_check.py — verificação INDEPENDENTE da camada pós-quântica do fator-dispositivo.

Escrito só a partir da documentação do formato (DeviceHybridWrap.swift, "FORMATO v1") e do
FIPS 203. Nenhuma linha vem do código Swift, e nenhuma biblioteca é a do app:

  - `kyber-py`             → ML-KEM-768 em Python puro
  - `cryptography` (PyCA)  → HKDF-SHA256 e ChaCha20-Poly1305

Formato:
  blob = 0x48 | 0x01 | ct(1088) | nonce(12) | ciphertext | tag(16)
  K    = HKDF-SHA256(ikm = segredo do ML-KEM-768, salt = ct, info = "BLKH01E/device-pq-v1", 32)
  AEAD = ChaCha20-Poly1305(embrulho clássico, key = K, aad = 0x48 | 0x01 | ct)
  chave do aparelho = ML-KEM-768; nos vetores ela sai de uma semente de 64 bytes (d || z).

Uso:
  pip install cryptography kyber-py==1.2.0
  python3 device_pq_check.py vectors device-pq-vectors.json   # abre os blobs congelados
  python3 device_pq_check.py make <seed_b64> <classical_b64>  # produz um blob (para o vetor)

`vectors` abre o blob feito pelo Swift e o feito por este script, e confere que um byte trocado
em qualquer região (cabeçalho, ct, nonce, corpo, tag) impede a abertura.
"""
import base64, json, os, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from kyber_py.ml_kem import ML_KEM_768

MARKER, VERSION, CT_LEN = 0x48, 0x01, 1088
INFO = b"BLKH01E/device-pq-v1"


def keypair(seed: bytes):
    assert len(seed) == 64
    return ML_KEM_768._keygen_internal(seed[:32], seed[32:])      # (pk, sk) do FIPS 203


def _key(ss: bytes, ct: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=ct, info=INFO).derive(ss)


def seal(classical: bytes, pk: bytes) -> bytes:
    ss, ct = ML_KEM_768.encaps(pk)
    head = bytes([MARKER, VERSION]) + ct
    nonce = os.urandom(12)
    return head + nonce + ChaCha20Poly1305(_key(ss, ct)).encrypt(nonce, classical, head)


def open_(blob: bytes, sk: bytes) -> bytes:
    if len(blob) < 2 + CT_LEN + 12 + 16 or blob[0] != MARKER or blob[1] != VERSION:
        raise ValueError("malformed")
    head, body = blob[:2 + CT_LEN], blob[2 + CT_LEN:]
    ct = head[2:]
    ss = ML_KEM_768.decaps(sk, ct)
    return ChaCha20Poly1305(_key(ss, ct)).decrypt(body[:12], body[12:], head)


def vectors(path: str) -> int:
    v = json.load(open(path))
    seed = base64.b64decode(v["seed"])
    classical = base64.b64decode(v["classical"])
    pk, sk = keypair(seed)
    import hashlib
    assert hashlib.sha256(pk).hexdigest() == v["publicKeySHA256"], "a chave pública derivada da semente difere"
    n = 0
    for name in ("blobSwift", "blobPython"):
        blob = base64.b64decode(v[name])
        assert open_(blob, sk) == classical, f"{name}: não abriu o conteúdo esperado"
        # um byte trocado em cada região
        for i in (0, 1, 2, 500, 1089, 1090, 1101, 1102, len(blob) - 17, len(blob) - 1):
            bad = bytearray(blob); bad[i] ^= 1
            try:
                open_(bytes(bad), sk)
            except (InvalidTag, ValueError):
                n += 1
            else:
                raise AssertionError(f"{name}: byte {i} alterado e o blob abriu")
    # ida e volta própria, e outra chave não abre
    mine = seal(classical, pk)
    assert open_(mine, sk) == classical
    _, other = keypair(bytes(reversed(seed)))
    try:
        open_(mine, other)
    except InvalidTag:
        pass
    else:
        raise AssertionError("outra chave abriu o blob")
    print(f"OK: 2 blobs congelados abertos, {n} adulterações recusadas, ida e volta própria")
    return 0


def main() -> int:
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == "vectors":
        return vectors(a[1])
    if len(a) == 3 and a[0] == "make":
        pk, _ = keypair(base64.b64decode(a[1]))
        print(base64.b64encode(seal(base64.b64decode(a[2]), pk)).decode())
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
