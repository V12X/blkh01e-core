#!/usr/bin/env python3
"""
ratchet_pq_check.py — verificação INDEPENDENTE do ratchet BLKH01E, incluindo a elevação
pós-quântica (X-Wing).

Escrito só a partir da documentação do formato (RatchetSession.swift: "FORMATO DE FIO v1",
"EXTENSÃO v1" e "FORMATO DE FIO v2") e da especificação do X-Wing
(draft-connolly-cfrg-xwing-kem). Nenhuma linha vem do código Swift, e nenhuma biblioteca é a
do app:

  - `cryptography` (PyCA)  → X25519, HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305
  - `kyber-py`             → ML-KEM-768 em Python puro (o X-Wing é montado AQUI, por cima)
  - hashlib (stdlib)       → SHAKE256 e SHA3-256 do X-Wing

Se este script conversa com o binário Swift nos dois sentidos, eleva junto com ele e os dois
abrem tudo, o formato faz o que a documentação promete.

Resumo do formato:
  bloco   = "BLKH01E.<v>.<base64url(header || nonce(12) || ct || tag(16))>"
  header  v1 = "BHR1" | 0x01 | dhPub(32) | PN u32BE | N u32BE                      [45 B]
  header  v2 = "BHR1" | 0x02 | dhPub(32) | PN u32BE | N u32BE | ct_kem(1120)       [1165 B]
  AAD     = header inteiro
  claro   = u32BE(len) || mensagem || [registros de extensão] || zeros
            tamanho = teto256(4 + len) + teto256(len(extensão))
  registro de extensão = 0xB1 | tipo | u16BE(tamanho) | valor
            tipo 0x01 = pública X-Wing INICIAL (1216)
            tipo 0x02 = pública X-Wing de RENOVAÇÃO: época u32BE || pública (1216)     [1.10.0]
  renovação = o mesmo passo de raiz elevado, repetido: quem recebeu a elevação inicial anuncia de
            tempos em tempos uma chave NOVA (0x02); o par encapsula ao abrir a próxima cadeia dele;
            a semente é apagada ao decapsular; anúncio de época já usada é ignorado.
  pré-chave = chave X-Wing ESTÁTICA do cofre, cuja pública viaja com a identidade         [1.11.0]
            iniciador que a conhece: a 1ª cadeia já usa a raiz PQ (cabeçalho v2) e leva o anúncio
            0x01 de uma chave EFÊMERA; respondedor: decapsula com a semente da pré-chave SÓ na
            primeira cadeia que recebe, e só se ela vier em v2; depois disso ela não vale mais.
  SK      = HKDF(ikm=X25519(idA,idB), salt="BLKH01E/ratchet-sk-v1", info=pkMenor||pkMaior, 32)
  raiz    = HKDF(ikm=DH,        salt=RK, info="BLKH01E/ratchet-rk-v1",    64) → RK'(32) || CK(32)
  raiz PQ = HKDF(ikm=DH || ss,  salt=RK, info="BLKH01E/ratchet-rk-pq-v1", 64)
  cadeia  = MK = HMAC(CK, 0x01) ; CK' = HMAC(CK, 0x02)
  papel   = a pública de identidade MAIOR (ordem de bytes) inicia.

Uso:
  pip install cryptography kyber-py==1.2.0
  python3 Tools/ratchet_pq_check.py selftest
  python3 Tools/ratchet_pq_check.py interop <caminho do rcli>     # ver Tools/ratchet-cli
  python3 Tools/ratchet_pq_check.py vectors                       # gera fixtures congeladas (JSON)
"""
import base64
import hashlib
import hmac
import json
import os
import random
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768

RAW = dict(encoding=ser.Encoding.Raw, format=ser.PublicFormat.Raw)


# ---------- X25519 ----------

def x_pub(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(**RAW)


def x_dh(sk: bytes, pk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


# ---------- X-Wing, a partir da especificação ----------

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")          # "\.//^\"
XWING_PK, XWING_CT = 1216, 1120


def xwing_expand(seed: bytes):
    """seed(32) → SHAKE256(96) → (d, z) do ML-KEM-768 e a privada X25519."""
    assert len(seed) == 32
    e = hashlib.shake_256(seed).digest(96)
    pk_m, sk_m = ML_KEM_768._keygen_internal(e[0:32], e[32:64])
    sk_x = e[64:96]
    return sk_m, sk_x, pk_m, x_pub(sk_x)


def xwing_public_key(seed: bytes) -> bytes:
    _, _, pk_m, pk_x = xwing_expand(seed)
    return pk_m + pk_x


def _xwing_combine(ss_m, ss_x, ct_x, pk_x) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encapsulate(pk: bytes):
    assert len(pk) == XWING_PK
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = os.urandom(32)
    ct_x, ss_x = x_pub(ek_x), x_dh(ek_x, pk_x)
    ss_m, ct_m = ML_KEM_768.encaps(pk_m)
    return _xwing_combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_decapsulate(ct: bytes, seed: bytes) -> bytes:
    assert len(ct) == XWING_CT
    sk_m, sk_x, _, pk_x = xwing_expand(seed)
    ct_m, ct_x = ct[:1088], ct[1088:]
    return _xwing_combine(ML_KEM_768.decaps(sk_m, ct_m), x_dh(sk_x, ct_x), ct_x, pk_x)


# ---------- KDFs e fio ----------

MAGIC = b"BHR1"
SK_SALT = b"BLKH01E/ratchet-sk-v1"
RK_INFO = b"BLKH01E/ratchet-rk-v1"
RK_INFO_PQ = b"BLKH01E/ratchet-rk-pq-v1"
EXT_MARK, EXT_PQ_KEY, EXT_PQ_RENEW = 0xB1, 0x01, 0x02
MAX_SKIP = 100


def hkdf(ikm, salt, info, n):
    return HKDF(algorithm=SHA256(), length=n, salt=salt, info=info).derive(ikm)


def kdf_rk(rk, dh_out, ss=None):
    out = hkdf(dh_out, rk, RK_INFO, 64) if ss is None else hkdf(dh_out + ss, rk, RK_INFO_PQ, 64)
    return out[:32], out[32:]


def kdf_ck(ck):
    return hmac.new(ck, b"\x01", hashlib.sha256).digest(), hmac.new(ck, b"\x02", hashlib.sha256).digest()


def up256(n):
    return (n + 255) // 256 * 256


def pad(pt: bytes, ext: bytes = b"") -> bytes:
    body = struct.pack(">I", len(pt)) + pt
    target = up256(len(body)) + up256(len(ext))
    body += ext
    return body + b"\x00" * (target - len(body))


def unpad(padded: bytes):
    (n,) = struct.unpack(">I", padded[:4])
    assert 4 + n <= len(padded)
    return padded[4:4 + n], padded[4 + n:]


def ext_records(ext: bytes):
    out, i = [], 0
    while len(ext) - i >= 4 and ext[i] == EXT_MARK:
        (n,) = struct.unpack(">H", ext[i + 2:i + 4])
        if len(ext) - (i + 4) < n:
            break
        out.append((ext[i + 1], ext[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def b64u(d):
    return base64.urlsafe_b64encode(d).decode().rstrip("=")


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Undecryptable(Exception):
    pass


class Ratchet:
    """Sessão de um lado. `pq=False` é o cliente clássico (nunca anuncia, nunca eleva)."""

    def __init__(self, id_sk, id_pk, peer_pk, pq=True, pq_seed=None, peer_pq_pk=None, dh_sk=None, renew_every=None,
                 prekey_seed=None):
        shared = x_dh(id_sk, peer_pk)
        lo, hi = sorted([id_pk, peer_pk])
        sk = hkdf(shared, SK_SALT, lo + hi, 32)
        self.pq, self.seed, self.peer_pq = pq, pq_seed, peer_pq_pk
        self.prekey_seed = prekey_seed       # semente da NOSSA pré-chave (só vale na 1ª cadeia recebida)
        self.ct = None                       # texto cifrado do KEM da cadeia de envio atual
        self.sent = self.recv = False        # elevamos / o par elevou
        self.paired = pq and pq_seed is not None and peer_pq_pk is not None
        self.bad_advert = False              # teste: anunciar 1216 bytes que NÃO são uma chave válida
        # Renovação. `renew_every` = cadeias de envio sem mistura até anunciar chave nova (None = nunca;
        # a cadência é política de quem envia, não do fio). Quem encapsulou por último espera metade.
        self.renew_every = renew_every
        self.epoch = 0                       # época da nossa chave atual
        self.peer_epoch = 0                  # época da chave pendente do par
        self.peer_used = 0                   # maior época do par já usada
        self.turns = 0                       # cadeias de envio desde a última mistura
        self.last_encap = False
        self.mixes = 0
        self.skipped = {}
        self.ns = self.nr = self.pn = 0
        self.ckr = None
        if id_pk > peer_pk:                  # iniciador
            self.dhs = dh_sk or os.urandom(32)
            self.dhr = peer_pk
            dh_out = x_dh(self.dhs, peer_pk)
            if pq and peer_pq_pk is not None:
                ss, self.ct = xwing_encapsulate(peer_pq_pk)
                self.rk, self.cks = kdf_rk(sk, dh_out, ss)
                self.sent, self.peer_pq = True, None
                self.last_encap, self.mixes = True, 1
            else:
                self.rk, self.cks = kdf_rk(sk, dh_out)
        else:                                # respondedor
            self.dhs, self.dhr, self.rk, self.cks = id_sk, None, sk, None
            if pq_seed is None:              # pré-chave do iniciador não serve ao respondedor:
                self.peer_pq = None          # a chave dele chega anunciada dentro da conversa

    def to_swift_json(self) -> str:
        """Este lado, no formato em que o núcleo Swift grava o estado (JSON do `RatchetState`).
        Serve para congelar vetores no MEIO de uma conversa: o Swift abre o estado e decifra um
        bloco escrito aqui, sem nunca ter participado do que veio antes."""
        b = lambda x: base64.b64encode(x).decode()
        d = {"rootKey": b(self.rk), "dhSelfPriv": b(self.dhs), "dhSelfPub": b(x_pub(self.dhs)),
             "sendN": self.ns, "recvN": self.nr, "prevN": self.pn,
             "skipped": [{"dhPub": b(k[0]), "n": k[1], "mk": b(mk)} for k, mk in self.skipped.items()]}
        for key, val in (("dhRemote", self.dhr), ("sendCK", self.cks), ("recvCK", self.ckr),
                         ("pqSeed", self.seed), ("pqPeerPub", self.peer_pq), ("pqCt", self.ct)):
            if val is not None:
                d[key] = b(val)
        if self.sent:
            d["pqSent"] = True
        if self.recv:
            d["pqRecv"] = True
        if self.sent or self.recv:
            d.update(pqRecvChain=True, pqTurns=self.turns, pqMixes=self.mixes, pqMixedAt=1_800_000_000,
                     pqEpoch=self.epoch, pqPeerUsed=self.peer_used)
            if self.peer_pq is not None:
                d["pqPeerEpoch"] = self.peer_epoch
            if self.last_encap:
                d["pqLastEncap"] = True
        return json.dumps(d, separators=(",", ":"))

    # --- enviar ---
    def encrypt(self, pt: bytes) -> str:
        assert self.cks is not None, "respondedor ainda não recebeu a 1ª mensagem"
        mk, self.cks = kdf_ck(self.cks)
        ext = b""
        if self.pq and not self.recv and not self.paired:
            if self.seed is None:
                self.seed = os.urandom(32)
            pk = b"\xff" * XWING_PK if self.bad_advert else xwing_public_key(self.seed)
            ext = bytes([EXT_MARK, EXT_PQ_KEY]) + struct.pack(">H", len(pk)) + pk
        elif self.pq and self.recv:
            # renovação: chave nova no começo de uma cadeia, quando está na hora
            if self.seed is None and self.ns == 0 and self.renew_every is not None:
                due = max(self.renew_every // 2, 1) if self.last_encap else self.renew_every
                if self.turns >= due:
                    self.seed = os.urandom(32)
                    self.epoch += 1
            if self.seed is not None and self.ns < 2:
                val = struct.pack(">I", self.epoch) + xwing_public_key(self.seed)
                ext = bytes([EXT_MARK, EXT_PQ_RENEW]) + struct.pack(">H", len(val)) + val
        ver = 1 if self.ct is None else 2
        header = MAGIC + bytes([ver]) + x_pub(self.dhs) + struct.pack(">II", self.pn, self.ns) + (self.ct or b"")
        nonce = os.urandom(12)
        sealed = nonce + ChaCha20Poly1305(mk).encrypt(nonce, pad(pt, ext), header)
        self.ns += 1
        return f"BLKH01E.{ver}.{b64u(header + sealed)}"

    # --- receber ---
    @staticmethod
    def _open(sealed, mk, header):
        try:
            return unpad(ChaCha20Poly1305(mk).decrypt(sealed[:12], sealed[12:], header))
        except Exception:
            raise Undecryptable()

    def _skip(self, until):
        if until <= self.nr:
            return
        if until - self.nr > MAX_SKIP or self.ckr is None:
            raise Undecryptable()
        while self.nr < until:
            mk, self.ckr = kdf_ck(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1

    def _absorb(self, ext):
        if not self.pq:
            return
        for typ, val in ext_records(ext):
            if typ == EXT_PQ_KEY and len(val) == XWING_PK and not self.sent:
                self.peer_pq, self.peer_epoch = val, 0
            elif typ == EXT_PQ_RENEW and len(val) == 4 + XWING_PK and self.sent:
                (epoch,) = struct.unpack(">I", val[:4])
                if epoch > self.peer_used and epoch >= self.peer_epoch:      # época já usada: ignora
                    self.peer_pq, self.peer_epoch = val[4:], epoch

    def decrypt(self, block: str) -> bytes:
        p = unb64u(block.split(".")[2])
        assert p[:4] == MAGIC
        ver = p[4]
        hlen = {1: 45, 2: 45 + XWING_CT}[ver]
        dh_pub, (pn, n) = p[5:37], struct.unpack(">II", p[37:45])
        ct = p[45:hlen] if ver == 2 else None
        header, sealed = p[:hlen], p[hlen:]

        if (dh_pub, n) in self.skipped:
            pt, ext = self._open(sealed, self.skipped[(dh_pub, n)], header)
            del self.skipped[(dh_pub, n)]
            self._absorb(ext)
            return pt

        snap = dict(self.__dict__, skipped=dict(self.skipped))     # só comita se abrir
        try:
            new_chain = dh_pub != self.dhr
            first_chain = self.dhr is None                           # respondedor, 1ª cadeia recebida
            if new_chain:
                self._skip(pn)
                self.pn, self.ns, self.nr, self.dhr = self.ns, 0, 0, dh_pub
                dh_out = x_dh(self.dhs, dh_pub)
                if ct is not None:                                   # metade de recepção, elevada
                    seed = self.seed if self.seed is not None else (self.prekey_seed if first_chain else None)
                    if seed is None:                                 # só abre com chave nossa pendente
                        raise Undecryptable()
                    ss = xwing_decapsulate(ct, seed)
                    self.rk, self.ckr = kdf_rk(self.rk, dh_out, ss)
                    self.recv, self.seed = True, None
                    self.turns, self.last_encap, self.mixes = 0, False, self.mixes + 1
                else:
                    self.rk, self.ckr = kdf_rk(self.rk, dh_out)
            self._skip(n)
            if self.ckr is None:
                raise Undecryptable()
            mk, nxt = kdf_ck(self.ckr)
            pt, ext = self._open(sealed, mk, header)
            self.ckr = nxt
            self.nr += 1
            self._absorb(ext)
            if new_chain:                                            # metade de envio, DEPOIS de abrir
                self.dhs = os.urandom(32)
                dh_out = x_dh(self.dhs, self.dhr)
                self.ct = None
                if self.sent or self.recv:
                    self.turns += 1
                if self.pq and self.peer_pq is not None and (not self.sent or self.peer_epoch > self.peer_used):
                    ss, self.ct = xwing_encapsulate(self.peer_pq)
                    self.rk, self.cks = kdf_rk(self.rk, dh_out, ss)
                    self.peer_used = self.peer_epoch if self.sent else 0
                    self.sent, self.peer_pq = True, None
                    self.turns, self.last_encap, self.mixes = 0, True, self.mixes + 1
                else:
                    self.rk, self.cks = kdf_rk(self.rk, dh_out)
            return pt
        except Exception:
            self.__dict__.update(snap)
            raise


# ---------- verificações ----------

def gen_identity():
    sk = os.urandom(32)
    return sk, x_pub(sk)


def py_pair(pq_i=True, pq_r=True):
    (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
    a, b = Ratchet(ask, apk, bpk, pq=pq_i if apk > bpk else pq_r), Ratchet(bsk, bpk, apk, pq=pq_r if apk > bpk else pq_i)
    return (a, b) if apk > bpk else (b, a)


def check_xwing_kats():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "xwing-test-vectors.json")
    vectors = json.load(open(path))
    for v in vectors:
        seed = bytes.fromhex(v["seed"])
        assert xwing_public_key(seed) == bytes.fromhex(v["pk"])
        assert xwing_decapsulate(bytes.fromhex(v["ct"]), seed) == bytes.fromhex(v["ss"])
    print(f"  X-Wing: {len(vectors)}/{len(vectors)} vetores publicados do draft")


def selftest():
    check_xwing_kats()
    i, r = py_pair()
    m1 = i.encrypt(b"oi"); assert m1.startswith("BLKH01E.1.") and r.decrypt(m1) == b"oi"
    m2 = r.encrypt(b"ola"); assert m2.startswith("BLKH01E.2.") and i.decrypt(m2) == b"ola"
    m3 = i.encrypt(b"x"); assert m3.startswith("BLKH01E.2.") and r.decrypt(m3) == b"x"
    m4 = r.encrypt(b"y"); assert m4.startswith("BLKH01E.1.") and i.decrypt(m4) == b"y"
    assert len(unb64u(m4.split(".")[2])) == 329 and i.seed is None and r.seed is None
    i, r = py_pair(pq_r=False)
    assert r.decrypt(i.encrypt(b"a")) == b"a" and i.decrypt(r.encrypt(b"b")) == b"b"
    print("  ratchet Python↔Python: elevação e par clássico OK")
    i, r = py_pair()
    i.renew_every = r.renew_every = 2
    for k in range(20):
        assert r.decrypt(i.encrypt(b"x%d" % k)) == b"x%d" % k
        assert i.decrypt(r.encrypt(b"y%d" % k)) == b"y%d" % k
    assert i.mixes > 6 and abs(i.mixes - r.mixes) <= 1 and i.epoch > 1 and r.epoch > 1, (i.mixes, r.mixes)
    print(f"  ratchet Python↔Python: renovação OK ({i.mixes} misturas em 20 idas e voltas)")
    # pré-chave: a 1ª mensagem já nasce elevada; a resposta usa a chave EFÊMERA anunciada nela
    while True:
        (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
        if apk > bpk:
            break
    pre = os.urandom(32)
    i = Ratchet(ask, apk, bpk, peer_pq_pk=xwing_public_key(pre))
    r = Ratchet(bsk, bpk, apk, peer_pq_pk=xwing_public_key(os.urandom(32)), prekey_seed=pre)
    m1, m1b = i.encrypt(b"primeira"), i.encrypt(b"segunda")
    assert m1.startswith("BLKH01E.2.") and m1b.startswith("BLKH01E.2.") and i.seed is not None and i.seed != pre
    blind = Ratchet(bsk, bpk, apk)
    try:
        blind.decrypt(m1); raise AssertionError("abriu sem a pré-chave")
    except Undecryptable:
        pass
    assert r.decrypt(m1b) == b"segunda" and r.decrypt(m1) == b"primeira" and r.recv and r.sent
    m2 = r.encrypt(b"resposta"); assert m2.startswith("BLKH01E.2.") and i.decrypt(m2) == b"resposta"
    assert i.sent and i.recv and i.seed is None and i.mixes == 2 and r.mixes == 2
    m3 = i.encrypt(b"x"); assert m3.startswith("BLKH01E.1.") and r.decrypt(m3) == b"x"
    print("  ratchet Python↔Python: pré-chave OK (1ª mensagem elevada, resposta para chave efêmera)")


class Swift:
    """Um lado da conversa rodando no binário Swift (Tools/ratchet-cli), estado em arquivo."""

    def __init__(self, rcli, path, sk, pk, peer_pk, peer_prekey=None, prekey_seed=None):
        self.rcli, self.path, self.prekey_seed = rcli, path, prekey_seed
        if peer_prekey is None:
            self._run("init", sk.hex(), pk.hex(), peer_pk.hex(), path)
        else:
            self._run("initpk", sk.hex(), pk.hex(), peer_pk.hex(), peer_prekey.hex(), path)

    def _run(self, *a):
        p = subprocess.run([self.rcli, *a], capture_output=True, text=True)
        if p.returncode != 0:
            raise Undecryptable(p.stdout.strip())
        return p.stdout.strip()

    def encrypt(self, pt: bytes) -> str:
        return self._run("enc", self.path, pt.decode())

    def decrypt(self, block: str) -> bytes:
        if self.prekey_seed is not None:
            return self._run("decpk", self.path, block, self.prekey_seed.hex()).encode()
        return self._run("dec", self.path, block).encode()


def interop(rcli):
    check_xwing_kats()
    total = 0
    for seed in range(8):
        rng = random.Random(seed)
        for python_initiates in (True, False):
            with tempfile.TemporaryDirectory() as d:
                while True:
                    (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
                    if apk > bpk:
                        break
                # a = iniciador, b = respondedor
                if python_initiates:
                    i, r = Ratchet(ask, apk, bpk), Swift(rcli, f"{d}/r.json", bsk, bpk, apk)
                else:
                    i, r = Swift(rcli, f"{d}/i.json", ask, apk, bpk), Ratchet(bsk, bpk, apk)
                versions = []
                for k in range(5):
                    for s, t, who in ((i, r, "i"), (r, i, "r")):
                        burst = []
                        for j in range(rng.randint(1, 3)):
                            text = f"s{seed}-{who}{k}.{j}".encode()
                            block = s.encrypt(text)
                            burst.append((text, block))
                            versions.append(block.split(".")[1])
                        rng.shuffle(burst)
                        for text, block in burst:
                            got = t.decrypt(block)
                            assert got == text, (seed, python_initiates, text, got)
                            total += 1
                assert "2" in versions, "a conversa tinha de elevar"
                assert versions[-1] == "1", "e voltar ao v1 depois"
                py = i if python_initiates else r
                assert py.sent and py.recv and py.seed is None
    hostile_advert(rcli)
    renewal_interop(rcli)
    prekey_interop(rcli)
    print(f"  Python↔Swift: {total} mensagens, 8 sementes x 2 papéis, com elevação nos dois sentidos")


def renewal_interop(rcli):
    """RENOVAÇÃO entre as duas implementações, com rajadas fora de ordem, em duas fases:
      A) o Python renova a cada 3 cadeias → ele anuncia, o Swift encapsula (muitas vezes). Como
         toda mistura zera o relógio dos dois lados, o Swift não precisa anunciar nada aqui;
      B) o Python para de renovar → a cadência padrão do Swift (10 cadeias para quem encapsulou
         por último) vence, o Swift anuncia e é o Python quem encapsula.
    Assim os dois papéis da renovação são exercitados pelas duas implementações."""
    total = 0
    for python_initiates in (True, False):
        rng = random.Random(7 if python_initiates else 8)
        with tempfile.TemporaryDirectory() as d:
            while True:
                (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
                if apk > bpk:
                    break
            if python_initiates:
                py = i = Ratchet(ask, apk, bpk, renew_every=3)
                r = Swift(rcli, f"{d}/r.json", bsk, bpk, apk)
            else:
                i = Swift(rcli, f"{d}/i.json", ask, apk, bpk)
                py = r = Ratchet(bsk, bpk, apk, renew_every=3)
            v2_from_swift = 0
            for k in range(60):
                if k == 30:                                         # fase B
                    epoch_a, py.renew_every = py.epoch, None
                for s, t, who in ((i, r, "i"), (r, i, "r")):
                    burst = []
                    for j in range(rng.randint(1, 2)):
                        text = f"n{who}{k}.{j}".encode()
                        block = s.encrypt(text)
                        burst.append((text, block))
                        if s is not py and block.startswith("BLKH01E.2.") and j == 0:
                            v2_from_swift += 1
                    rng.shuffle(burst)
                    for text, block in burst:
                        assert t.decrypt(block) == text, (python_initiates, k, text)
                        total += 1
            assert epoch_a >= 4, f"fase A: o Python quase não renovou (época {epoch_a})"
            assert v2_from_swift >= 4, f"o Swift quase não encapsulou para as chaves novas do Python ({v2_from_swift})"
            assert py.peer_used >= 1, "fase B: o Swift nunca anunciou uma chave de renovação que o Python usasse"
            assert py.mixes >= 8, py.mixes
    print(f"  renovação Python↔Swift: {total} mensagens; chaves novas anunciadas e usadas nos dois sentidos, pelos dois lados")


def prekey_interop(rcli):
    """PRÉ-CHAVE entre as duas implementações, nos dois papéis, com rajadas fora de ordem. Os DOIS
    lados conhecem a pré-chave um do outro e passam a própria semente em toda decifragem (é como o
    app usa): só a do respondedor pode ser usada, e só na primeira cadeia."""
    total = 0
    for seed in range(6):
        rng = random.Random(100 + seed)
        for python_initiates in (True, False):
            with tempfile.TemporaryDirectory() as d:
                while True:
                    (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
                    if apk > bpk:
                        break
                a_pre, b_pre = os.urandom(32), os.urandom(32)
                a_pub, b_pub = xwing_public_key(a_pre), xwing_public_key(b_pre)
                if python_initiates:
                    py = i = Ratchet(ask, apk, bpk, peer_pq_pk=b_pub, prekey_seed=a_pre)
                    r = Swift(rcli, f"{d}/r.json", bsk, bpk, apk, peer_prekey=a_pub, prekey_seed=b_pre)
                else:
                    i = Swift(rcli, f"{d}/i.json", ask, apk, bpk, peer_prekey=b_pub, prekey_seed=a_pre)
                    py = r = Ratchet(bsk, bpk, apk, peer_pq_pk=a_pub, prekey_seed=b_pre)
                versions = []
                for k in range(5):
                    for s, t, who in ((i, r, "i"), (r, i, "r")):
                        burst = []
                        for j in range(rng.randint(1, 3)):
                            text = f"k{seed}-{who}{k}.{j}".encode()
                            block = s.encrypt(text)
                            burst.append((text, block))
                            versions.append((who, k, block.split(".")[1]))
                        rng.shuffle(burst)
                        for text, block in burst:
                            got = t.decrypt(block)
                            assert got == text, (seed, python_initiates, text, got)
                            total += 1
                first_flight = [v for who, k, v in versions if who == "i" and k == 0]
                assert first_flight and all(v == "2" for v in first_flight), "a 1ª leva tinha de sair toda elevada"
                assert all(v == "2" for who, k, v in versions if who == "r" and k == 0), "e a 1ª resposta também"
                assert versions[-1][2] == "1", "depois volta ao v1"
                assert py.sent and py.recv and py.seed is None and py.mixes == 2, (py.sent, py.recv, py.mixes)
    print(f"  pré-chave Python↔Swift: {total} mensagens, 6 sementes x 2 papéis; 1ª leva e 1ª resposta elevadas")


def hostile_advert(rcli):
    """O par anuncia 1216 bytes que não são chave X-Wing. O Swift não pode travar nem perder
    mensagem: segue clássico na direção dele, e eleva quando a chave certa chegar."""
    with tempfile.TemporaryDirectory() as d:
        while True:
            (ask, apk), (bsk, bpk) = gen_identity(), gen_identity()
            if apk > bpk:
                break
        py, sw = Ratchet(ask, apk, bpk), Swift(rcli, f"{d}/r.json", bsk, bpk, apk)
        py.bad_advert = True
        assert sw.decrypt(py.encrypt(b"lixo no anuncio")) == b"lixo no anuncio"
        reply = sw.encrypt(b"sigo classico")
        assert reply.startswith("BLKH01E.1."), "com chave inválida o Swift não pode ter elevado"
        assert py.decrypt(reply) == b"sigo classico"
        py.bad_advert = False                                # agora a chave certa
        assert sw.decrypt(py.encrypt(b"chave certa")) == b"chave certa"
        versions = []
        for k in range(3):
            b = sw.encrypt(f"s{k}".encode()); versions.append(b.split(".")[1]); assert py.decrypt(b) == f"s{k}".encode()
            b = py.encrypt(f"p{k}".encode()); versions.append(b.split(".")[1]); assert sw.decrypt(b) == f"p{k}".encode()
        assert "2" in versions and py.recv, "com a chave certa a conversa eleva"
    print("  anúncio com chave inválida: nenhuma mensagem perdida; eleva quando a chave certa chega")


def vectors():
    """Fixtures congeladas para FrozenVectorTests: o Swift é o RESPONDEDOR (determinístico: o par
    de ratchet inicial dele é a própria identidade) e abre blocos feitos AQUI."""
    def fixed(tag):
        return hashlib.sha256(b"BLKH01E frozen ratchet vector / " + tag).digest()
    i_sk, r_sk = fixed(b"initiator id"), fixed(b"responder id")
    i_pk, r_pk = x_pub(i_sk), x_pub(r_sk)
    if i_pk < r_pk:                          # o Python tem de ser o iniciador (pública maior)
        i_sk, r_sk, i_pk, r_pk = r_sk, i_sk, r_pk, i_pk
    assert i_pk > r_pk
    i_seed, r_seed = fixed(b"initiator kem seed"), fixed(b"responder kem seed")
    out = {"responderSK": r_sk.hex(), "responderPK": r_pk.hex(), "initiatorPK": i_pk.hex(),
           "responderSeed": r_seed.hex(), "initiatorPQPublicKeySHA256": hashlib.sha256(xwing_public_key(i_seed)).hexdigest()}
    classic = Ratchet(i_sk, i_pk, r_pk, pq=False, dh_sk=fixed(b"dh classic"))
    out["v1"] = [classic.encrypt("ratchet v1 congelado 🕳️".encode()), classic.encrypt(b"segunda da cadeia")]
    adv = Ratchet(i_sk, i_pk, r_pk, pq=True, pq_seed=i_seed, dh_sk=fixed(b"dh advert"))
    out["v1ext"] = [adv.encrypt("v1 com chave X-Wing na área de extensão".encode())]
    paired = Ratchet(i_sk, i_pk, r_pk, pq=True, pq_seed=i_seed, peer_pq_pk=xwing_public_key(r_seed),
                     dh_sk=fixed(b"dh paired"))
    out["v2"] = [paired.encrypt("ratchet v2 congelado, elevado desde a 1ª".encode()), paired.encrypt(b"segunda da cadeia elevada")]
    # --- pré-chave (1.11.0): o iniciador conhece a pré-chave do respondedor; a 1ª cadeia já é
    #     elevada e leva o anúncio de uma chave EFÊMERA (não a estática do iniciador). ---
    pre = Ratchet(i_sk, i_pk, r_pk, peer_pq_pk=xwing_public_key(r_seed), dh_sk=fixed(b"dh prekey"))
    pre.seed = fixed(b"initiator ephemeral kem seed")
    out["prekey"] = {"blocks": [pre.encrypt("pré-chave: elevada desde a 1ª, com chave efêmera anunciada".encode()),
                                pre.encrypt(b"segunda da primeira leva")],
                     "ephemeralPKSHA256": hashlib.sha256(xwing_public_key(pre.seed)).hexdigest()}
    rr = Ratchet(r_sk, r_pk, i_pk, prekey_seed=r_seed)
    for b in reversed(out["prekey"]["blocks"]):
        rr.decrypt(b)
    assert rr.recv and rr.sent and pre.decrypt(rr.encrypt(b"ok")) == b"ok" and pre.seed is None
    # --- renovação (1.10.0): o Swift entra no MEIO da conversa, pelo estado exportado ---
    def settled():
        a, b = Ratchet(i_sk, i_pk, r_pk), Ratchet(r_sk, r_pk, i_pk)
        for k in range(3):
            assert b.decrypt(a.encrypt(b"i%d" % k)) == b"i%d" % k
            assert a.decrypt(b.encrypt(b"r%d" % k)) == b"r%d" % k
        assert a.sent and a.recv and b.sent and b.recv and a.seed is None and b.seed is None
        return a, b
    # (1) o iniciador anuncia uma chave de renovação (registro 0x02): o Swift, de respondedor, tem
    #     de ler a época e a chave certas.
    a, b = settled()
    a.renew_every = 1
    while True:
        blk = a.encrypt("anúncio de renovação".encode())
        if a.seed is not None:
            break
        assert b.decrypt(blk) is not None and a.decrypt(b.encrypt(b"segue")) == b"segue"
    out["renewAdvert"] = {"state": b.to_swift_json(), "block": blk, "epoch": a.epoch,
                          "pkSHA256": hashlib.sha256(xwing_public_key(a.seed)).hexdigest()}
    assert b.decrypt(blk) == "anúncio de renovação".encode() and b.peer_epoch == a.epoch
    # (2) o respondedor tem uma chave de renovação pendente e o iniciador encapsula para ela: o
    #     Swift, de respondedor, tem de decapsular e abrir (passo de raiz elevado, de novo).
    a, b = settled()
    b.renew_every = 1
    while b.seed is None:
        assert b.decrypt(a.encrypt(b"vai")) == b"vai"
        assert a.decrypt(b.encrypt(b"volta")) == b"volta"
    assert a.ct is not None, "o iniciador tinha de ter encapsulado para a chave nova"
    blk = a.encrypt("cadeia de renovação, elevada de novo".encode())
    assert blk.startswith("BLKH01E.2.")
    out["renewCt"] = {"state": b.to_swift_json(), "block": blk, "mixesBefore": b.mixes}
    assert b.decrypt(blk) == "cadeia de renovação, elevada de novo".encode() and b.seed is None

    # confere aqui mesmo antes de entregar
    for key, kw in (("v1", dict(pq=False)), ("v1ext", dict(pq=True)),
                    ("v2", dict(pq=True, pq_seed=r_seed, peer_pq_pk=xwing_public_key(i_seed)))):
        rr = Ratchet(r_sk, r_pk, i_pk, **kw)
        for b in reversed(out[key]):
            rr.decrypt(b)
    print(json.dumps(out, indent=1))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "selftest":
        selftest()
    elif cmd == "interop" and len(sys.argv) == 3:
        interop(sys.argv[2])
    elif cmd == "vectors":
        vectors()
    else:
        print(__doc__)
        sys.exit(1)
    if cmd != "vectors":
        print("OK")


if __name__ == "__main__":
    main()
