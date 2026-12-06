#!/usr/bin/env python3
"""
cross_version_check.py — o núcleo NOVO conversa com o núcleo de uma versão já PUBLICADA?

Compila Tools/ratchet-cli duas vezes — contra esta árvore e contra um worktree da tag pedida
(padrão: 1.8.0, a última sem pós-quântico) — e põe os dois binários para conversar por processo
separado, com rajadas fora de ordem:

  (A) iniciador novo  x respondedor antigo
  (B) iniciador antigo x respondedor novo
  (C) em cada um, o lado antigo depois ATUALIZA: o MESMO arquivo de estado passa a ser aberto
      pelo binário novo, no meio da conversa.

Exigido: toda mensagem abre; nada que vai para um cliente antigo é v2; o lado novo anuncia a
chave no começo e depois silencia; depois da atualização a conversa eleva e volta ao tamanho
de sempre.

Uso (na raiz do repositório):  python3 Tools/cross_version_check.py [tag]
Só usa a biblioteca padrão do Python. Precisa do toolchain Swift e de macOS 26+.
"""
import base64
import os
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE, ADVERT = 329, 1280          # mensagem curta v1; registro da chave X-Wing arredondado a 256


def sh(*cmd, cwd=None, env=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"falhou: {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def build(tmp, tag):
    old_core = os.path.join(tmp, f"core-{tag}")
    sh("git", "worktree", "add", "--detach", old_core, tag, cwd=ROOT)
    old_cli = os.path.join(tmp, "ratchet-cli-old")
    shutil.copytree(os.path.join(ROOT, "Tools", "ratchet-cli"), old_cli, ignore=shutil.ignore_patterns(".build"))
    sh("swift", "build", "-c", "release", cwd=old_cli, env=dict(os.environ, BLKH01E_CORE_PATH=old_core))
    new_cli = os.path.join(ROOT, "Tools", "ratchet-cli")
    env = {k: v for k, v in os.environ.items() if k != "BLKH01E_CORE_PATH"}
    sh("swift", "build", "-c", "release", cwd=new_cli, env=env)
    return {"old": os.path.join(old_cli, ".build", "release", "rcli"),
            "new": os.path.join(new_cli, ".build", "release", "rcli")}, old_core


def wire(block):
    s = block.split(".")[2]
    return len(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))


class Side:
    def __init__(self, bins, v, path):
        self.bins, self.v, self.path = bins, v, path

    def run(self, *a):
        p = subprocess.run([self.bins[self.v], *a], capture_output=True, text=True)
        return p.returncode, p.stdout.strip()

    def enc(self, text):
        rc, out = self.run("enc", self.path, text)
        assert rc == 0, (self.v, out)
        return out

    def dec(self, block):
        rc, out = self.run("dec", self.path, block)
        return out if rc == 0 else None


def make(bins, vi, vr, d):
    gen = Side(bins, "new", "")
    while True:
        (ask, apk), (bsk, bpk) = gen.run("gen")[1].split(), gen.run("gen")[1].split()
        if bytes.fromhex(apk) > bytes.fromhex(bpk):          # a pública maior inicia
            break
    i, r = Side(bins, vi, f"{d}/i.json"), Side(bins, vr, f"{d}/r.json")
    assert i.run("init", ask, apk, bpk, i.path)[0] == 0
    assert r.run("init", bsk, bpk, apk, r.path)[0] == 0
    return i, r


def talk(i, r, rng, rounds, tag, log):
    n = 0
    for k in range(rounds):
        for s, d, who in ((i, r, "i"), (r, i, "r")):
            burst = []
            for j in range(rng.randint(1, 3)):
                text = f"{tag}-{who}{k}.{j}"
                block = s.enc(text)
                burst.append((text, block))
                log.append((s.v, block.split(".")[1], wire(block)))
            rng.shuffle(burst)
            for text, block in burst:
                got = d.dec(block)
                assert got == text, f"{tag}: {s.v}->{d.v}: esperado {text!r}, veio {got!r}"
                n += 1
    return n


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else "1.8.0"
    tmp = tempfile.mkdtemp(prefix="blkh01e-xver-")
    old_core = None
    try:
        bins, old_core = build(tmp, tag)
        total = 0
        for seed in range(12):
            rng = random.Random(seed)
            for vi, vr in (("new", "old"), ("old", "new")):
                d = tempfile.mkdtemp(dir=tmp)
                i, r = make(bins, vi, vr, d)
                log = []
                total += talk(i, r, rng, 4, f"s{seed}", log)
                assert all(ver == "1" for _, ver, _ in log), "v2 enviado a cliente antigo"
                sizes = [w for v, _, w in log if v == "new"]
                assert sizes[0] == BASE + ADVERT and sizes[-1] == BASE, sizes
                (i if vi == "old" else r).v = "new"          # (C) o lado antigo atualiza
                log = []
                total += talk(i, r, rng, 4, f"s{seed}u", log)
                assert "2" in [ver for _, ver, _ in log], "depois da atualização tinha de elevar"
                assert log[-1][1:] == ("1", BASE), log[-3:]
        print(f"OK: {total} mensagens entre o núcleo {tag} e esta árvore "
              f"(12 sementes x 2 arranjos, antes e depois da atualização)")
    finally:
        if old_core and os.path.isdir(old_core):
            subprocess.run(["git", "worktree", "remove", "--force", old_core], cwd=ROOT, capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
