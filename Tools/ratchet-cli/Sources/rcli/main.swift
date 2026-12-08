import Foundation
import BlackHoleCore

// Usa SÓ a API que já existia na 1.8.0 (initialize/encrypt/decrypt sem parâmetros novos), para
// compilar igual contra o núcleo antigo e o novo. Ver Package.swift. A exceção são os comandos da
// pré-chave, atrás de `#if PREKEY` (definido só quando a compilação é contra esta árvore).

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func unhex(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return d
}
func load(_ path: String) -> RatchetState {
    try! JSONDecoder().decode(RatchetState.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
}
func save(_ st: RatchetState, _ path: String) { try! JSONEncoder().encode(st).write(to: URL(fileURLWithPath: path)) }

let a = CommandLine.arguments
switch a[1] {
case "gen":
    let (sk, pk) = SecureMessage.generateIdentity()
    print(hex(sk), hex(pk))
case "init":
    let st = try! DoubleRatchet.initialize(identityPrivateKey: unhex(a[2]), identityPublicKey: unhex(a[3]),
                                           peerIdentityPublicKey: unhex(a[4]))
    save(st, a[5])
case "enc":
    var st = load(a[2])
    do { let b = try DoubleRatchet.encrypt(Data(a[3].utf8), state: &st); save(st, a[2]); print(b) }
    catch { print("ERR \(error)"); exit(2) }
case "dec":
    var st = load(a[2])
    do { let p = try DoubleRatchet.decrypt(a[3], state: &st); save(st, a[2]); print(String(decoding: p, as: UTF8.self)) }
    catch { print("ERR \(error)"); exit(2) }
#if PREKEY
case "initpk":      // initpk <sk> <pk> <pkDoPar> <préChaveDoPar> <arquivo>
    let st = try! DoubleRatchet.initialize(identityPrivateKey: unhex(a[2]), identityPublicKey: unhex(a[3]),
                                           peerIdentityPublicKey: unhex(a[4]), peerPQPublicKey: unhex(a[5]))
    save(st, a[6])
case "decpk":       // decpk <arquivo> <bloco> <sementeDaMinhaPréChave>
    var st = load(a[2])
    do {
        let p = try DoubleRatchet.decrypt(a[3], state: &st, prekeySeed: unhex(a[4]))
        save(st, a[2]); print(String(decoding: p, as: UTF8.self))
    } catch { print("ERR \(error)"); exit(2) }
#endif
default: exit(9)
}
