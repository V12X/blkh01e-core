import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Keystore de teste em DUAS camadas, como o do aparelho: uma clássica (aqui, simétrica, com um
/// marcador na frente) e, quando `pq` existe, a camada pós-quântica por fora. Ligar `pq` depois de
/// gravar envelopes reproduz a atualização do app: os embrulhos antigos seguem abrindo e
/// `upgraded` os cobre.
@available(iOS 26.0, macOS 26.0, *)
final class LayeredTestKeystore: DeviceKeystore {
    static let classicalMarker: UInt8 = 0x53
    let classical = SoftwareDeviceKeystore()
    var pq: MLKEM768.PrivateKey?
    /// Falha a n-ésima chamada de `upgraded` (1 = a primeira). 0 = nunca.
    var failUpgradeAt = 0
    private(set) var upgradeCalls = 0
    /// Como o keystore do app: um embrulho de marcador desconhecido (gravado por uma versão mais
    /// nova) não é coberto (`upgraded` devolve `nil`) e, ao abrir, é INDISPONIBILIDADE — não
    /// material errado.
    var strictMarkers = false
    /// Um keystore que mudou o formato do `wrap` mas não sabe cobrir o que já estava gravado.
    var cannotUpgrade = false

    init(pq: Bool) throws { self.pq = pq ? try MLKEM768.PrivateKey.generate() : nil }

    func wrap(_ data: Data) throws -> Data {
        let c = Data([Self.classicalMarker]) + (try classical.wrap(data))
        guard let pq else { return c }
        return try DeviceHybridWrap.seal(c, to: pq.publicKey)
    }

    func unwrap(_ data: Data) throws -> Data {
        var c = data
        if DeviceHybridWrap.isHybrid(data) {
            guard let pq else { throw DeviceKeystoreError.authenticationUnavailable }
            do { c = try DeviceHybridWrap.open(data, with: pq) } catch { throw DeviceKeystoreError.corrupted }
        }
        guard c.first == Self.classicalMarker else {
            throw strictMarkers ? DeviceKeystoreError.authenticationUnavailable : DeviceKeystoreError.corrupted
        }
        return try classical.unwrap(Data(c.dropFirst()))
    }

    func upgraded(_ wrapped: Data) throws -> Data? {
        upgradeCalls += 1
        if upgradeCalls == failUpgradeAt { throw DeviceKeystoreError.authenticationUnavailable }
        if cannotUpgrade { return nil }
        guard let pq, !DeviceHybridWrap.isHybrid(wrapped) else { return nil }
        if strictMarkers, wrapped.first != Self.classicalMarker { return nil }
        return try DeviceHybridWrap.seal(wrapped, to: pq.publicKey)
    }
}

/// Keystore que não embrulha nada: para um vetor fixo da impressão digital do envelope.
final class TransparentKeystore: DeviceKeystore {
    func wrap(_ data: Data) throws -> Data { data }
    func unwrap(_ data: Data) throws -> Data { data }
}

@available(iOS 26.0, macOS 26.0, *)
final class DeviceHybridWrapTests: XCTestCase {
    private let fast = KDFParams.testFast()

    // MARK: Formato

    func testRoundTrip_andSizes() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        XCTAssertEqual(sk.publicKey.rawRepresentation.count, DeviceHybridWrap.publicKeyLength)
        for n in [0, 1, 60, 200, 5000] {
            let classical = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 7) })
            let blob = try DeviceHybridWrap.seal(classical, to: sk.publicKey)
            XCTAssertEqual(blob.count, DeviceHybridWrap.overhead + n)
            XCTAssertEqual(blob[0], 0x48)
            XCTAssertEqual(blob[1], 1)
            XCTAssertTrue(DeviceHybridWrap.isHybrid(blob))
            XCTAssertEqual(try DeviceHybridWrap.open(blob, with: sk), classical)
        }
    }

    func testOpen_acceptsASliceWithNonZeroIndices() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        let classical = Data("embrulho classico".utf8)
        let blob = try DeviceHybridWrap.seal(classical, to: sk.publicKey)
        let padded = Data([9, 9, 9]) + blob
        let slice = padded[3...]
        XCTAssertTrue(DeviceHybridWrap.isHybrid(slice))
        XCTAssertEqual(try DeviceHybridWrap.open(slice, with: sk), classical)
    }

    func testTwoSeals_ofTheSameContent_differ() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        let c = Data(repeating: 0xAB, count: 80)
        XCTAssertNotEqual(try DeviceHybridWrap.seal(c, to: sk.publicKey),
                          try DeviceHybridWrap.seal(c, to: sk.publicKey))
    }

    func testAnotherKey_doesNotOpen() throws {
        let a = try MLKEM768.PrivateKey.generate(), b = try MLKEM768.PrivateKey.generate()
        let blob = try DeviceHybridWrap.seal(Data(repeating: 1, count: 80), to: a.publicKey)
        XCTAssertThrowsError(try DeviceHybridWrap.open(blob, with: b)) {
            XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .authentication)
        }
    }

    /// Um bit trocado em QUALQUER byte do blob impede a abertura: cabeçalho, texto cifrado do KEM,
    /// nonce, corpo e tag.
    func testAnyFlippedByte_isRejected() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        let classical = Data((0..<70).map { UInt8($0) })
        let blob = try DeviceHybridWrap.seal(classical, to: sk.publicKey)
        for i in 0..<blob.count {
            var bad = blob
            bad[i] ^= 0x01
            XCTAssertThrowsError(try DeviceHybridWrap.open(bad, with: sk), "byte \(i)") { e in
                let expected: DeviceHybridWrap.HybridError = i < 2 ? .malformed : .authentication
                XCTAssertEqual(e as? DeviceHybridWrap.HybridError, expected, "byte \(i)")
            }
        }
    }

    func testTruncatedOrForeignBlob_isMalformed() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        let blob = try DeviceHybridWrap.seal(Data(), to: sk.publicKey)
        XCTAssertEqual(blob.count, DeviceHybridWrap.overhead)
        for bad in [Data(), Data([0x48]), Data([0x48, 1]), blob.dropLast(), Data([0x53]) + blob.dropFirst(),
                    Data([0x48, 2]) + blob.dropFirst(2)] {
            XCTAssertFalse(DeviceHybridWrap.isHybrid(bad))
            XCTAssertThrowsError(try DeviceHybridWrap.open(bad, with: sk)) {
                XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .malformed)
            }
        }
    }

    func testKeyHolderFailure_isKeyUnavailable_andBadSizesAreRefused() throws {
        struct Boom: Error {}
        XCTAssertThrowsError(try DeviceHybridWrap.seal(Data([1])) { throw Boom() }) {
            XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .keyUnavailable)
        }
        // Quem guarda a chave devolveu um texto cifrado de outro tamanho: recusado, nada é selado.
        XCTAssertThrowsError(try DeviceHybridWrap.seal(Data([1])) {
            (SymmetricKey(size: .bits256), Data(repeating: 0, count: 1087))
        }) { XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .keyUnavailable) }
        XCTAssertThrowsError(try DeviceHybridWrap.seal(Data([1])) {
            (SymmetricKey(size: .bits128), Data(repeating: 0, count: 1088))
        }) { XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .keyUnavailable) }

        let sk = try MLKEM768.PrivateKey.generate()
        let blob = try DeviceHybridWrap.seal(Data([1]), to: sk.publicKey)
        XCTAssertThrowsError(try DeviceHybridWrap.open(blob) { _ in throw Boom() }) {
            XCTAssertEqual($0 as? DeviceHybridWrap.HybridError, .keyUnavailable)
        }
    }

    /// O segredo do KEM não é a chave do AEAD: passa pelo HKDF com o texto cifrado como salt e o
    /// rótulo da camada. Refaz a derivação por fora e abre o corpo à mão.
    func testKeyDerivation_isTheDocumentedOne() throws {
        let sk = try MLKEM768.PrivateKey.generate()
        let classical = Data("conteudo".utf8)
        let blob = try DeviceHybridWrap.seal(classical, to: sk.publicKey)
        let ct = blob.subdata(in: 2..<1090)
        let ss = try sk.decapsulate(ct)
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: ss, salt: ct,
                                       info: Data("BLKH01E/device-pq-v1".utf8), outputByteCount: 32)
        let box = try ChaChaPoly.SealedBox(combined: blob.subdata(in: 1090..<blob.count))
        XCTAssertEqual(try ChaChaPoly.open(box, using: k, authenticating: blob.subdata(in: 0..<1090)), classical)
        // E o segredo cru, sem o HKDF, não abre.
        XCTAssertThrowsError(try ChaChaPoly.open(box, using: ss, authenticating: blob.subdata(in: 0..<1090)))
    }

    /// Vetores CONGELADOS (`Tools/device-pq-vectors.json`): um blob gravado por este núcleo e um
    /// gravado pelo verificador independente em Python. Se este teste quebrar, o formato mudou —
    /// e um cofre gravado antes deixaria de abrir.
    func testFrozenVectors_stillOpen() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Tools/device-pq-vectors.json")
        let v = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: String])
        func b64(_ k: String) throws -> Data { try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(v[k]))) }
        let sk = try MLKEM768.PrivateKey(seedRepresentation: try b64("seed"), publicKey: nil)
        XCTAssertEqual(SHA256.hash(data: sk.publicKey.rawRepresentation).map { String(format: "%02x", $0) }.joined(),
                       v["publicKeySHA256"])
        let classical = try b64("classical")
        XCTAssertEqual(classical.count, 98)
        for name in ["blobSwift", "blobPython"] {
            let blob = try b64(name)
            XCTAssertEqual(blob.count, DeviceHybridWrap.overhead + classical.count, name)
            XCTAssertEqual(try DeviceHybridWrap.open(blob, with: sk), classical, name)
        }
    }

    // MARK: Envelope do cofre: atualização sem código

    func testUpgrade_coversEverySlot_withoutThePassword_andBothVaultsStillOpen() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (created, _) = try vault.create(password: "real", kdf: fast)
        let (old, _) = try vault.setDecoy(envelope: created, password: "real", decoyPassword: "falso")
        XCTAssertTrue(old.slots.allSatisfy { !DeviceHybridWrap.isHybrid($0) })
        let digestBefore = try XCTUnwrap(vault.contentDigest(of: old))

        ks.pq = try MLKEM768.PrivateKey.generate()            // o app atualizou
        let new = try XCTUnwrap(try vault.upgradingDeviceLayer(old))
        XCTAssertTrue(new.slots.allSatisfy { DeviceHybridWrap.isHybrid($0) })
        XCTAssertEqual(new.slots.map(\.count), old.slots.map { $0.count + DeviceHybridWrap.overhead })
        XCTAssertEqual(Set(new.slots.map(\.count)).count, 1, "slots do mesmo tamanho: nada os distingue")
        XCTAssertEqual(new.version, old.version)
        XCTAssertEqual(new.salt, old.salt)

        XCTAssertNoThrow(try vault.open(envelope: new, password: "real"))
        XCTAssertNoThrow(try vault.open(envelope: new, password: "falso"))
        XCTAssertThrowsError(try vault.open(envelope: new, password: "outra"))
        XCTAssertEqual(vault.contentDigest(of: new), digestBefore, "a identidade não depende do embrulho")
        XCTAssertNil(try vault.upgradingDeviceLayer(new), "segunda vez: nada a fazer")
    }

    func testUpgrade_ofEnvelopeBytes_roundTrips_andGarbageIsLeftAlone() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        let bytes = try vault.encodeEnvelope(env)
        XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: bytes), "sem camada nova, nada muda")
        ks.pq = try MLKEM768.PrivateKey.generate()
        let newer = try XCTUnwrap(try vault.upgradingDeviceLayer(envelopeData: bytes))
        XCTAssertNoThrow(try vault.open(fromEnvelopeData: newer, password: "real"))
        XCTAssertEqual(vault.contentDigest(ofEnvelopeData: newer), vault.contentDigest(ofEnvelopeData: bytes))
        XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: Data("nao e um envelope".utf8)))
        XCTAssertNil(vault.contentDigest(ofEnvelopeData: Data("nao e um envelope".utf8)))
    }

    /// Se um slot não puder ser atualizado, NENHUM é: não sobra envelope com formatos misturados.
    func testUpgrade_isAllOrNothing() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        ks.pq = try MLKEM768.PrivateKey.generate()
        for failAt in 1...VaultEnvelope.slotCount {
            ks.failUpgradeAt = ks.upgradeCalls + failAt      // a n-ésima chamada desta passada
            XCTAssertThrowsError(try vault.upgradingDeviceLayer(env), "falha no slot \(failAt)")
        }
        ks.failUpgradeAt = 0
        XCTAssertNotNil(try vault.upgradingDeviceLayer(env))
    }

    /// Envelope com um slot já coberto e outro não (uma atualização que parou no meio de uma
    /// versão antiga do app, por exemplo): a passada seguinte iguala os dois.
    func testUpgrade_normalizesAMixedEnvelope() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (old, _) = try vault.create(password: "real", kdf: fast)
        ks.pq = try MLKEM768.PrivateKey.generate()
        var mixed = old
        mixed.slots[0] = try XCTUnwrap(try ks.upgraded(old.slots[0]))
        XCTAssertNotEqual(DeviceHybridWrap.isHybrid(mixed.slots[0]), DeviceHybridWrap.isHybrid(mixed.slots[1]))
        let fixed = try XCTUnwrap(try vault.upgradingDeviceLayer(mixed))
        XCTAssertTrue(fixed.slots.allSatisfy { DeviceHybridWrap.isHybrid($0) })
        XCTAssertEqual(fixed.slots[0], mixed.slots[0], "o que já estava coberto não é coberto de novo")
        XCTAssertNoThrow(try vault.open(envelope: fixed, password: "real"))
    }

    func testNewEnvelopes_areBornHybrid_andWithoutTheKeyNothingOpens() throws {
        let ks = try LayeredTestKeystore(pq: true)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        XCTAssertTrue(env.slots.allSatisfy { DeviceHybridWrap.isHybrid($0) })
        XCTAssertNil(try vault.upgradingDeviceLayer(env))
        XCTAssertNoThrow(try vault.open(envelope: env, password: "real"))

        // Outra chave pós-quântica (outro aparelho): o código certo não abre.
        ks.pq = try MLKEM768.PrivateKey.generate()
        XCTAssertThrowsError(try vault.open(envelope: env, password: "real")) {
            XCTAssertEqual($0 as? VaultError, .wrongPasswordOrNoVault)
        }
        // Chave pós-quântica ausente: é indisponibilidade do aparelho, não "código errado".
        ks.pq = nil
        XCTAssertThrowsError(try vault.open(envelope: env, password: "real")) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
        XCTAssertNil(vault.contentDigest(of: env))
    }

    // MARK: Identidade do envelope

    func testContentDigest_changesWhenASlotIsRewritten_andOnlyThen() throws {
        let ks = try LayeredTestKeystore(pq: true)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        let d = try XCTUnwrap(vault.contentDigest(of: env))
        XCTAssertEqual(d.count, 32)
        XCTAssertEqual(vault.contentDigest(of: env), d)

        let changed = try vault.changePassword(envelope: env, oldPassword: "real", newPassword: "nova", kdf: fast)
        XCTAssertNotEqual(vault.contentDigest(of: changed), d)
        let (withDecoy, _) = try vault.setDecoy(envelope: env, password: "real", decoyPassword: "falso")
        XCTAssertNotEqual(vault.contentDigest(of: withDecoy), d)
        var swapped = env
        swapped.slots.swapAt(0, 1)
        XCTAssertNotEqual(vault.contentDigest(of: swapped), d, "a ordem dos slots entra na conta")
        let (other, _) = try vault.create(password: "real", kdf: fast)
        XCTAssertNotEqual(vault.contentDigest(of: other), d)

        // Um keystore sem `upgraded` próprio (o padrão do protocolo) nunca muda nada.
        let plain = Vault(device: SoftwareDeviceKeystore())
        let (e2, _) = try plain.create(password: "real", kdf: fast)
        XCTAssertNil(try plain.upgradingDeviceLayer(e2))
    }

    /// A impressão digital cobre os parâmetros (versão, KDF, salt), a contagem de slots e o
    /// conteúdo de cada um; um slot que o aparelho não abre a deixa sem valor (`nil`), nunca
    /// "igual a vazio".
    func testContentDigest_bindsParametersAndSlotCount_andIsNilWhenASlotDoesNotOpen() throws {
        let ks = try LayeredTestKeystore(pq: true)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        let d = try XCTUnwrap(vault.contentDigest(of: env))

        var otherSalt = env; otherSalt.salt[0] ^= 1
        XCTAssertNotEqual(vault.contentDigest(of: otherSalt), d)
        var otherOps = env; otherOps.kdf.opsLimit += 1
        XCTAssertNotEqual(vault.contentDigest(of: otherOps), d)
        var otherMem = env; otherMem.kdf.memLimit += 1
        XCTAssertNotEqual(vault.contentDigest(of: otherMem), d)
        var otherVersion = env; otherVersion.version += 1
        XCTAssertNotEqual(vault.contentDigest(of: otherVersion), d)
        var three = env; three.slots.append(env.slots[0])
        XCTAssertNotEqual(vault.contentDigest(of: three), d)
        var one = env; one.slots.removeLast()
        XCTAssertNotEqual(vault.contentDigest(of: one), d)

        for i in env.slots.indices {
            var broken = env
            var bytes = broken.slots[i]; bytes[bytes.count - 1] ^= 1; broken.slots[i] = bytes
            XCTAssertNil(vault.contentDigest(of: broken), "slot \(i) não abre no aparelho")
        }
        // Reembrulhar o MESMO conteúdo não muda a impressão; selar de novo (código igual) muda.
        var rewrapped = env
        rewrapped.slots = try env.slots.map { try ks.wrap(try ks.unwrap($0)) }
        XCTAssertNotEqual(rewrapped.slots, env.slots)
        XCTAssertEqual(vault.contentDigest(of: rewrapped), d)
        let again = try vault.changePassword(envelope: env, oldPassword: "real", newPassword: "real", kdf: fast)
        XCTAssertNotEqual(vault.contentDigest(of: again), d)
    }

    /// Vetor fixo, conferido por fora (hashlib): rótulo de domínio, prefixos de comprimento e
    /// contagem de slots fazem parte da conta. A marca de dono da recuperação é gravada com este
    /// valor — mudar a conta invalidaria todas as marcas já gravadas.
    func testContentDigest_frozenVector() throws {
        let env = VaultEnvelope(version: 2, kdf: KDFParams(opsLimit: 3, memLimit: 67_108_864, algorithm: 1),
                                salt: Array(0..<16),
                                slots: [Data(repeating: 0xAA, count: 48), Data(repeating: 0xBB, count: 48)])
        let d = try XCTUnwrap(Vault(device: TransparentKeystore()).contentDigest(of: env))
        XCTAssertEqual(d.map { String(format: "%02x", $0) }.joined(), "357cf76d0ca93938faf9be5f9cc7da7fe19d65e83f813492af67037794003795")
    }

    // MARK: Regravar um slot nunca deixa o envelope em dois formatos

    private func slotIndex(_ vault: Vault, _ env: VaultEnvelope, opening password: String) -> Int? {
        for i in env.slots.indices {
            var only = env
            for j in only.slots.indices where j != i { only.slots[j] = Data() }
            if (try? vault.open(envelope: only, password: password)) != nil { return i }
        }
        return nil
    }

    /// Envelope gravado antes da camada, e a chave passa a existir sem a passada de abertura ter
    /// coberto o arquivo (falhou, foi pulada). Trocar o código ou criar o cofre falso regrava UM
    /// slot — e o outro tem de sair coberto junto. Um slot novo ao lado de um antigo provaria, a
    /// quem recebeu o código do falso, que existe outro cofre.
    func testSingleSlotRewrite_onAnEnvelopeNotYetCovered_coversTheOtherSlotToo() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (created, _) = try vault.create(password: "real", kdf: fast)
        ks.pq = try MLKEM768.PrivateKey.generate()

        let (withDecoy, _) = try vault.setDecoy(envelope: created, password: "real", decoyPassword: "falso")
        XCTAssertTrue(withDecoy.slots.allSatisfy { DeviceHybridWrap.isHybrid($0) })
        XCTAssertEqual(Set(withDecoy.slots.map(\.count)).count, 1)
        XCTAssertNoThrow(try vault.open(envelope: withDecoy, password: "real"))
        XCTAssertNoThrow(try vault.open(envelope: withDecoy, password: "falso"))

        let ks2 = try LayeredTestKeystore(pq: false)
        let v2 = Vault(device: ks2)
        let (c2, _) = try v2.create(password: "real", kdf: fast)
        let (both, _) = try v2.setDecoy(envelope: c2, password: "real", decoyPassword: "falso")
        ks2.pq = try MLKEM768.PrivateKey.generate()
        let changed = try v2.changePassword(envelope: both, oldPassword: "real", newPassword: "nova", kdf: fast)
        XCTAssertTrue(changed.slots.allSatisfy { DeviceHybridWrap.isHybrid($0) })
        XCTAssertEqual(Set(changed.slots.map(\.count)).count, 1)
        XCTAssertNoThrow(try v2.open(envelope: changed, password: "nova"))
        XCTAssertNoThrow(try v2.open(envelope: changed, password: "falso"))
        XCTAssertThrowsError(try v2.open(envelope: changed, password: "real"))
    }

    /// Se o outro slot não puder ser coberto agora, a operação inteira falha como dispositivo
    /// indisponível — nada sai pela metade.
    func testSingleSlotRewrite_failsWhole_whenTheOtherSlotCannotFollow() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (created, _) = try vault.create(password: "real", kdf: fast)
        let (both, _) = try vault.setDecoy(envelope: created, password: "real", decoyPassword: "falso")
        ks.pq = try MLKEM768.PrivateKey.generate()
        ks.failUpgradeAt = ks.upgradeCalls + 1
        XCTAssertThrowsError(try vault.changePassword(envelope: both, oldPassword: "real", newPassword: "nova", kdf: fast)) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
        ks.failUpgradeAt = ks.upgradeCalls + 1
        XCTAssertThrowsError(try vault.setDecoy(envelope: created, password: "real", decoyPassword: "outro")) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
    }

    /// Keystore que passou a gravar num formato novo e não cobre o que já estava no disco: o slot
    /// regravado sairia de outro tamanho. A operação falha e nada é gravado — melhor não trocar o
    /// código agora do que denunciar o outro cofre.
    func testSingleSlotRewrite_refusesToLeaveTwoSizes_whenTheKeystoreCannotEvenThemUp() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (created, _) = try vault.create(password: "real", kdf: fast)
        let (both, _) = try vault.setDecoy(envelope: created, password: "real", decoyPassword: "falso")
        ks.pq = try MLKEM768.PrivateKey.generate()
        ks.cannotUpgrade = true
        XCTAssertThrowsError(try vault.changePassword(envelope: both, oldPassword: "real", newPassword: "nova", kdf: fast)) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
        XCTAssertThrowsError(try vault.setDecoy(envelope: created, password: "real", decoyPassword: "outro")) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
        ks.cannotUpgrade = false
        XCTAssertNoThrow(try vault.changePassword(envelope: both, oldPassword: "real", newPassword: "nova", kdf: fast))
    }

    /// Um slot de marcador desconhecido (gravado por um app mais novo) que o keystore não cobre:
    /// cobrir só o outro deixaria tamanhos diferentes. Nada muda.
    func testUpgrade_refusesAMixedResult_whenASlotIsNotRecognised() throws {
        let ks = try LayeredTestKeystore(pq: false)
        ks.strictMarkers = true
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        ks.pq = try MLKEM768.PrivateKey.generate()
        for i in env.slots.indices {
            var odd = env
            odd.slots[i] = Data([0x99]) + odd.slots[i].dropFirst()
            XCTAssertThrowsError(try vault.upgradingDeviceLayer(odd)) {
                XCTAssertEqual($0 as? VaultError, .corrupted)
            }
            XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: Data("x".utf8)))
            XCTAssertThrowsError(try vault.upgradingDeviceLayer(envelopeData: try vault.encodeEnvelope(odd)))
        }
        var allOdd = env
        allOdd.slots = allOdd.slots.map { Data([0x99]) + $0.dropFirst() }
        XCTAssertNil(try vault.upgradingDeviceLayer(allOdd), "nenhum slot reconhecido: nada a fazer")
    }

    /// Envelope de uma versão que este núcleo não abre, com outra contagem de slots, ou com um
    /// campo que ele não conhece: fica como está (regravar apagaria o que não entendemos).
    func testUpgrade_leavesAloneWhatThisVersionDoesNotUnderstand() throws {
        let ks = try LayeredTestKeystore(pq: false)
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "real", kdf: fast)
        ks.pq = try MLKEM768.PrivateKey.generate()
        let bytes = try vault.encodeEnvelope(env)
        XCTAssertNotNil(try vault.upgradingDeviceLayer(envelopeData: bytes), "o envelope normal é coberto")

        var future = env; future.version = Vault.currentVersion + 1
        XCTAssertNil(try vault.upgradingDeviceLayer(future))
        XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: try vault.encodeEnvelope(future)))
        var three = env; three.slots.append(env.slots[0])
        XCTAssertNil(try vault.upgradingDeviceLayer(three))
        var one = env; one.slots.removeLast()
        XCTAssertNil(try vault.upgradingDeviceLayer(one))

        var obj = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        obj["campoNovo"] = "algo que um app mais novo gravou"
        XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: try JSONSerialization.data(withJSONObject: obj)))
        var kdf = try XCTUnwrap(obj["kdf"] as? [String: Any])
        obj["campoNovo"] = nil
        kdf["parametroNovo"] = 7
        obj["kdf"] = kdf
        XCTAssertNil(try vault.upgradingDeviceLayer(envelopeData: try JSONSerialization.data(withJSONObject: obj)))
        // Só a ordem das chaves e os espaços mudam: é o mesmo envelope, e é coberto.
        let pretty = try JSONSerialization.data(withJSONObject: try JSONSerialization.jsonObject(with: bytes),
                                                options: [.prettyPrinted, .sortedKeys])
        XCTAssertNotEqual(pretty, bytes)
        XCTAssertNotNil(try vault.upgradingDeviceLayer(envelopeData: pretty))
    }

    /// "Dispositivo indisponível" nunca depende de o código estar certo — também ao trocar o
    /// código e ao criar o cofre falso. Com o slot que casa na frente e um slot de marcador
    /// desconhecido atrás, parar no primeiro que casa daria sucesso ao código certo e
    /// "indisponível" ao errado.
    func testUnavailableSlot_givesTheSameAnswerForAnyCode_onEveryPath() throws {
        let ks = try LayeredTestKeystore(pq: true)
        let vault = Vault(device: ks)
        var (env, _) = try vault.create(password: "11111111", kdf: fast)
        // O slot que o código abre vai para a FRENTE: é a posição em que parar no primeiro que
        // casa esconderia o slot indisponível de trás.
        let realIdx = try XCTUnwrap(slotIndex(vault, env, opening: "11111111"))
        if realIdx == 1 { env.slots.swapAt(0, 1) }
        XCTAssertEqual(slotIndex(vault, env, opening: "11111111"), 0)
        ks.strictMarkers = true
        var inner = try DeviceHybridWrap.open(env.slots[1], with: try XCTUnwrap(ks.pq))
        inner[0] = 0x99
        env.slots[1] = try DeviceHybridWrap.seal(inner, to: try XCTUnwrap(ks.pq).publicKey)

        for code in ["11111111", "00000000"] {
            XCTAssertThrowsError(try vault.open(envelope: env, password: code)) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable, "open, código \(code)")
            }
            XCTAssertThrowsError(try vault.changePassword(envelope: env, oldPassword: code,
                                                          newPassword: "22222222", kdf: fast)) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable, "changePassword, código \(code)")
            }
            XCTAssertThrowsError(try vault.setDecoy(envelope: env, password: code, decoyPassword: "33333333")) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable, "setDecoy, código \(code)")
            }
        }
    }

    /// Keystore que muda de formato ENTRE os dois embrulhos de um envelope novo (uma camada que
    /// passa a valer no meio da operação): criar, ativar a recuperação e recuperar falham inteiros
    /// em vez de entregar um envelope com slots de tamanhos diferentes.
    func testNewEnvelope_isNeverBornWithTwoSizes() throws {
        final class Flipping: DeviceKeystore {
            let inner: LayeredTestKeystore
            let key: MLKEM768.PrivateKey
            var wraps = 0
            var flipAt = 0            // o n-ésimo `wrap` em diante sai coberto (0 = nunca)
            init() throws { inner = try LayeredTestKeystore(pq: false); key = try MLKEM768.PrivateKey.generate() }
            func wrap(_ data: Data) throws -> Data {
                wraps += 1
                if flipAt > 0, wraps >= flipAt { inner.pq = key }
                return try inner.wrap(data)
            }
            func unwrap(_ data: Data) throws -> Data { try inner.unwrap(data) }
        }
        let ks = try Flipping()
        let vault = Vault(device: ks)
        ks.flipAt = 2
        XCTAssertThrowsError(try vault.create(password: "real", kdf: fast)) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
        // Formato estável (todo coberto, a partir daqui): tudo volta a funcionar.
        let (env, _) = try vault.create(password: "real", kdf: fast)
        XCTAssertEqual(Set(env.slots.map(\.count)).count, 1)
        XCTAssertNoThrow(try vault.addRecovery(envelope: env, password: "real", recoveryPhrase: "frase", kdf: fast))
        // E um keystore que volta a mudar no meio de `addRecovery` / `recover`:
        let ks2 = try Flipping()
        let v2 = Vault(device: ks2)
        let (e2, _) = try v2.create(password: "real", kdf: fast)
        let rec = try v2.addRecovery(envelope: e2, password: "real", recoveryPhrase: "frase", kdf: fast)
        ks2.flipAt = ks2.wraps + 2
        XCTAssertThrowsError(try v2.recover(recoveryEnvelope: rec, phrase: "frase", newPassword: "nova", kdf: fast)) {
            XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
        }
    }

    /// Um erro que o keystore não classificou (não é `DeviceKeystoreError`) é indisponibilidade em
    /// todo caminho, para o código certo e para o errado. Tratado como "slot que não abre", viraria
    /// código errado, que conta como tentativa.
    func testUnclassifiedKeystoreError_isUnavailable_notWrongCode() throws {
        final class Odd: DeviceKeystore {
            struct Whatever: Error {}
            let inner = SoftwareDeviceKeystore()
            var failing = false
            func wrap(_ data: Data) throws -> Data { try inner.wrap(data) }
            func unwrap(_ data: Data) throws -> Data {
                if failing { throw Whatever() }
                return try inner.unwrap(data)
            }
        }
        let ks = Odd()
        let vault = Vault(device: ks)
        let (env, _) = try vault.create(password: "11111111", kdf: fast)
        ks.failing = true
        for code in ["11111111", "00000000"] {
            XCTAssertThrowsError(try vault.open(envelope: env, password: code)) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
            }
            XCTAssertThrowsError(try vault.changePassword(envelope: env, oldPassword: code, newPassword: "22222222", kdf: fast)) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
            }
            XCTAssertThrowsError(try vault.setDecoy(envelope: env, password: code, decoyPassword: "33333333")) {
                XCTAssertEqual($0 as? VaultError, .deviceAuthUnavailable)
            }
        }
        XCTAssertNil(vault.contentDigest(of: env))
    }
}
