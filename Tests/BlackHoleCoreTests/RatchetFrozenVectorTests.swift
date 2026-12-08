import XCTest
import CryptoKit
@testable import BlackHoleCore

/// Vetores CONGELADOS do ratchet, feitos pelo verificador INDEPENDENTE (Tools/ratchet_pq_check.py
/// vectors), não por este código: se um deles deixar de abrir, o formato de fio do ratchet mudou —
/// e isso brica conversa em andamento. NUNCA "conserte" regenerando a fixture.
///
/// O Swift é sempre o RESPONDEDOR (o par de ratchet inicial dele é a própria identidade, então o
/// estado de partida é determinístico) e abre blocos escritos em Python:
///   v1     — fio clássico, como a 1.8.0 já falava (que até aqui não tinha vetor congelado);
///   v1ext  — v1 com a pública X-Wing na área de extensão do padding;
///   v2     — cabeçalho com texto cifrado do KEM e passo de raiz elevado (HKDF de DH ‖ ss).
final class RatchetFrozenVectorTests: XCTestCase {

    private func hex(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2); var i = s.startIndex
        while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
        return d
    }
    private func text(_ block: String, _ st: inout RatchetState) throws -> String {
        String(decoding: try DoubleRatchet.decrypt(block, state: &st), as: UTF8.self)
    }

    private static let responderSK = "0b502120342c3cd2cb5bafce6da3ab6edd0b7dbd501ffb9bcbb843e33418a884"
    private static let responderPK = "b7d9dcdda4856de25180692712138aedf4e65f53216bc8efce8e85bc69e1fc0e"
    private static let initiatorPK = "b9ce4950ded8216188973d3d0d173de63c8a3d1227a5a522f22341f4c27d5c48"
    private static let responderSeed = "9e8d548101cdaa4514c6cc4b22d3bf8f158c6c1d3d00c788cfbf62469414fcbf"

    private func responder(postQuantum: Bool, pqSeed: Data? = nil, peerPQ: Data? = nil) throws -> RatchetState {
        try DoubleRatchet.initialize(identityPrivateKey: hex(Self.responderSK), identityPublicKey: hex(Self.responderPK),
                                     peerIdentityPublicKey: hex(Self.initiatorPK), postQuantum: postQuantum,
                                     pqSeed: pqSeed, peerPQPublicKey: peerPQ)
    }

    /// Fio v1 clássico. Roda em qualquer sistema (não depende do X-Wing).
    func testFrozenV1_classicChain_stillDecrypts() throws {
        for pq in [false, true] {                             // o caminho novo não pode mudar a leitura do v1
            var r = try responder(postQuantum: pq)
            XCTAssertEqual(try text(Self.v1[1], &r), "segunda da cadeia")           // fora de ordem
            XCTAssertEqual(try text(Self.v1[0], &r), "ratchet v1 congelado 🕳️")
            XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .classical)
        }
    }

    /// v1 com extensão: um leitor clássico abre e ignora; um leitor novo abre, lê a chave e eleva.
    func testFrozenV1Ext_readByClassicAndByNew() throws {
        var classic = try responder(postQuantum: false)
        XCTAssertEqual(try text(Self.v1ext[0], &classic), "v1 com chave X-Wing na área de extensão")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(classic), .classical)

        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
        var modern = try responder(postQuantum: true)
        XCTAssertEqual(try text(Self.v1ext[0], &modern), "v1 com chave X-Wing na área de extensão")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(modern), .outbound, "leu a chave anunciada e elevou na resposta")
        XCTAssertNotNil(modern.pqCt)
    }

    /// Fio v2: a 1ª mensagem já vem elevada (chaves trocadas no pareamento).
    func testFrozenV2_elevatedChain_stillDecrypts() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
        // A pública do iniciador não cabe aqui como literal útil: só o Python a tem inteira. O
        // respondedor não precisa dela para ABRIR — só da própria semente.
        var r = try responder(postQuantum: true, pqSeed: hex(Self.responderSeed))
        XCTAssertTrue(Self.v2[0].hasPrefix("BLKH01E.2."))
        XCTAssertEqual(try text(Self.v2[1], &r), "segunda da cadeia elevada")       // fora de ordem
        XCTAssertEqual(try text(Self.v2[0], &r), "ratchet v2 congelado, elevado desde a 1ª")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        XCTAssertNil(r.pqSeed)

        // Semente errada → não abre (o segredo do KEM é parte da chave, não enfeite).
        var wrong = try responder(postQuantum: true, pqSeed: Data(repeating: 9, count: 32))
        XCTAssertThrowsError(try text(Self.v2[0], &wrong)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
    }

    // MARK: - Pré-chave (1.11.0)

    /// O iniciador (Python) conhecia a pré-chave do respondedor: a primeira leva já vem em v2,
    /// encapsulada para a chave ESTÁTICA, e leva o anúncio 0x01 de uma chave efêmera. O respondedor
    /// nasce sem nada de pós-quântico no estado e entrega a semente na decifragem. Fixa que isso é
    /// o MESMO fio v2 de sempre — não há formato novo.
    func testFrozenPrekey_firstFlightOpensWithTheSeedGivenAtDecrypt() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
        let seed = hex(Self.responderSeed)
        var blind = try responder(postQuantum: true)
        XCTAssertThrowsError(try text(Self.prekey[0], &blind)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }

        var r = try responder(postQuantum: true)
        XCTAssertTrue(Self.prekey.allSatisfy { $0.hasPrefix("BLKH01E.2.") })
        func open(_ b: String) throws -> String {
            String(decoding: try DoubleRatchet.decrypt(b, state: &r, prekeySeed: seed), as: UTF8.self)
        }
        XCTAssertEqual(try open(Self.prekey[1]), "segunda da primeira leva")       // fora de ordem
        XCTAssertEqual(try open(Self.prekey[0]), "pré-chave: elevada desde a 1ª, com chave efêmera anunciada")
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        XCTAssertNil(r.pqSeed, "a semente estática não entra no estado")
        XCTAssertEqual(r.pqSent, true, "leu a chave efêmera anunciada e já encapsulou para ela na resposta")
        XCTAssertNotNil(r.pqCt)
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r), 2)
    }

    // MARK: - Renovação (1.10.0)

    /// O Swift entra no MEIO de uma conversa: o estado abaixo foi exportado pelo verificador Python
    /// (uma conversa Python↔Python já elevada) e o bloco foi escrito por ele. Fixa o que a 1.10.0
    /// acrescentou ao fio: o registro 0x02 (`época u32 BE | pública`) e a cadeia de renovação
    /// (cabeçalho v2 e `HKDF(DH ‖ ss)` de novo, com a chave NOVA). Sem isto, trocar o tipo do
    /// registro, a ordem dos bytes da época ou a derivação nos dois lados ao mesmo tempo passava.
    func testFrozenRenewalAdvert_recordType02_epochAndKey() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
        var r = try JSONDecoder().decode(RatchetState.self, from: Data(Self.renewAdvertState.utf8))
        XCTAssertEqual(DoubleRatchet.postQuantumStatus(r), .established)
        XCTAssertNil(r.pqPeerPub)
        XCTAssertEqual(try text(Self.renewAdvertBlock, &r), "anúncio de renovação")
        XCTAssertEqual(r.pqPeerEpoch, 1, "época lida do registro")
        let pk = try XCTUnwrap(r.pqPeerPub, "a chave de renovação anunciada tinha de ficar pendente")
        XCTAssertEqual(pk.count, XWing.publicKeyLength)
        XCTAssertEqual(SHA256.hash(data: pk).map { String(format: "%02x", $0) }.joined(), "18ed0be758c723a5ca1419b25cd667127cae96e97c9cdfbc80021a5e8192f3fc")
    }

    func testFrozenRenewalChain_decapsulatesWithTheNewKey() throws {
        try XCTSkipUnless(XWing.isAvailable, "X-Wing exige iOS 26 / macOS 26")
        var r = try JSONDecoder().decode(RatchetState.self, from: Data(Self.renewCtState.utf8))
        XCTAssertNotNil(r.pqSeed, "premissa: há uma chave de renovação pendente")
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r), 2)
        XCTAssertTrue(Self.renewCtBlock.hasPrefix("BLKH01E.2."))
        XCTAssertEqual(try text(Self.renewCtBlock, &r), "cadeia de renovação, elevada de novo")
        XCTAssertEqual(DoubleRatchet.postQuantumMixCount(r), 2 + 1)
        XCTAssertNil(r.pqSeed, "usada e apagada")

        // Com outra semente pendente a cadeia não abre: é a chave NOVA que entra na raiz.
        var wrong = try JSONDecoder().decode(RatchetState.self, from: Data(Self.renewCtState.utf8))
        wrong.pqSeed = Data(repeating: 9, count: 32)
        XCTAssertThrowsError(try text(Self.renewCtBlock, &wrong)) { XCTAssertEqual($0 as? RatchetError, .undecryptable) }
    }

    private static let renewAdvertState = #"{"rootKey":"uXgjIr6Hw+/l1e5Rn1iEEoUCYZ7aSWVWr3PJ5m1+EWQ=","dhSelfPriv":"DtHuPIh9HR15/ZsELywO6IHnNiGxmtgsTDeRHQyr1ME=","dhSelfPub":"eoSDl+LwnWqmCZlWefd9mjhdbUdXphn6y1hoVeaIBWE=","sendN":1,"recvN":1,"prevN":1,"skipped":[],"dhRemote":"3mGdlr9DcruX6bivesIyh5sG8EHpwao3BZt34qGw01g=","sendCK":"KarCnL8WoQZFhlVsicPY7MAqD/2AaFysfM2hW7EocBg=","recvCK":"gyouSv9xVtFCoPjj2Syap3PwGN58KhcZNYBzmny7KGg=","pqSent":true,"pqRecv":true,"pqRecvChain":true,"pqTurns":2,"pqMixes":2,"pqMixedAt":1800000000,"pqEpoch":0,"pqPeerUsed":0}"#
    private static let renewAdvertBlock = "BLKH01E.1.QkhSMQHMK7z9w3SNfG7gjI2UHurS3qYuNCaqSQO33E_Z-YSeZAAAAAEAAAAAKAOxt4oh3Fr639BD5qb9tx1bfRsjNMUJhLxgEHpPIApdLaPqBZjSkEpqx4ueGfJcJ63XjNdS5PALJQBN2rxAVNeHgh_5lwfcIfLXWQ37JlCFLtW0w2uoYt3Tuo0BDplyV5aZtXEE4ElX17oHSYpm2TQBQo_xr163xU5Jh0gHn70Kd-fZSkIVyqKQ6MC1vS9Zzo0h0llgWhR6ONKv_SColrCZFOddWg61r3YzK3Yx9wIc93R2WHwQ4YTssDpOuzOpfP_HkPf2GDkflkwMtkc71IdDqZquXK4KfV2PRMWCOl4F66ykVgUosi5Q_8LRreEG7eqq4gYfaPBnyIDkOOnnMJVU5vDxGJl-pGpnXyFe05NLDk3rtEJOLps25TT7toWIjmwPfCqJ9ZzEGI9dqhTNfTOjaVy4N7h63blrr6NdCJiU2zRj3PTKHcVhk7wPKxiJWViiayzqkcN174Q5kkVD5k1YkLrmLRdw-19lRSLdAOwJrSTrTyPcRHqsJx4ZHrW74kHhcazhO7TwYBAnuENZThCmYJEVeHgMs9tvFIMlWdYBstqhn_ysLtbQqATuU4-rr14KoCUbVVgzvtLZcdkrOuk7Xe1-fU9vKbi_nlsx-ZIqv43ayJTijKT-4D6kX5vlyjb_4nF2M4zoNvhcti6vvHX3Kif5_BA-uxJubkJmPTq8FqTxvtCr2N-kcSz2lWAXib6K6bHeeFQODxkLDVCk-zT7-uQrm60j0bayEQvcvx3Bsc-5fa5OQkZ3-E7EvvwkWtOi33NC6ZVnWb9HUHRv-oazGyuE-NmtgmS_rSEvLONVttTfJx-IQirVJyMXoij6JU8G0HlZIemqu_ZI7KovSpcd9v5d-1DWxp92DSryGXb4KF9nFT6BL48Y8xJI1HpKBBMJUEjISKGuX-aOpBR7RgdjgwzPYa4nBOnvJBOMk16frE1jKa85yVsWjQpdBA3IkZnpV1QQrz_nyaPEUjDudLGpMBp_-muF4fPWywPEYXzXaHpJjSngFKrXkYb-vmMWkaa0mA3iV9WU1PTQel_GiqS37XfBsd7-W2zC5kS400pmO-OcUMUmiZrF30dlgsZc0tTs9Qz3m8hQwKGWC9BoLx_RJUbKGxdrsxvEhCxvFm_yrllOGk6rwGS20_F7modrJWswWexPIewPb8of8NWfZ6zTzixjF5fTwiVUI_yrpq3yWpNNTzmnD9pw2hsWoD1RtS-aaIKXIcoSF60VXw2gJvVb4HDoOGxsBJ_6GBuSjWztZOQxMVwJ2eFAtO8elH8AeruI7pgoes5wpNvbfbqehaWITCb3-taOYsE8Zq58UdVePkgybud8S9mtYZuFy-qDyq_PfuNwafvOwf_QYDP_ynLk-Fls-YlJ_xPBqlsAGRYiXnyftw23UCXbYzg2yFRIwHSi8RAZwRMtDCUCThPKRLxfa9a8lFhDFWdsGzBNqK6UbBrJx2YwWoopWkpEyIyIre2LNirGW0sTHlt82o0CrCFWCGJeV9QI7Aar_cc_eRGEeQ18C-caqLD5s4DJX9cFdl9WxKrIxBWr7HmmuGgFUBZ4lB1jPZIFgIO3iqJd8-0U6wP8TI_zOPu82tT6p2D_F2ZwfdViQXLJuyjIrAzlMgdBNtWnpllgmGsibn5pxfIi6IF6_LFLl_oyKw-GFPLQTpTRV_Akx-0pKP7_pKQBEA5FKzTTMR0yseLMx7199YKkr5LLii8zO4rlnKwSk67DBmscH-EWv_09s8BY9o983qwIf5BMiYHRsNCKC_nAlgwOZJy-Iew4v-Ahh_XGGKnhEtqRdjPxj3lnNpcPyDKfwb4776Z8b0O6oKmasEPt3Z9PINamCYbJ33911q5HrJ5Z8yLcWy3D19ZMYym8E059EzedFww9d7vCDGdSDO422gBMP_eI1z8wczPPlo2wpXfP99yfbv3b8vVNfqtvmYHNmgTaSH1RM14TyAmBl41aI1uMY8BtLfvVHtlTAazDN89X4szb-IeTB-qYBuJWr5AjYA_RQ3KcHHhWJN98RTgRdwp4ILLPVtI9a9ZLjHDVrU4FASl9Pp1UjjKlZIcs01b9_YzmJn6g5jGwg_rmGw"
    private static let renewCtState = #"{"rootKey":"U3+9DfkpRQJp3F1Dj2aEGVmd3hQc8oTa8FOBcrhnldo=","dhSelfPriv":"NYg1dDS2Zqn1Ywy3skJC0xNWV+GuBOOx8/E7nFOy8YY=","dhSelfPub":"/Nrwx9e0dkDh/8OCL1N5AjgH2fpiW0fTmskkS0NbLjY=","sendN":1,"recvN":1,"prevN":1,"skipped":[],"dhRemote":"f9luLkubHh0N/BTqgie6VqP/75H+z6oQd8kKkT8gWT8=","sendCK":"MxbVbGfsEyqUQsPDuvJ9BthoOHqneQOXBpY7qaXvkZs=","recvCK":"gsZbvgK+o4HmyjtcUkMEF9RmymxdI1HMJ881cuW2NUs=","pqSeed":"vSH09B8Q4/OYxWnFgq+s3GR1+GlaDsGf8CqIfej40FU=","pqSent":true,"pqRecv":true,"pqRecvChain":true,"pqTurns":3,"pqMixes":2,"pqMixedAt":1800000000,"pqEpoch":1,"pqPeerUsed":0}"#
    private static let renewCtBlock = "BLKH01E.2.QkhSMQJGFBLgEl66XbmbaDtl3hMALVzrAAGs75fVVIOx5iRfIgAAAAEAAAAA99QUQF97xjxwxS4UhSPJAvPSChuQn_DZtGYz5pjrwVZRfK-JFMrc1pyBNLG0BYoFz1sjcwNEQiUZ8CYHLm6jrtg8mvrHqxvI3csbk8PP0l2WG6bpi7PIZvhnDIbdBO_a4vp9N__iMWQFnRdLGHKrL5u8I-e3WJRVRx__KLEnv_fOu8-_AFqyBYPLEW-Nw4NiHHKgRHUt7vMGNLzGS-UzepDXhqeiyQAmIukVUS4_pBOHRWRVZgS3pruAwTnALGV5qrgDlIXlj6P5QEL6kzHNPw6diCWYqzY2srSJIHQTD03sTqX-bzc_B_Nu-_L-J0Xf_SGD0BKRimmF4r_N1UZzq1xZXkuzYTNhLGc1YjRNU0C5oRzaD6r2JKq3ur_aodSyihwj0DzcMhMvTIHsbA1-O452Ii_VP-UJzHLA9lr8WpU9iwaiTmhGtw13BgOjlu22-YonISsdK0DP_FhX5mLnDdv-Hr43wSfu1Tpc5AjvrbZ4dtqqEDQw55h9ofkqyG-G8UEMl4Xi5_Qdw2JFPwnWpVZnjwdFr5Q0D_Vhh6lSPsCdNQ6EOf4ADBrUUJQLX_7Te59BeDiff2GxR3Q9h-kyvPUN42jmlzcmHn9SP2OLSWNClfqA1qXS-YsfTitUvgWF2O6dIosn_dqDMFU4RaoxSYPHhgb6JWyp6uN_Uuo-CowDNq8PoAyH4VoWWR5woH1DdTZnJ_-1efuhD_OKQbYkSjWLWzQ4Qvk0W6VMEtwQh1bKU3aUUkwbJxD-TKcD3bPstVGC-BmaLGhl5aBRDz1TtevgncgtfQMGile1cDUE-wSmPXyGpHOQR86cVwECTbo0JG87wBCIuvMAXyP3UIaTLI72XkiKIwkgLsFv0UWNh_yF5JJGi9B0JQm0ny3-tRuhIQovSx87K90rLFW8K8JS9xKAqr-rLq1554kqa1IAh6Vc1RpcfFedpRYfwQih3fN9pitRnlJDv4JwWMoxBTJdRPshKTX-N2mQPySUNQl2jOeCXx7MzhhGT7FE5akqf0fVuu9O-DHyxGfji0oJhNCdjFXEinvU-eNvlYvotFtvP26LOOhB8RUXpSCAiUuS04X9e8fsSL_gfvcH8DVJpu0FFM-6tYyZ29YPKbR4_QJ60ybpnhFHskzq_q9ENG-JOm-aRX-wM_0qWPCUgzNV5huT_cOX4GJhVkRlVxfl6LRp3CBvrokAEVGRqCShcSQNJX3NIMzZ8l7jggD57EiIZyk9-r3fMNCwt0UlECk-n5b5_ny6qgTuuScl7oI87kveRaT6ZEi0DCOGWBld8qKztkm3bWdBfn0Ns-sn6A6hN8Rq0ZemKp7y0Zc3H6BAVEUcoCrUyrQ_TgIDOxHulK2kQ1qMbkQWGxUNXyECsHdkpCcVTjYmMHOMtQxAdm8kMboHt_KqS_DWStsYK1b9qs6laenVbleWOfGHQcspoZ-IDgVIBMsEQjI0mqPxVnuNCTYOLqX0BmFRiQspEJwWz5vtmargDMOPtf5g794rv4de2yNT45w6ec83xnEtx0FkjSV32iK9A2-2NrrnO0myy6w4CwsCSEGGzxMLC12D6YtJz_UxG5ItyxF6GTzBT5HrYsrSdKsKKOhkHOE8M2zfFBPrwutMhigbIs8an5bRpDNC6i6uMCtUKGmC_jfyzSxOtuDfjcpeLubCbBZrdHyt3g3Cc56jAhEOVu3bokVosYrVLtd8_4nIFdhxzzL8D7QoN6pzoPxRh1BSC7dTr4s5iHvroIVh7gR3DP1EAgFmpaVhRxK6riSZdpD8AzsIDI0V1vQTblckj7vLPBKldYsGV-dm-76I-ukkFSTj6MzWvDQiNuSBFQ4D_yH6dt3bqhaiZSeCu7MZKjgybQof_eqH0FFh"

    private static let prekey = [
        "BLKH01E.2.QkhSMQImRBN_C9b1EtmcoMyYvYh7swkbFOH4h6rZ23G62Z5mcgAAAAAAAAAAOrn7AGm7qOoUOmCiXzzPnXdRDcxYSaTXeZ_qCmrGCdSegeFmR2iwU_HYV8twu0LXH0P-ob7hOne_ve36OounBcsP6q-amWR44X7ZEaIgeAtHn9EiJwDBaWX3-3wtEjd5E0Ebm0MtbQKJOc3Tsp2Or-9RmIB__BmZv5ztK2nsy3Z5r5LnVQWSZvv3RVVWIjjTjkVhMX7H7VOKI3xdwJhKTbHvejoW8N_OJAyA-05y7sf4Vs9jTiWVgABJml9Bb4Kt1Lc-z0aWTFiZiJkhK3LJOWBO8G7cvGXtdS3aRL5cVKj6ycRMRFftbYwFXFrofTJcVfWiMTCu24u8QFZcDjVOpBqQmcMymQRBsQOFpk1QprXfaY_igEPz-nYtpqwfaMTC9jsWNxGuPwg0Tf6hqfNHv_sLcpfWUqG1xeAH5hBJUMivsA8FTdSnJyhqGV3kGAqstW1NoLin3leUDb2-67dyK654XyKwuGsxmE-iLokZXa1jFe9fJzpOZ09JYtzY-0nCSEjkxhhdV3Ovxvxd7z4XOk-WqXoEkDBBlYVzUITtNaEpWF9oKZI_mOtShitGoj1awjXKEVA_Hnh1F2kpKcFE3ORhiVtNskdnT1oCLgeBM0ffom13qB46IupQYVl7_33gYwMwFv_5yyFFUpzVdrb75zkUTJfeMntQnARLIb9Df-H0fiCWTPfyOxt_iBWYxEK_PTzaGdMaKjVhN-sORgJ8R0PXAbyhezA-zSbZI5ruAFGENvAg0P5EYH8p-YnnBfMHo585ftMNFfD-ulu5DsQF23hCvcm5710xoCkVCcfgJkGiHk662MFJu-sJgSKpBuv-oxFeVVF2DgIRqWJ__UNXWZ5SlVHrWZNU3XiK3YbBVc0h5iihCBkv4zC081RJeWjo8QNpUIW_c_y7zwGykmqWXQLZtU6LoRhADf2o4LF3-hFcTDwY0DbPIYJjrwWgedfHRRiY7BE6lAXQfZtTgFw4ftpUHQY0IKcBATLr97ffF_eaDzlDN9eomot-464DOBSd9V09n5mXOdWaD8x2Vy0A882MmRgcfdEjbzBr0oVibxZ7nN9a_SN-5-ehjgoMdANFR5-OsL25x6M0WM1VMcLlKEdXZDHJK-2ym8KDHMsZi5-zG4b647C8DgYGT9DSxd_q7StUxhNdg9uVEWUTm5itXaTT9MU5SWN4tretdphs2Bn5LwlEqx3pdMO3C4iqW4yIYyeO34NDKzyna_TJk8fShuCdwMX-kOUlpSzwlNc6YrVSoNl6yLpETirWYESnUa7thIF_HpxKMAo5gEy9B1z5Isr5YteRC_k78dEksV8ofELai0O2rYaAfnS_V8mEE1BOfsYr45dWJDZTZH8ZNGO1AAAjg0uJHti4DpKpDZKN5SR9Pwyv_UX_KVdn2xM9sJSq_dRc0zaIqjjl8G5i_53zVTV-174Zu4UmimogibmispD2_oVb9yRfM-1uzNSiPJ3F05YnMDt1nL_8yDNIu9SgFDdjUfuuXk19R303SMv96bgzeU47eKiV-_9anx9EWBLpeziYj1XTJoMC6i2Q_UdpoUCq27ji81JG-mPcWjh706sv12qEJaCd37f1J7H_aRU2DW9v6lFaZBKQLst88KrhoR2bs_grQMNr0PtZfTDlZc3jP1wlGdHpA2QcgyfkavuFQTwmjZmbJ54kzeA7_8rQCLqP7OpMbBDGmTnIf8AOvnKkF-LpPB8Ww9Vvci14Y8hLEHJKs6nq8oO2WMPJWnnJgwXOWQPIVSar7pYiSu0AUjvq0LFSdRaFonGGN3yutvlE9gHIakaVaD3-CjQWxNAjD_oAMcStUmd-WPazb1J1siTVzNGrPzhMqf1P2JytJPg9cGHrAYmYv_aJ3ntzIm4LeswMfJrmko5eSs64MfUfdVQYN0ege-DalbwVIuyZ0-MS-tagzMtCYcEELEFvpdbJdl61QH4rCz080ZYmaVxNf_JNLyByDKzAO2BF1chyGWb4IG9CWXBVJErSZtNo6cjYqHai0d060P-3MdgouvXsfL4zAlN-LGJVM2ApDi-Lc8ZR5G6VT0bS77WZGkrf-U5aJUTuiAei2ey1zp-TygRj7hLJBd1LCtcxvSxKiBYNOGgTiiWZieRPFt1_OxkA6DQovuxK45KThneUmS5GpiZZ33y2N8PFqvJEZwjowo6ON5zPH1CL0_WkwQB4XmbvALsNMY1wPex8qRwGmB2SPcFHUPGd369fP-g4eJijMBiLmXKGDScg4DFBNJOU9Bd43YcTxYpmBEkdWAXVWacE8Y3DDkvcIQUIul5lUmDbaN7DgJ2ga7qnbXgWCAAvL55rrjVLQzhBnu9qQKp5ZHRfWvhTLKQA0BZ8EOXq3WbEvTK0kRIBJrSdUjjCFf4psGHRePLxvxr4uR2ZAiPI-sOpJoohMS25k6YboBgDPFefQDU40PKY2vs-YNM4NMNl7LzDcroEKTt6Ug5uSD5cWNTLwOzrKkCyTN7o7T5M97WuKGyWJVDfyZP4VVNGSbwbeim6QHWQ5r-J42GUlU9kPbdSWfWJxiqrQ8VrM6ZbaTuBFM1XzhDgLh-QllaRO4X7C00Kq0MThBwkT9kv-8zxauv3vD2R1aRENzRsWBN_9oiT-Xx6zd7ZDgT9zBi54LivsLE4SPLQ33AsGtexoYpLFiDHoiiOBrAwK7vxwKI-hgJLuFm5eIW7BwrnOBnYfXc7K_bjFae3IgfPhjs0SD6HMQu1FA9R2KqCOejHRaKi4KYktAIL62cXTD94I6hXVdqiicjSo-g6O7IBWhFNu-8XUY7coboC30fjxVXQ5gn7UyumKvOroUENTRGYjRQ0-AJ7qBBhFiJcxXgqkbTXee8e9pmhR02TJ7BehfUL0opQ9lfMojENCYGRVwMQYR8oYdbZLFrTLAbpBpEun7onYYdXWvTm4LABhrjb2DG9_735q6g-YTD5ZLRfbb_RSkJQgh5s1dSwXtG_NoT5HSVmFNP0eLkRiDm8ntLIBrwqbrxiqobuitXnoW6z5asyjoeORaqvwq1LWZaLs5ZUPio0UXjAVXkPiG9zn_pJYv-azrcWowZw1SxypFRr58pPycESmHZJl6XY22gkXb3sVkxRfllq_YPmC6s15QVkRV48nPf3_Tnhob5wjc_J2xPKbBy0JSS-6FjnG6bhMhpVDDabcMs7ThXV-NbxlZPx1oFIvHc2HnSeex1F9q7T82WqyMjV06KApjmRw1bJx2MEmNyy6FgVKA-AeVBEZVD8PkQFuQCf96Am2zaY0QiBmk7DB0piTy71w6asAhALH206pj63_fU3al7DZRsrIV6OHRTF33_vNo02fN78od1Z-Ew1KkEb1pTc3cnBRBum6pZXd9hfR3HvBmQ9pfDMzric6k1bcG-FzRZdLRoschOGYmN0PQ5DBwQp-C6BXqu6jVSVEtZCwVsfwGHG1STkH-TxEwqtd7e-jG0b24UH43BOQ28dV_zCZ3jGpkEa1YC-gPVNxIXQCJ5viQu5uBmAWW77WMrDC8INzIf61raMbvWdYlv94jd7OqTgdh_LRfGG10ARqGoBatAcCvPoieKuM_Nr6xBBk04mXV_rIyg",
        "BLKH01E.2.QkhSMQImRBN_C9b1EtmcoMyYvYh7swkbFOH4h6rZ23G62Z5mcgAAAAAAAAABOrn7AGm7qOoUOmCiXzzPnXdRDcxYSaTXeZ_qCmrGCdSegeFmR2iwU_HYV8twu0LXH0P-ob7hOne_ve36OounBcsP6q-amWR44X7ZEaIgeAtHn9EiJwDBaWX3-3wtEjd5E0Ebm0MtbQKJOc3Tsp2Or-9RmIB__BmZv5ztK2nsy3Z5r5LnVQWSZvv3RVVWIjjTjkVhMX7H7VOKI3xdwJhKTbHvejoW8N_OJAyA-05y7sf4Vs9jTiWVgABJml9Bb4Kt1Lc-z0aWTFiZiJkhK3LJOWBO8G7cvGXtdS3aRL5cVKj6ycRMRFftbYwFXFrofTJcVfWiMTCu24u8QFZcDjVOpBqQmcMymQRBsQOFpk1QprXfaY_igEPz-nYtpqwfaMTC9jsWNxGuPwg0Tf6hqfNHv_sLcpfWUqG1xeAH5hBJUMivsA8FTdSnJyhqGV3kGAqstW1NoLin3leUDb2-67dyK654XyKwuGsxmE-iLokZXa1jFe9fJzpOZ09JYtzY-0nCSEjkxhhdV3Ovxvxd7z4XOk-WqXoEkDBBlYVzUITtNaEpWF9oKZI_mOtShitGoj1awjXKEVA_Hnh1F2kpKcFE3ORhiVtNskdnT1oCLgeBM0ffom13qB46IupQYVl7_33gYwMwFv_5yyFFUpzVdrb75zkUTJfeMntQnARLIb9Df-H0fiCWTPfyOxt_iBWYxEK_PTzaGdMaKjVhN-sORgJ8R0PXAbyhezA-zSbZI5ruAFGENvAg0P5EYH8p-YnnBfMHo585ftMNFfD-ulu5DsQF23hCvcm5710xoCkVCcfgJkGiHk662MFJu-sJgSKpBuv-oxFeVVF2DgIRqWJ__UNXWZ5SlVHrWZNU3XiK3YbBVc0h5iihCBkv4zC081RJeWjo8QNpUIW_c_y7zwGykmqWXQLZtU6LoRhADf2o4LF3-hFcTDwY0DbPIYJjrwWgedfHRRiY7BE6lAXQfZtTgFw4ftpUHQY0IKcBATLr97ffF_eaDzlDN9eomot-464DOBSd9V09n5mXOdWaD8x2Vy0A882MmRgcfdEjbzBr0oVibxZ7nN9a_SN-5-ehjgoMdANFR5-OsL25x6M0WM1VMcLlKEdXZDHJK-2ym8KDHMsZi5-zG4b647C8DgYGT9DSxd_q7StUxhNdg9uVEWUTm5itXaTT9MU5SWN4tretdphs2Bn5LwlEqx3pdMO3C4iqW4yIYyeO34NDKzyna_TJk8fShuCdwMX-kOUlpSzwlNc6YrVSoNl6yLpETirWYESnUa7thIF_HpxKMAo5gEy9B1z5Isr5YteRC_k78dEksV8ofELai0O2rYaAfnS_V8mEE1BOfsYr45dWJDZTZH8ZNGO1AAAjg0uJHti4DpKpDZKN5SR9Pwyv_UX_KVdn2xM9sJSq_dRc0zaIqjjl8G5i_53zVTV-174Zu4UmimogibmispD2_oVb9yRfM-1uzNSiPJ3F05YnMDt1nL_8yDNIu9SgFMQ9R_OWMfBvlwTSwaauAtmAMr3LW2ivYW2g7aQlaAhqhf8YuwV-1H_ZNVt2223nEvyFq2KH4YPBmLd-tJxvUGirsWHkVEGG_n70vLTlONPb6AuVD1In7BzTjp0KOmoh5UVau3oyPb2lFVZgVgkWNhjsvVr_t6Dj0btKbvkfTSt8Ktrh3JGsnCbuaHyY-uY7fQV5FDSTp4CTJcRMCeKPMHE5Dg_qaaRYBapFtPJ796G0bucVgMQpfWabDCh1654qjdkbtQREeUlhQnYxtXH0OULSdi5tcYH8oz0yftXNgIl1IcmJKuyb9TENyQZ3kNe-sSdQopYqc0VlDOgi1-aBqODg52-fOkGEMdxKcuCIYXBSIDLzErefWXp5GXGDgbKjSDjXtcQij6KoEDMqIuvqG3myGvcbW_ZySLJtfO9Kk08FzBD3ql9POpkukC4KAoBRwd4uA5cF4bkJCmKSAPvNobHXNf2i6C8TGbF5J0hhupqB5xZXuULtMz_8_Y-6cQuupmZJPz-RhPfzjEmR0oxgvpVCU_nJUWX6pcVGyfXL8vsulxcjvmng_OIehO3zHmt2o-KM-N0fqOHfth9rwLv8upyZ-ZUhY6sv3rLI3F02SjZYbWHXR30FgzlbGcri4-CtX1UdxRd4mGL9p8fpin0CPfiRMyqdrJDx1OnaXdxc3UDDv7D_V45gssJ2o82gGgRKfF9VtDaz8nuTZkGQZgnQ_O_X5j0IXd7D6dCLF8i9RmGDSMbcO5MhumJcDVD4Gnvil-UzFwyXcUtXQJ67joYf_o-3TLpz4pXk0aTgKDvDfbR6oMdMHu-A3Sc19qlDNsvdC5v9meRhUesP2bPycGCiUgKlIZKwMSl8uXYdLvmskxdZUkZ5ACufiNZc9LivTaPGckhPiZKu7tuDQq1WySAnQ7i-asW0KlaWP3SY5OBKSi1dFz8YmBFZ-3qTeKk005xTkc_K8cUuWOsI_eEBb8l67quKksVYO6GokIJ5TYRIg6Z7yy0zWRhIky6UA4A9pTxe3Kf65L2S3-sEOXvlNLtRUImuavbE2J8TyJjlFmcEtkUlaJ7Qru1Xw1GWH5pPMW7-y2NOa-1sIu31JUE03_BtdvCiug9oToJAsmifd56MXVryOZDIGT5Tn-3ZMvIeEN7PlfmlkCWifRjh8JILvXY9QWKYmX4FIVO4xqGZfNeceseZs6fGkKMyvzA_aF6J1QfQErne0ws3119qcGd4t5niCoN6RaRu7MgaYpv9zPVtbzts0Zuo_ecps6Ys8C4ua-kls9zJVn9v4HpYHaXpe6_Rua0ugEgl9EhOkQmhxkcpLT6qhS2jjUg6sf_KnX63BYmzqwAw8HrkcqXMFvlr_w-0lk7S2jf5FOsVuY1YYf8zo58Ss5ycpo72rWc1nU0ZibWzCjaDsIzQSOMtS_y85hjTuH2JBBj0spYMmoPLPGyATKosE-ae0enixJk3HBstHqBW4hVY3orqB54Jvn8SFNM9vUC76VwHxHDgaI7VC89BrwJST7AKzx2U8ugcaB_K09mgGcbkFUP7oHTgTIQYKGEGTQ5NUvRHPu-jIacNolFhINbyjUQ-_en_kdQGuNafFJt2e9stGiIcBU5fo2KSUgOxJhhHHsmTxNORygn1E9CtZ7TG-HtzQ405A0xQ5fN8X3061EP0VfuWcZi8_aRtPRVoB7bRfznlhUo5RbfhU1xFFqy5zuUYJaZ_2MSut2-pogwv433893f_Z4gcXMpLnmRbCJtOcB5WhMsvpktey7Vdkj8sgi-pgrIKmEp-fRGPaCeKxNJbR6SyQvfWdqb7rtPAKlYLfq5CkuitTGVPCTpapKWo3_iqyekIUEHw7gRDiPlO3Nbic61IIU7axDCo1JgEmCWcVCMgTYRFA7LmN0yJtu-KZRx6Pv7gfsRqf_CFa-lHKl8J6qidWikTbElfimZJBrktTGDELLuaVvnN-wCFC2OdxmHNJo3pAK0gUuHEB2MxH-8g951YqpZH_VD5_0IyAHqEzu31IXUg01R5y7HM-snVGrhpQvcTOzcd9rbCabrQLh9IkC_QTnPTkDwKvvDfxCF8DpIdyNn0jEH_8As",
    ]
    private static let v1 = [
        "BLKH01E.1.QkhSMQHTD5ColgUwhEBQyLrcg1GkjXehz7k49CmQIQ38BnVRSAAAAAAAAAAAf-sef2o9t5TjWYcKQCp9n9z_FbfjaOKEKiV-jWlA_ansK-tpdZjwy1ujc_NogFvuCDWBVWF3_4ti_-EI4Dy8iKeW6PC8Jhe8XZsJAvRuQ6q3n5naWR9TeF7XJMwrH9CSpsWOfJAn2p6sYoPbVAsrOiRvR8c3nrsS_8Pu5zj9IrlXzNT3MM88KAh4XrCEHZWzbMZalXtcPht_zqNQ0Vcd7htmZbAD35uWSqMH9NhEst9HYIqLkdkCLL2ugQxO0VFfcLTvJ8cCeStN0R3X904Eg2ciJ4wPLlBsZruSLq9r46Ps5PaYn5Vl1zWR8KsEqltJ1VrhdI96wipsmvJOEEgCWBhgEt7HsC8CR1Atqtdi9lo0sVp8jCzQov92fpg",
        "BLKH01E.1.QkhSMQHTD5ColgUwhEBQyLrcg1GkjXehz7k49CmQIQ38BnVRSAAAAAAAAAABYvGNvZRjayJ1QgqXojAT9f-LfT74zdMzauWsjo1WhhFp4c7voi-sQ_Lc90wmwF1i693XnoGFBcGsQc68W-ObniRhYn1QEpyGPm_HJWsT9OJBliPNvbt3ihhEKMrESFTqe4D-QQtbvqtej2KpXpPGQViPBAtUM0CUEP0I32ayqEpZItIwkZOCdUTBhq6EdxV_i3uwm3UZILwHTfJ7FVfx1tCS-nOu7wtkZLrB_0v6t1FQfTDZXFVhkduWpbTSdtkAtxQhmQu3VcohOy20dA0pyPZNNB5efkYt4mhfROf3nWwiHZM5v3l33LsndLZd4djMtnJnyFmJwGhGcX3j2ZmFcRce5Va2lE_D_hfRrbqnleCe4noyvWxf-OMbzpo"
    ]
    private static let v1ext = [
        "BLKH01E.1.QkhSMQFmR8aN0B9Xh8AUERf7KkSnRFvPIWbK0C159BZdlztOJQAAAAAAAAAAO1MPKPqtQUNN1r3KSQZm3UiD37qn8qNXBsFmkx8a-OR7NR1HmAmmrfNcK3Pw2HSAztMpFliqZ2407S1HAMfLaU2yhg8ShTbxokzuifbyNqLjqNGOjkjaxEFw2p_AKgDSE0WzSEIZ2vIlgaWefW3ghD9rfy1znT8GlXD9Bhh1G9nosaC_DCy8bcQ0ccIVgxw93h7AAt1_VVSLzA_c2XDnCoqKeCtLIXg-8osUd_pB_QljELfKtIwswwwMtf2Fm6zrAZ8n8mV74t2Ujcomu6LvrJX7Al7bvpF6jh4aN8vkQWf84-JkPXq7asksd0XbAxw0Qi-A8I1UR2FXHUr56BZcGSUQZ0TSb8AAosV2gRFt8Qs9TSy1_c4Pe19QMDP0AktXa_t3kkjeK8krN-OjbH7hOevXhPiV2Te4W3aBeyhlAGeGPI1VdgvK-GU4ajFb3PF56H69jL1VFjuMUtwLmfld2b_TR4znkeMcFbOG4CAhnyXzsL1P6OOBVE8yOPfkmyY8wJzpr4-pHht-NzvLf-44BdbynHxfVlDPCk1SXMYjhkzEaAXwuD-gDTQ_M0rCfBEgM2_49uJru_PCyk5NtNEon56cDevrY5oEoIgoFsLjJ_11yHtrbtDC6QKxAhyX2Vq5iORIDwcAt3Rp5PxCE3_qnSS0ETBdts6KnHJQVY0UlvxFyS70Jv9EKrjUvNXsa_2x4Thg__65tl247w4U4gUgHNTNGuZvzXy5NQt3lnAQnCCFvNF0iFYLZWyjVE0GTP0dgkkcLtolLvLXt5GSvLlGB7WLjBWFPjUOY4-cclxxKOOoFbJKM9wWzyAbKd48_YC6CrmFXH-ecbVoodiNBbwmdMSFiv7k4YiZiaDYwmH273y-2rB6Rom60sgjWCHR64EPpYP8SP9wnulI-oMTsE8vfc__WNMP5bjqP8kMdRcfo3buprMgxQMa6Mu8d9oB1Lw3IcLDcIqCTTwkOb11kpJSr_c0rsaJIY1o_UVuFy6rSrn0cHiTw75rXc7-OqQGlm-pmfeKhpGcNFRCp3rxic7D7LBCyuWWnW9AzpVZZRX6gP1hRNTva2iN5NG5ynAsCD9lTxK_MIImfoIylB8SQg5fkk6vnTNo8T00VWoARQ6HffYuHpzLZvvjGQfgssK6L7N59WL5TZri0XVDERGJttywyNaYNalqIJi2ViWRvfUsXxPnM1J1lqgHXvMIWclq4k6kEnaOIlFMfdWW-lVAIKgoO7ALWTN9Fh3DeVleH-vpU8byWlbQZct_xOHblr0MCccfpN_lf0l1rKy6JbjUZttOwR_XIUv1JSY5K1NU2lQQWAUKZNkmNZ75-0HKJoTb7aYIlRqnTlJIZAd62KEIimhVyxcBV7j-5Rg63FM0H5O-HURquHQZD2IYb6F2lekpZIAYeBpm0VHHzfIiPysWbgQzzOdpbdGHwSqjhNFOnMhz1u3SxTeUSfWFwjlzJYy2VhkESySJeiv93aMHhSl2OdhYR-63MDlekgJGDzrhU5q-uUcd3z14WtE9JFQw-cKQaLTOy-wHRrv1uivBuZnyqlTI0TLnXh-VLz0q6kALRZ_FZIMFWhpsUztdlH8Ld_kEO5OK7ochSrsrm4-gMEOUy8SRZhtCl-GSDawwHkAYR_lQUXxBaDZ-Nk5Mu0pZLGPSEB6bgXdPbqlmnc87fhXERhjYCRhT5cJ7EFrd_wcG1TiZmwekobA9AL2HMNg3UcrXBsq7jWJKbPanHAfg_0SWZds_kNyOBhpheUatzaRukXZMZ8i2VwHOjD41QvRZ8W1CFcpEOFxacK-HPbGb19hsdv1QereqICTKt1-qo42JzsDWmGmvbqFzCWYJ8FCMNqp4KR7ml9aOFN3NfNYqD2sga-UpmLjReKL5am17xZfwXwjiZxms4QEazBJJWTG1r7HYzzKjjVmzpTvkQM98V1SIA1qAz2dOK6AhiUoye2VHtXIBJGzIc5DJvhouj4K0UX2uabuly_EntyBN1ZG-ieec0jPIZBeXYRD2VpNNqnXI9NN3NiS3Caagn58kXPHTVbdIRkapeMOtKUQq-2Lm84WDBeZ_Z1pgM2-L8OQ-zFEiaw"
    ]
    private static let v2 = [
        "BLKH01E.2.QkhSMQJfnuf9cz_HP1MActGkmTp34zT0MtSVxN2WT3YHfnqhOwAAAAAAAAAASPlPCcedcbvsBZbUUhO87cKv0aRcWeIYG7DkZFw5TNowuAjEPLg3Qys4noCNjLEdPBeaLl6wV4ZeAWUgv0KdeNnmG-nB-o2nj3qEl7ab9yyTCHaNyeM7mqbq7_7aGsAg_xr42nAmXKXc_HJ7GkvF0ABkrJKxdl0rVs8bAZSA1LHmNUHfVHg_K6dF5P56a_XbIo-H1VcoXfQ551LhEF1Kf7DZLzfc-J0hCKbdFzW746_7cOUC9axtBZ-JgBuNt0p2EgRIu_PepSP5MAZ30j6mD0xFFmNeRHaC1acfzErX_WouHyCF1cw2hzNcAXAaqgI7eKaDds1iQ9wG2G9sg6AxNMH0RinYiXVdGmRSAvtuPAQmCzExW03V3YPGWil6ZfDgLUwioIty0O3wWtalY5yRz1xrNbgKHhBHn_WZo0jgtbwCkNff0S3ZZ_4A2s9sAg2zRjLJkmLrvLiJfnfGCjyI4AuHHWJR1LO4eNL4cgBvW9UEO8xsa3dW59Os2Iy9oSPDdwD71-BqUwqwXm8rqznaKClvs-t5AWkO9GnDuC7P8pcWqBqdSu59Gz0mpJe3ePukq__zONT6Iq-InQl2ya6WctebLJq5TRl3WUE0W5OLUw9Gl5mfCM3QJXgVaxLwSugIwHlrGz9xLxTpmzd6_qMCbEUzaQKNvUcvmUPjGP-l9T4n1Kref3PyuTXuxq5GMC_biFi6HpYhuzB6Tyfb6p0bBUoIYP6fUW0e7p2sdX1XAAsBsMFo94FOihka_70_r6eQkmG9gbSyXpUdepTfe4jnOMskwY08D-N-NxI9Mq2VJdw6a7yMqUgANSKbnl-urSEznYNgO15wey27mnGzLBvxkSSIZllCkX0e_pEdg9MEMu27RGI6t_EIevY4MsXG_eo_Z8wvhI0K0xUbJ46YA_I_HjKjFsqjfy1pwGdTK-VvfsIlGRGvOCE_LLrExJl9nqEEDO2yrZGIsvXrTf1bEPe8ySfBMJk3qWU1R54ZRLzqOZ6OqwH-BbU1LOxGsMzNmswF9yQ6HTdxYhR_L4NvoVzXzWLtNOZ2dC1_4PzyMVUf1bDfYNdI0GQ1giDBlcQCOxUv0CgJlhR6EB1rC4JKsPHK_nfjEhQBmk8H0PKF45EisWpOLi3JBbaFQy8TOtxYV6PfhuAJH1NoaDURGlqmKOeC_rXrmQofG-MuS2hyha9g7OwBMRxQ4r6No_hjzFE8tt08p983FtAv2LLHdy9glXWN6vTW2cyfM1Wbm4QVGStuTtUojltU380FZe5L_cQDWpYZMcSgsIZjGCkb0gNroeFdA4sebevswfxKJbuzXltVMlGpyOs1DAjOGDfckQYphWWdacPLlTBhwoPPKVzN_RVRD7XZN4uIsX0VkRHSjyoXbfxX5p9IUeIZqBRrpmLhE8gJOnpC1TyFRtccDeYWvDTDrcPqWGiAMqeaciK42JL_MPUzzGYBUa1_HcUfZ84xN42LIwU4pnd1FRYktHYmRVkEePREB5CC9vtSLEDO3AWtPJX5JMxmueMEdgIPFxvB6t26PVPAs9-QYlWURN4S993p6ibUtrhtpZzwL8zV0TG5ih8_FC-WaC8lrp5St78nGCtcYzrDLsOVC0LjHsnIKCzxNycf00h05HWRVCcpemR80UAlGhwYYfhR09Smy4k2jx9BqiBWaPz62j6BXyMNganDb4vszNdnrdyyznNs5MmPEOPQzgLRTekUEn9_MJqmdR5LXLD_qopVV373gXAZyAeZg6dojnnJsKoXyEEBB3dn7BdQZ_IlnCc50IVsvnWsOoJYOoGdNhMnVGV0IfVIQfjpa5LdWPYnPEozT18cuh2-zKxbl99T91OUZiKNoNjFSF2jkF-6_FNK9h6OmLTd",
        "BLKH01E.2.QkhSMQJfnuf9cz_HP1MActGkmTp34zT0MtSVxN2WT3YHfnqhOwAAAAAAAAABSPlPCcedcbvsBZbUUhO87cKv0aRcWeIYG7DkZFw5TNowuAjEPLg3Qys4noCNjLEdPBeaLl6wV4ZeAWUgv0KdeNnmG-nB-o2nj3qEl7ab9yyTCHaNyeM7mqbq7_7aGsAg_xr42nAmXKXc_HJ7GkvF0ABkrJKxdl0rVs8bAZSA1LHmNUHfVHg_K6dF5P56a_XbIo-H1VcoXfQ551LhEF1Kf7DZLzfc-J0hCKbdFzW746_7cOUC9axtBZ-JgBuNt0p2EgRIu_PepSP5MAZ30j6mD0xFFmNeRHaC1acfzErX_WouHyCF1cw2hzNcAXAaqgI7eKaDds1iQ9wG2G9sg6AxNMH0RinYiXVdGmRSAvtuPAQmCzExW03V3YPGWil6ZfDgLUwioIty0O3wWtalY5yRz1xrNbgKHhBHn_WZo0jgtbwCkNff0S3ZZ_4A2s9sAg2zRjLJkmLrvLiJfnfGCjyI4AuHHWJR1LO4eNL4cgBvW9UEO8xsa3dW59Os2Iy9oSPDdwD71-BqUwqwXm8rqznaKClvs-t5AWkO9GnDuC7P8pcWqBqdSu59Gz0mpJe3ePukq__zONT6Iq-InQl2ya6WctebLJq5TRl3WUE0W5OLUw9Gl5mfCM3QJXgVaxLwSugIwHlrGz9xLxTpmzd6_qMCbEUzaQKNvUcvmUPjGP-l9T4n1Kref3PyuTXuxq5GMC_biFi6HpYhuzB6Tyfb6p0bBUoIYP6fUW0e7p2sdX1XAAsBsMFo94FOihka_70_r6eQkmG9gbSyXpUdepTfe4jnOMskwY08D-N-NxI9Mq2VJdw6a7yMqUgANSKbnl-urSEznYNgO15wey27mnGzLBvxkSSIZllCkX0e_pEdg9MEMu27RGI6t_EIevY4MsXG_eo_Z8wvhI0K0xUbJ46YA_I_HjKjFsqjfy1pwGdTK-VvfsIlGRGvOCE_LLrExJl9nqEEDO2yrZGIsvXrTf1bEPe8ySfBMJk3qWU1R54ZRLzqOZ6OqwH-BbU1LOxGsMzNmswF9yQ6HTdxYhR_L4NvoVzXzWLtNOZ2dC1_4PzyMVUf1bDfYNdI0GQ1giDBlcQCOxUv0CgJlhR6EB1rC4JKsPHK_nfjEhQBmk8H0PKF45EisWpOLi3JBbaFQy8TOtxYV6PfhuAJH1NoaDURGlqmKOeC_rXrmQofG-MuS2hyha9g7OwBMRxQ4r6No_hjzFE8tt08p983FtAv2LLHdy9glXWN6vTW2cyfM1Wbm4QVGStuTtUojltU380FZe5L_cQDWpYZMcSgsIZjGCkb0gNroeFdA4sebevswfxKJbuzXltVMlGpyOs1DAjOGDfckQYphWWdacPLlTBhwoPPKVzN_RVRD7XZN4uIsX0VkRHSjyoXbfxX5p9IUeIZqBRrpmLhE8gJOnpC1TyFRtccDeYWvDTDrcPqWGiAMqeaciK42JL_MPUzzGYBUa1_HcUfZ84xN42LIwU4pnd1FRYktHYmRVkEeF-Ri9O5Iqot3rjfMLeyQB9LBLztf7m1H6TbPNcFZ3tpin_0NBftJJ_DAuJ12eLOLRLLlXLRXs856MDKG9jApSl0Z1Vy2JWgvHg5CSRJRdXUW1iSJv_k-amBngJ3JXri_wi0mqfVa-NgQa6YEX-9NM692j0oG-bxaksQWugWmHzBTpbf81YS7FM-jjAelEt2lbXDE2j-dh4RP2YRNes52SHv8RmEYMJGKfKLYhgmB6TGjjk3MLdYqG-ikxaIb7k71PKn9hdsVG-R5x-Rxfe9kd_6Y7BHtIzO52dJN3YLaCntO6I2_AMmolA_qGwON-vnaO_Yi5ZClwVMS6961AyCo4u8fCUfZ439BWPSJA09QgDKqN5TlcVWmdaNDyDY"
    ]
}
