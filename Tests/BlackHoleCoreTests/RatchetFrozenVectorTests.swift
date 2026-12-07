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
