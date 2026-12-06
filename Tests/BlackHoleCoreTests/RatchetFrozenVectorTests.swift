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
