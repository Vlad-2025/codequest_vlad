package dev.securetasks.shared

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class MembershipTest {
    private val server = "https://localhost:8443"
    private fun keys(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun b64(b: ByteArray) = Base64.getEncoder().encodeToString(b)
    private fun sign(k: KeyPair, text: String) =
        b64(Signature.getInstance("SHA256withECDSA").run { initSign(k.private); update(text.toByteArray()); sign() })

    private val admin = keys()
    private val ana = keys()
    private val adminKey = b64(admin.public.encoded)
    private val anaKey = b64(ana.public.encoded)

    private fun people(anaCert: MembershipCertDto?, anaKeyShown: String = anaKey) = mapOf(
        "a" to PersonDto("a", "ceo@x.com", "admin", "none", Membership.CERTIFIED, adminKey),
        "b" to PersonDto("b", "ana@x.com", "member", "none", Membership.CERTIFIED, anaKeyShown, anaCert),
    )

    private fun approval(): MembershipCertDto {
        val st = Membership.Statement(server, "b", "ana@x.com", Membership.keySha256(anaKey), "a", 1L).encode()
        return MembershipCertDto("a", st, sign(admin, st))
    }

    @Test
    fun statementRoundTrip() {
        val st = Membership.Statement(server, "s", "e@x.com", "ab", "i", 42L)
        assertEquals(st, Membership.parse(st.encode()))
    }

    @Test
    fun validChainIsVerified() {
        val v = Membership.check("b", people(approval()), server, Membership.keySha256(adminKey))
        assertIs<Membership.Verdict.Verified>(v)
        assertEquals(listOf("ceo@x.com"), v.chain)
    }

    @Test
    fun serverFlippingStatusWithoutSignatureIsUnproven() {
        assertIs<Membership.Verdict.Unproven>(Membership.check("b", people(null), server, Membership.keySha256(adminKey)))
    }

    @Test
    fun swappedKeyIsUnproven() {
        val v = Membership.check("b", people(approval(), anaKeyShown = b64(keys().public.encoded)), server, Membership.keySha256(adminKey))
        assertIs<Membership.Verdict.Unproven>(v)
        assertTrue(v.reason.contains("key"))
    }

    @Test
    fun changedAdminKeyIsUnproven() {
        assertIs<Membership.Verdict.Unproven>(Membership.check("b", people(approval()), server, "0".repeat(64)))
    }
}
