package com.vaslid.vpn.data

import android.content.pm.PackageManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * The device credential: an EC P-256 key generated in the Android Keystore
 * (StrongBox when available, else TEE), never exportable. Enrolment sends
 * its public key, a signature over the server's nonce and — when the device
 * supports it — the key attestation chain whose challenge is that nonce.
 * Every token refresh is signed with it (proof of possession), so copied
 * tokens are useless on another device.
 */
object DeviceKey {
    private const val ALIAS = "vaslid_device_v1"

    class Enrolment(val spki: ByteArray, val chain: List<ByteArray>, val strongBox: Boolean)

    /** Creates a fresh key bound to [challenge] (replaces any older key). */
    fun create(ctx: Context, challenge: ByteArray): Enrolment {
        delete()
        val wantStrongBox = Build.VERSION.SDK_INT >= 28 &&
            ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        fun gen(strongBox: Boolean, attest: Boolean = true) {
            val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (attest) b.setAttestationChallenge(challenge)
            if (strongBox && Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true)
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
                initialize(b.build()); generateKeyPair()
            }
        }
        var sb = wantStrongBox
        try {
            gen(sb)
        } catch (_: Exception) {
            // StrongBox unavailable or refused this key: the TEE keystore
            sb = false
            delete()
            try {
                gen(false)
            } catch (_: Exception) {
                // no attestation support: an unattested key ("software"
                // confidence on the panel)
                delete()
                gen(false, attest = false)
            }
        }
        val ks = keystore()
        val chain = ks.getCertificateChain(ALIAS)?.map { it.encoded } ?: emptyList()
        val spki = ks.getCertificate(ALIAS).publicKey.encoded
        return Enrolment(spki, chain, sb)
    }

    fun exists(): Boolean = keystore().containsAlias(ALIAS)

    fun delete() {
        try { keystore().deleteEntry(ALIAS) } catch (_: Exception) {}
    }

    /** SHA256withECDSA over [msg], base64 (DER signature). */
    fun sign(msg: String): String {
        val k = keystore().getKey(ALIAS, null) as? PrivateKey ?: throw IllegalStateException("device key missing")
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(k)
        s.update(msg.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(s.sign(), Base64.NO_WRAP)
    }

    fun keyId(spki: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(spki).joinToString("") { "%02x".format(it) }

    private fun keystore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
}
