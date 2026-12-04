package dev.securetasks.app.net

import java.net.Socket
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

/**
 * Offers the Keystore-held client certificate during the TLS handshake. The private key never
 * leaves the Keystore; the TLS stack asks the Keystore to sign. Until a CA-signed chain is
 * imported (leaf + CA), no certificate is offered, so the server refuses the connection.
 */
class KeystoreKeyManager(private val alias: String) : X509ExtendedKeyManager() {

    private val ks: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun ready(): Boolean = (ks.getCertificateChain(alias)?.size ?: 0) >= 2

    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? =
        if (ready()) alias else null

    override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?): String? =
        if (ready()) alias else null

    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
        if (ready()) arrayOf(alias) else null

    override fun getCertificateChain(requested: String?): Array<X509Certificate>? =
        if (requested == alias) ks.getCertificateChain(alias)?.map { it as X509Certificate }?.toTypedArray() else null

    override fun getPrivateKey(requested: String?): PrivateKey? =
        if (requested == alias) ks.getKey(alias, null) as? PrivateKey else null

    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null
}
