# Android's X509TrustManagerExtensions (used by OkHttp to clean certificate chains for pinning)
# calls this 3-argument method by reflection. Without this rule R8 removes it in release builds.
-keepclassmembers class dev.securetasks.app.net.PinnedCaTrustManager {
    public java.util.List checkServerTrusted(java.security.cert.X509Certificate[], java.lang.String, java.lang.String);
}

# Bouncy Castle references JNDI/LDAP classes that don't exist on Android; we never use them.
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.jsse.**

# SQLCipher's native code calls back into these Java classes by name (SecProbe lesson).
-keep class net.zetetic.database.** { *; }
-dontwarn net.zetetic.database.**

# Bouncy Castle MLS reflection rules arrive with milestone 6.
