package dev.securetasks.app.identity

import android.content.Context
import android.provider.Settings
import dev.securetasks.shared.OrgPolicy

/**
 * Applies the admin-signed policy to sensitive actions on this phone (every fingerprint signature
 * passes through here). Enforce = refuse; report = allow and write "would have blocked" to the
 * account's audit log.
 */
object PolicyGate {
    @Volatile var policy: OrgPolicy = OrgPolicy.DEFAULT

    /** Writes report-only events to the active account's audit log. */
    @Volatile var reporter: ((String) -> Unit)? = null

    fun usbDebuggingOn(context: Context): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1

    fun beforeSensitiveAction(context: Context) {
        if (usbDebuggingOn(context)) {
            if (policy.usbDebugging == OrgPolicy.ENFORCE) {
                throw IllegalStateException("The company policy blocks signing while USB debugging is on. Turn it off in Developer options.")
            }
            reporter?.invoke("would_have_blocked_usb_debugging")
        }
    }
}
