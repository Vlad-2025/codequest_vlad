package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.Audit
import dev.securetasks.shared.AuditEntryDto
import dev.securetasks.shared.AuditResponse
import dev.securetasks.shared.Membership
import java.text.DateFormat
import java.util.Date

private val Fine = Color(0xFF2E7D32)
private val Alarm = Color(0xFFC62828)

/**
 * Audit logs: the phone keeps its own hash-chained log of this account's actions, the server keeps
 * one for everything. "Check" verifies the phone's chain, compares it with the server's entries for
 * this account (matching signed actions by hash) and checks the server's signed chain heads.
 * The admin can also verify the server's entire chain.
 */
@Composable
fun AuditSection(
    store: AccountStore,
    api: () -> ApiClient,
    token: String,
    isAdmin: Boolean,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    var results by remember { mutableStateOf<List<Pair<Boolean, String>>>(emptyList()) }
    var tail by remember { mutableStateOf<List<AuditEntryDto>>(emptyList()) }
    var expanded by remember { mutableStateOf(false) }

    fun check(full: Boolean) = run(if (full) "Verify server log" else "Check audit log") {
        val out = ArrayList<Pair<Boolean, String>>()
        val local = store.auditEntries()
        tail = local.takeLast(12).reversed()

        // 1. My phone's own chain.
        val localProblem = Audit.verifyChain(local)
        out += if (localProblem == null) true to "Phone log intact: ${local.size} entries, every hash links up."
        else false to "Phone log BROKEN: $localProblem"

        // 2. The server's entries for me, and its signed heads.
        val server: AuditResponse = if (full) api().auditChain(token) else api().auditMine(token)
        val known = store.trustedServerAuditKey()
        if (known == null) store.rememberServerAuditKey(server.serverKey)
        val serverKey = store.trustedServerAuditKey()!!
        if (serverKey != server.serverKey) out += false to "Server's audit key CHANGED since this phone first saw it."

        val badHeads = server.heads.filterNot {
            Membership.verify(serverKey, Audit.headStatement(it.seq, it.entryHash, it.atMillis), it.signature)
        }
        out += if (badHeads.isEmpty()) true to "Server signed ${server.heads.size} chain checkpoints; all signatures valid."
        else false to "${badHeads.size} server checkpoints have INVALID signatures."

        // 3. Cross-check signed actions (task changes, approvals) by statement hash.
        val mySigned = local.filter { it.statementHash != "-" }.map { it.statementHash }.toSet()
        val myId = Session.user?.id
        val serverMine = server.entries.filter { it.actor == myId }
        val serverSigned = serverMine.filter { it.statementHash != "-" }
        val missing = mySigned - serverSigned.map { it.statementHash }.toSet()
        val since = local.firstOrNull()?.atMillis ?: Long.MAX_VALUE
        val unknown = serverSigned.filter { it.atMillis >= since && it.statementHash !in mySigned }
        out += if (missing.isEmpty()) true to "All ${mySigned.size} of your signed actions are in the server's log."
        else false to "Server log is MISSING ${missing.size} of your signed actions."
        out += if (unknown.isEmpty()) true to "The server shows no signed actions this phone didn't make."
        else false to "Server shows ${unknown.size} signed action(s) this phone never made: ${unknown.joinToString { it.action }}"

        // 4. Admin: the whole server chain, link by link, and every checkpoint matches its entry.
        if (full) {
            val chainProblem = Audit.verifyChain(server.entries)
            out += if (chainProblem == null) true to "Server chain intact: ${server.entries.size} entries."
            else false to "Server chain BROKEN: $chainProblem"
            val bySeq = server.entries.associateBy { it.seq }
            val mismatched = server.heads.filter { bySeq[it.seq]?.entryHash != it.entryHash }
            if (mismatched.isNotEmpty()) out += false to "Signed checkpoints don't match the log at entries ${mismatched.joinToString { it.seq.toString() }}."
        }

        results = out
        expanded = true
        if (out.all { it.first }) "Audit check passed." else "Audit check found problems: see Audit log."
    }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Audit log", style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(enabled = !busy, onClick = { check(full = false) }) { Text("Check") }
                if (isAdmin) OutlinedButton(enabled = !busy, onClick = { check(full = true) }) { Text("Verify whole server log") }
            }
            results.forEach { (ok, text) ->
                Text((if (ok) "✓ " else "⚠ ") + text, color = if (ok) Fine else Alarm, style = MaterialTheme.typography.bodySmall)
            }
            if (expanded && tail.isNotEmpty()) {
                Text("Latest on this phone:", style = MaterialTheme.typography.titleSmall)
                val fmt = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                tail.forEach { e ->
                    Text(
                        "#${e.seq} ${fmt.format(Date(e.atMillis))} ${e.action} ${e.target.take(12)} · ${e.entryHash.take(8)}",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }
}
