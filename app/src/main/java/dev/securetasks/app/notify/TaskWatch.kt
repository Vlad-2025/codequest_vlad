package dev.securetasks.app.notify

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import dev.securetasks.app.MainActivity
import dev.securetasks.app.account.AccountStore
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.TaskCrypto
import dev.securetasks.shared.TaskDto
import dev.securetasks.shared.TaskPayload
import dev.securetasks.shared.TaskStatus
import kotlinx.serialization.json.Json
import java.util.Base64

/**
 * Turns synced tasks into local notifications:
 *  - "New task for you: <title>" when a task reaches this account,
 *  - "✓ Done: <title>" when a task this account is part of is completed by someone else.
 * Only for changes whose latest signed statement checks out. The title is decrypted here on the
 * phone. On the lock screen only "SecureTasks: 1 update" is shown, never the content.
 * Used by the open app (after live events) and by the background check.
 */
object TaskWatch {
    private const val CHANNEL = "task_updates"
    private const val AUTO = "+auto"
    private val json = Json { ignoreUnknownKeys = true }

    fun process(
        context: Context,
        store: AccountStore,
        tasks: List<TaskDto>,
        people: Map<String, PersonDto>,
        serverUrl: String,
        myId: String,
        accountLabel: String,
    ) {
        val seen = store.seenStatuses()
        val started = store.watchStarted()
        for (d in tasks) {
            if (d.deleted) continue
            val before = seen[d.id]
            val beforeStatus = before?.removeSuffix(AUTO)
            val now = d.status + if (d.autoDone) AUTO else ""
            if (started && latestChangeVerified(d, people, serverUrl)) {
                val becameDone = beforeStatus != null && beforeStatus != TaskStatus.DONE && d.status == TaskStatus.DONE && d.lastActorId != myId
                val becameAuto = before != null && !before.endsWith(AUTO) && d.autoDone && d.status != TaskStatus.DONE
                val isNew = before == null && d.creatorId != myId
                if (becameDone || becameAuto || isNew) {
                    val title = decrypt(store, d, myId)?.title ?: "a task"
                    val who = people[d.lastActorId]?.email ?: "someone"
                    when {
                        becameDone -> post(context, d.id + ":done", "Done: $title", "Completed by $who · $accountLabel")
                        becameAuto -> post(context, d.id + ":auto", "All subtasks done: $title", "Completed automatically · $accountLabel")
                        else -> post(context, d.id + ":new", "New task for you: $title", "From $who · $accountLabel")
                    }
                }
            }
            if (before != now) store.setSeen(d.id, now)
        }
        if (!started) store.markWatchStarted()
    }

    /** The task key (cached, or unwrapped with this account's hybrid key) and the decrypted content. */
    fun decrypt(store: AccountStore, d: TaskDto, myId: String): TaskPayload? = runCatching {
        val key = store.cachedTaskKey(d.id) ?: run {
            val wrapped = d.wrappedKey ?: return null
            TaskCrypto.unwrap(Base64.getDecoder().decode(wrapped), store.encryptionKeys(), TaskActions.keyAad(d.id, myId))
                .also { store.cacheTaskKey(d.id, it) }
        }
        val plain = TaskCrypto.decrypt(key, Base64.getDecoder().decode(d.ciphertext), TaskActions.contentAad(d.id))
        json.decodeFromString(TaskPayload.serializer(), String(plain))
    }.getOrNull()

    /** Is the task's latest change really signed by its actor and describing this row? */
    private fun latestChangeVerified(d: TaskDto, people: Map<String, PersonDto>, serverUrl: String): Boolean {
        val st = runCatching { TaskActions.parse(d.lastStatement) }.getOrNull() ?: return false
        if (st.server != serverUrl || st.taskId != d.id || st.actorId != d.lastActorId) return false
        if (st.version != d.version || st.status != d.status) return false
        val key = people[d.lastActorId]?.identityKey ?: return false
        return Membership.verify(key, d.lastStatement, d.lastSignature)
    }

    private fun post(context: Context, tag: String, title: String, text: String) {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val nm = context.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "Task updates", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "Completed tasks and tasks given to you"
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
        val open = PendingIntent.getActivity(
            context, 0, Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // What the lock screen shows: no title, no names.
        val lockScreenVersion = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("SecureTasks")
            .setContentText("1 update")
            .build()
        val n = Notification.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(title)
            .setContentText(text)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(lockScreenVersion)
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        nm.notify(tag, 1, n)
    }
}
