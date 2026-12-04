package dev.securetasks.app.notify

import android.app.KeyguardManager
import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.net.ApiClient
import java.util.concurrent.TimeUnit

/**
 * Background check (every 15 minutes, Android's minimum) for accounts with a live session:
 * syncs tasks and posts notifications for real changes. No third-party push service involved.
 * It only works while the phone is unlocked, because each account's database key requires that;
 * a locked phone simply gets checked on the next run.
 */
class TaskCheckWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        // Locked phone: the databases can't be opened. Try again on the next run (nothing is touched).
        if (applicationContext.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == true) return Result.success()
        val registry = AccountRegistry(applicationContext)
        for (entry in registry.list()) {
            runCatching {
                val store = AccountStore(applicationContext, entry.id)
                val account = store.load() ?: return@runCatching
                val (token, user) = store.storedSession() ?: return@runCatching
                val api = ApiClient(account, store)
                val people = api.org(token).people.associateBy { it.id }
                TaskWatch.process(applicationContext, store, api.tasks(token).tasks, people, account.serverUrl, user.id, entry.label)
            }
        }
        return Result.success()
    }

    companion object {
        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<TaskCheckWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork("task-check", ExistingPeriodicWorkPolicy.KEEP, request)
        }
    }
}
