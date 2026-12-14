package io.github.dazedcoder1.sfe

import android.content.Context
import android.net.Uri
import io.github.dazedcoder1.sfe.core.SecurityLevel
import org.json.JSONArray
import org.json.JSONObject

/** Settings, saved right away, as in the desktop app. */
class Prefs(context: Context) {
    private val p = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var theme: String
        get() = p.getString("theme", "system") ?: "system"
        set(v) = p.edit().putString("theme", v).apply()

    /** The app's language: "en" (the default), "hi", or "system" to follow the phone. */
    var language: String
        get() = p.getString("language", "en") ?: "en"
        set(v) = p.edit().putString("language", v).apply()

    var level: SecurityLevel
        get() = SecurityLevel.fromId(p.getString("level", null))
        set(v) = p.edit().putString("level", v.id).apply()

    var outputTree: Uri?
        get() = p.getString("output_tree", null)?.let(Uri::parse)
        set(v) = p.edit().putString("output_tree", v?.toString()).apply()

    var replaceExisting: Boolean
        get() = p.getBoolean("replace_existing", false)
        set(v) = p.edit().putBoolean("replace_existing", v).apply()

    var hideNames: Boolean
        get() = p.getBoolean("hide_names", false)
        set(v) = p.edit().putBoolean("hide_names", v).apply()

    var keepHistory: Boolean
        get() = p.getBoolean("keep_history", false)
        set(v) = p.edit().putBoolean("keep_history", v).apply()

    var secureScreen: Boolean
        get() = p.getBoolean("secure_screen", false)
        set(v) = p.edit().putBoolean("secure_screen", v).apply()

    /** Ask GitHub once a day for a newer version (APK installs only). Off by default. */
    var checkUpdates: Boolean
        get() = p.getBoolean("check_updates", false)
        set(v) = p.edit().putBoolean("check_updates", v).apply()

    var lastUpdateCheck: Long
        get() = p.getLong("last_update_check", 0L)
        set(v) = p.edit().putLong("last_update_check", v).apply()

    /** Encrypt page: lock with someone's public key instead of a password. */
    var lockWithKey: Boolean
        get() = p.getBoolean("lock_with_key", false)
        set(v) = p.edit().putBoolean("lock_with_key", v).apply()

    /** The key last used to open files (its id, never the key itself). */
    var decryptKeyId: String?
        get() = p.getString("decrypt_key", null)
        set(v) = p.edit().putString("decrypt_key", v).apply()

    /** Encrypt page: the key to sign files with (its id), or null to not sign. */
    var signWith: String?
        get() = p.getString("sign_with", null)
        set(v) = p.edit().putString("sign_with", v).apply()

    /** A room server address to use instead of the one this build came with. */
    var roomServer: String
        get() = p.getString("room_server", "") ?: ""
        set(v) = p.edit().putString("room_server", v).apply()

    fun loadHistory(): List<HistoryEntry> = runCatching {
        val a = JSONArray(p.getString("history", "[]"))
        (0 until a.length()).map { HistoryEntry.fromJson(a.getJSONObject(it)) }
    }.getOrDefault(emptyList())

    fun saveHistory(list: List<HistoryEntry>) {
        val a = JSONArray()
        list.take(MAX_HISTORY).forEach { a.put(it.toJson()) }
        p.edit().putString("history", a.toString()).apply()
    }

    fun clearHistory() = p.edit().remove("history").apply()

    companion object {
        const val MAX_HISTORY = 200
    }
}

data class HistoryEntry(
    val time: Long,
    val encrypt: Boolean,
    val name: String,
    val size: Long,
    val ok: Boolean,
    val detail: String,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("time", time).put("encrypt", encrypt).put("name", name)
        .put("size", size).put("ok", ok).put("detail", detail)

    companion object {
        fun fromJson(o: JSONObject) = HistoryEntry(
            o.optLong("time"), o.optBoolean("encrypt"), o.optString("name"),
            o.optLong("size"), o.optBoolean("ok"), o.optString("detail"),
        )
    }
}
