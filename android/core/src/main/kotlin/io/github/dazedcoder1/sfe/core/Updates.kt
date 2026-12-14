package io.github.dazedcoder1.sfe.core

/**
 * Optional check for a newer release on GitHub, the same rules as the desktop
 * app's src/sfe/updates.py. Off unless the user turns it on, and only shown for
 * copies installed from the APK (stores update apps themselves).
 *
 * The request carries no version number, no settings and nothing about the
 * user's files. The app never downloads or installs anything: it shows a notice
 * with a link to the release page.
 */
object Updates {
    const val LATEST_URL = "https://api.github.com/repos/Dazedcoder1/SecureFileEncryptor/releases/latest"
    const val RELEASE_PAGE = "https://github.com/Dazedcoder1/SecureFileEncryptor/releases/tag/"
    const val USER_AGENT = "SecureFileEncryptor-update-check"
    const val CHECK_EVERY_MILLIS = 24L * 60 * 60 * 1000
    const val MAX_RESPONSE = 1 shl 20

    private val TAG_RE = Regex("""v(0|[1-9]\d{0,2})\.(0|[1-9]\d?)\.(0|[1-9]\d?)""")
    private val VERSION_RE = Regex("""(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})""")

    /** A newer release. The page is built here from the tag, never taken from the response. */
    data class Release(val version: String, val page: String)

    private fun parts(text: String, re: Regex): List<Int>? =
        re.matchEntire(text)?.groupValues?.drop(1)?.map { it.toInt() }

    private fun greater(a: List<Int>, b: List<Int>): Boolean {
        for (i in 0 until 3) if (a[i] != b[i]) return a[i] > b[i]
        return false
    }

    /** The release named by [tag] if it is newer than [current], else null. */
    fun newerRelease(tag: Any?, current: String): Release? {
        if (tag !is String) return null
        val latest = parts(tag, TAG_RE) ?: return null
        val mine = parts(current, VERSION_RE) ?: return null
        if (!greater(latest, mine)) return null
        return Release(latest.joinToString("."), RELEASE_PAGE + tag)
    }

    /** Read GitHub's "latest release" answer. Anything unexpected means no notice. */
    fun parse(body: String, current: String): Release? {
        val data = try {
            Json.parse(body)
        } catch (e: IllegalArgumentException) {
            return null
        } as? Map<*, *> ?: return null
        if (data["draft"] == true || data["prerelease"] == true) return null
        return newerRelease(data["tag_name"], current)
    }

    /** Once a day; a clock that went backwards counts as due. */
    fun due(lastCheck: Long, now: Long): Boolean {
        val gap = now - lastCheck
        return !(gap in 0 until CHECK_EVERY_MILLIS)
    }
}
