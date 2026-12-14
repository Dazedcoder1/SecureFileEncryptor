package io.github.dazedcoder1.sfe.core

/**
 * Translates the messages this core writes (they are always in English) into the app's language.
 *
 * Each entry pairs an English message with its translation. Both are Android format strings that
 * use only `%1$s`, `%2$s` and so on: an English message with placeholders matches any text of that
 * shape, and the parts it matched go into the same places in the translation. A text made of
 * several sentences is translated one sentence at a time. Anything unknown stays as it is.
 */
class MessageCatalog(entries: List<Pair<String, String>>) {
    private val exact = HashMap<String, String>()
    private val patterns = ArrayList<Pattern>()

    private class Pattern(val regex: Regex, val order: List<Int>, val translation: String)

    init {
        for ((english, translation) in entries) {
            if (!PLACEHOLDER.containsMatchIn(english)) {
                exact[unescape(english)] = unescape(translation)
                continue
            }
            val order = ArrayList<Int>()
            val sb = StringBuilder("^")
            var last = 0
            for (m in PLACEHOLDER.findAll(english)) {
                sb.append(Regex.escape(unescape(english.substring(last, m.range.first))))
                sb.append("(.+?)")
                order += m.groupValues[1].toInt()
                last = m.range.last + 1
            }
            sb.append(Regex.escape(unescape(english.substring(last)))).append('$')
            patterns += Pattern(Regex(sb.toString(), RegexOption.DOT_MATCHES_ALL), order, translation)
        }
        // Longer patterns first, so "a %1$s b c" wins over "a %1$s".
        patterns.sortByDescending { it.regex.pattern.length }
    }

    /** [text] in the app's language, or [text] itself when no entry matches. */
    fun translate(text: String): String {
        whole(text)?.let { return it }
        val sentences = SENTENCE_END.split(text)
        if (sentences.size < 2) return text
        var changed = false
        val out = sentences.map { s -> whole(s)?.also { changed = true } ?: s }
        return if (changed) out.joinToString(" ") else text
    }

    private fun whole(text: String): String? {
        exact[text]?.let { return it }
        for (p in patterns) {
            val m = p.regex.matchEntire(text) ?: continue
            val values = HashMap<Int, String>()
            p.order.forEachIndexed { i, n -> values[n] = m.groupValues[i + 1] }
            return fill(p.translation, values)
        }
        return null
    }

    companion object {
        private val PLACEHOLDER = Regex("%(\\d+)\\\$s")
        private val SENTENCE_END = Regex("(?<=[.!?:])\\s+(?=\\S)")

        private fun unescape(s: String) = s.replace("%%", "%")

        private fun fill(format: String, values: Map<Int, String>): String {
            val sb = StringBuilder()
            var i = 0
            while (i < format.length) {
                val c = format[i]
                if (c == '%' && i + 1 < format.length && format[i + 1] == '%') {
                    sb.append('%'); i += 2; continue
                }
                if (c == '%') {
                    val m = PLACEHOLDER.find(format, i)?.takeIf { it.range.first == i }
                    if (m != null) {
                        sb.append(values[m.groupValues[1].toInt()].orEmpty())
                        i = m.range.last + 1
                        continue
                    }
                }
                sb.append(c); i++
            }
            return sb.toString()
        }
    }
}
