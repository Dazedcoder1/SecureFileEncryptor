package io.github.dazedcoder1.sfe.core

/**
 * Just enough JSON for the metadata segment: a writer for flat objects and a
 * strict parser. Kept here so the core has no platform dependency.
 */
internal object Json {
    fun obj(vararg pairs: Pair<String, Any?>): String = buildString { write(this, linkedMapOf(*pairs)) }

    /** Write a value: null, String, Number, Boolean, Map with String keys, or List. */
    fun write(sb: StringBuilder, v: Any?) {
        when (v) {
            null -> sb.append("null")
            is String -> string(sb, v)
            is Double -> sb.append(if (v == Math.floor(v) && !v.isInfinite() && kotlin.math.abs(v) < 1e15) "${v.toLong()}.0" else v.toString())
            is Number, is Boolean -> sb.append(v.toString())
            is Map<*, *> -> {
                sb.append('{')
                v.entries.forEachIndexed { i, (k, x) ->
                    if (i > 0) sb.append(',')
                    string(sb, k as String)
                    sb.append(':')
                    write(sb, x)
                }
                sb.append('}')
            }
            is List<*> -> {
                sb.append('[')
                v.forEachIndexed { i, x ->
                    if (i > 0) sb.append(',')
                    write(sb, x)
                }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("unsupported value")
        }
    }

    private fun string(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c.code < 0x20 || c.code > 0x7e -> sb.append("\\u%04x".format(c.code))
                else -> sb.append(c)
            }
        }
        sb.append('"')
    }

    fun parse(text: String): Any? {
        val p = Parser(text)
        p.ws()
        val v = p.value(0)
        p.ws()
        if (!p.end()) throw IllegalArgumentException("trailing data")
        return v
    }

    fun parseMetadata(text: String): Metadata {
        val m = parse(text) as? Map<*, *> ?: throw IllegalArgumentException("not an object")
        fun long(key: String): Long? = when (val v = m[key]) {
            is Long -> v
            is Double -> v.toLong()
            else -> null
        }
        return Metadata(
            kind = m["kind"] as? String ?: throw IllegalArgumentException("no kind"),
            name = m["name"]?.toString() ?: "",
            size = long("size"),
            files = long("files"),
            mtime = (m["mtime"] as? Number)?.toDouble(),
        )
    }

    private class Parser(val s: String) {
        var i = 0

        fun end() = i >= s.length

        fun ws() {
            while (i < s.length && s[i] in " \t\r\n") i++
        }

        fun fail(): Nothing = throw IllegalArgumentException("bad JSON at $i")

        fun value(depth: Int): Any? {
            if (depth > 32 || end()) fail()
            return when (s[i]) {
                '{' -> {
                    i++
                    val map = LinkedHashMap<String, Any?>()
                    ws()
                    if (!end() && s[i] == '}') {
                        i++
                        return map
                    }
                    while (true) {
                        ws()
                        if (end() || s[i] != '"') fail()
                        val k = string()
                        ws()
                        if (end() || s[i] != ':') fail()
                        i++
                        ws()
                        map[k] = value(depth + 1)
                        ws()
                        if (end()) fail()
                        if (s[i] == ',') {
                            i++
                            continue
                        }
                        if (s[i] == '}') {
                            i++
                            return map
                        }
                        fail()
                    }
                    @Suppress("UNREACHABLE_CODE")
                    map
                }
                '[' -> {
                    i++
                    val list = ArrayList<Any?>()
                    ws()
                    if (!end() && s[i] == ']') {
                        i++
                        return list
                    }
                    while (true) {
                        ws()
                        list += value(depth + 1)
                        ws()
                        if (end()) fail()
                        if (s[i] == ',') {
                            i++
                            continue
                        }
                        if (s[i] == ']') {
                            i++
                            return list
                        }
                        fail()
                    }
                    @Suppress("UNREACHABLE_CODE")
                    list
                }
                '"' -> string()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> number()
            }
        }

        fun literal(word: String, v: Any?): Any? {
            if (!s.startsWith(word, i)) fail()
            i += word.length
            return v
        }

        fun number(): Any {
            val start = i
            if (i < s.length && s[i] == '-') i++
            while (i < s.length && s[i].isDigit()) i++
            var frac = false
            if (i < s.length && s[i] == '.') {
                frac = true
                i++
                while (i < s.length && s[i].isDigit()) i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                frac = true
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                while (i < s.length && s[i].isDigit()) i++
            }
            val text = s.substring(start, i)
            if (text.isEmpty() || text == "-") fail()
            return if (frac) text.toDoubleOrNull() ?: fail() else text.toLongOrNull() ?: text.toDoubleOrNull() ?: fail()
        }

        fun string(): String {
            i++ // opening quote
            val sb = StringBuilder()
            while (true) {
                if (end()) fail()
                val c = s[i++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (end()) fail()
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000c')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) fail()
                                sb.append(s.substring(i, i + 4).toIntOrNull(16)?.toChar() ?: fail())
                                i += 4
                            }
                            else -> fail(e)
                        }
                    }
                    c.code < 0x20 -> fail()
                    else -> sb.append(c)
                }
            }
        }

        fun fail(@Suppress("UNUSED_PARAMETER") c: Char): Nothing = fail()
    }
}
