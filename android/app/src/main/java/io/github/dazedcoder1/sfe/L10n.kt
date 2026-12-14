package io.github.dazedcoder1.sfe

import android.content.Context
import android.content.res.Configuration
import android.content.res.Resources
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import io.github.dazedcoder1.sfe.core.MessageCatalog
import java.util.Locale

/**
 * The app's text, in the language picked in Settings. English is the default, whatever the
 * phone's language; "system" follows the phone. Every string lives in res/values/strings.xml,
 * with the Hindi text in res/values-hi/strings.xml.
 */
object L10n {
    /** The choices in Settings, in order. */
    val CHOICES = listOf("en", "hi", "system")

    @Volatile private var res: Resources? = null
    @Volatile private var english: Resources? = null
    @Volatile private var catalog: MessageCatalog? = null

    /** [base] set to the language in [choice] ("en", "hi" or "system"). Also makes it the app's text. */
    fun wrap(base: Context, choice: String): Context {
        val ctx = if (choice == "system" || choice !in CHOICES) base else base.withLocale(Locale.forLanguageTag(choice))
        res = ctx.resources
        english = base.withLocale(Locale.ENGLISH).resources
        catalog = null
        return ctx
    }

    /** Make sure the text is ready, for code that can run before the screen opens. */
    fun ensure(context: Context) {
        if (res == null) wrap(context.applicationContext ?: context, Prefs(context).language)
    }

    internal fun resources(): Resources = res ?: error("L10n is not set up yet")

    /**
     * A message from the core (always English) in the app's language. The core's messages are
     * listed in the core_messages array; anything not there stays as it is.
     */
    fun message(text: String): String {
        val r = res ?: return text
        val c = catalog ?: buildCatalog(r, english ?: r).also { catalog = it }
        return c.translate(text)
    }

    private fun buildCatalog(r: Resources, en: Resources): MessageCatalog {
        val local = r.getStringArray(R.array.core_messages)
        val english = en.getStringArray(R.array.core_messages)
        if (local.contentEquals(english)) return MessageCatalog(emptyList())
        return MessageCatalog(english.zip(local))
    }

    private fun Context.withLocale(locale: Locale): Context {
        val config = Configuration(resources.configuration).apply { setLocale(locale) }
        return createConfigurationContext(config)
    }
}

/** The string [id], filled in with [args]. */
fun tr(@StringRes id: Int, vararg args: Any): String {
    val r = L10n.resources()
    return if (args.isEmpty()) r.getString(id) else r.getString(id, *args)
}

/** The plural string [id] for [count], with the count as its first value. */
fun trn(@PluralsRes id: Int, count: Int, vararg args: Any): String =
    L10n.resources().getQuantityString(id, count, count, *args)

/** A message from the core, in the app's language. */
fun message(text: String): String = L10n.message(text)
