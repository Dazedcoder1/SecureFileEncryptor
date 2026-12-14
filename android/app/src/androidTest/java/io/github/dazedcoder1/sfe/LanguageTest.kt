package io.github.dazedcoder1.sfe

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** The language setting: English by default, Hindi when picked, core messages translated too. */
@RunWith(AndroidJUnit4::class)
class LanguageTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @After
    fun backToEnglish() {
        L10n.wrap(context, "en")
    }

    @Test
    fun englishByDefault() {
        L10n.wrap(context, "en")
        assertEquals("Settings", tr(R.string.settings))
        assertEquals("Open photo.jpg", tr(R.string.open_name, "photo.jpg"))
        assertEquals("3 files", trn(R.plurals.files, 3))
        assertEquals("The other device left the room.", message("The other device left the room."))
    }

    @Test
    fun hindiWhenPicked() {
        L10n.wrap(context, "hi")
        assertEquals("सेटिंग्स", tr(R.string.settings))
        assertEquals("photo.jpg खोलें", tr(R.string.open_name, "photo.jpg"))
        assertEquals("3 फ़ाइलें", trn(R.plurals.files, 3))
        assertEquals("1 फ़ाइल", trn(R.plurals.files, 1))
        assertEquals("दूसरे डिवाइस ने रूम छोड़ दिया।", message("The other device left the room."))
        assertEquals("कुंजी “Sam” का पासफ़्रेज़ गलत है।", message("The passphrase for the key “Sam” is incorrect."))
        assertEquals("Something new from the core.", message("Something new from the core."))
    }
}
