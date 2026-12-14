package io.github.dazedcoder1.sfe.core

import kotlin.test.Test
import kotlin.test.assertEquals

class MessageCatalogTest {
    private val catalog = MessageCatalog(
        listOf(
            "The password is incorrect for this file." to "इस फ़ाइल के लिए पासवर्ड गलत है।",
            "Use at least %1\$s characters." to "कम से कम %1\$s अक्षर रखें।",
            "Argon2id, %1\$s MiB, %2\$s passes, %3\$s lanes" to "Argon2id, %1\$s MiB, %2\$s पास, %3\$s लेन",
            "You already have the key “%1\$s”." to "कुंजी “%1\$s” पहले से आपके पास है।",
            "This file uses format version %1\$s, which this version of the app cannot open." to
                "यह फ़ाइल फ़ॉर्मैट संस्करण %1\$s का उपयोग करती है, जिसे ऐप का यह संस्करण नहीं खोल सकता।",
            "Two %2\$s before %1\$s." to "पहले %1\$s, फिर %2\$s।",
            "100%% sure." to "100% पक्का।",
        ),
    )

    @Test
    fun exactMessages() {
        assertEquals("इस फ़ाइल के लिए पासवर्ड गलत है।", catalog.translate("The password is incorrect for this file."))
        assertEquals("100% पक्का।", catalog.translate("100% sure."))
    }

    @Test
    fun placeholdersCarryOver() {
        assertEquals("कम से कम 8 अक्षर रखें।", catalog.translate("Use at least 8 characters."))
        assertEquals("Argon2id, 64 MiB, 3 पास, 4 लेन", catalog.translate("Argon2id, 64 MiB, 3 passes, 4 lanes"))
        assertEquals("कुंजी “Work laptop” पहले से आपके पास है।", catalog.translate("You already have the key “Work laptop”."))
        assertEquals("पहले a, फिर b।", catalog.translate("Two b before a."))
    }

    @Test
    fun sentencesAreTranslatedOneByOne() {
        assertEquals(
            "इस फ़ाइल के लिए पासवर्ड गलत है। कम से कम 12 अक्षर रखें।",
            catalog.translate("The password is incorrect for this file. Use at least 12 characters."),
        )
        assertEquals(
            "Something new. इस फ़ाइल के लिए पासवर्ड गलत है।",
            catalog.translate("Something new. The password is incorrect for this file."),
        )
    }

    @Test
    fun unknownTextStaysAsItIs() {
        assertEquals("Something else entirely.", catalog.translate("Something else entirely."))
        assertEquals("", catalog.translate(""))
        assertEquals("Use at least characters.", catalog.translate("Use at least characters."))
    }

    @Test
    fun emptyCatalogChangesNothing() {
        assertEquals("The password is incorrect for this file.", MessageCatalog(emptyList()).translate("The password is incorrect for this file."))
    }
}
