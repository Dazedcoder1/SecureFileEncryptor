package io.github.dazedcoder1.sfe

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AppSmokeTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private fun scrollTo(text: String) {
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(text))
    }

    @Test
    fun encryptPageShowsAndButtonWaitsForFiles() {
        rule.onNodeWithText("Choose what to protect").assertIsDisplayed()
        scrollTo("Add a file or folder first.")
        rule.onNodeWithText("Add a file or folder first.").assertIsDisplayed()
    }

    @Test
    fun strengthMeterReacts() {
        scrollTo("Suggest a strong password")
        // "Password" is also the label of the Lock with choice, so pick the text field.
        rule.onNode(hasText("Password") and hasSetTextAction()).performTextInput("correct horse battery staple 42")
        rule.onNodeWithText("Strength:", substring = true).assertIsDisplayed()
    }

    @Test
    fun tabsSwitchPages() {
        rule.onNodeWithText("Decrypt").performClick()
        rule.onNodeWithText("Choose encrypted files").assertIsDisplayed()
        rule.onNodeWithText("Settings").performClick()
        rule.onNodeWithText("Security level for new files", substring = true, ignoreCase = true).assertIsDisplayed()
        rule.onNodeWithText("Activity").performClick()
        rule.onNodeWithText("Nothing yet").assertIsDisplayed()
    }

    @After
    fun lockWithPasswordAgain() {
        // The Lock with choice is saved, so put it back for the other tests.
        Prefs(rule.activity).lockWithKey = false
    }

    /** Section titles show in capitals, so match them without case. */
    private fun seeTitle(text: String) {
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(text, ignoreCase = true))
        rule.onNodeWithText(text, ignoreCase = true).assertIsDisplayed()
    }

    @Test
    fun lockWithKeyAndKeysPage() {
        scrollTo("Public key")
        rule.onNodeWithText("Public key").performClick()
        seeTitle("Encrypt for")
        // Both "Encrypt for" and "Sign as" have a Manage keys button; use the first.
        rule.onAllNodesWithText("Manage keys")[0].performClick()
        seeTitle("Create a key")
        seeTitle("Add someone's key")
        scrollTo(" Back")
        rule.onNodeWithText(" Back").performClick()
        // Back on Encrypt, where the password field is hidden while Public key is chosen.
        scrollTo("Public key")
        rule.onNodeWithText("Password").performClick()
        scrollTo("Suggest a strong password")
        rule.onNodeWithText("Suggest a strong password").assertIsDisplayed()
    }

    @Test
    fun settingsShowsTheVersion() {
        // The build reads the version from the repo's VERSION file (see scripts/version.py).
        assertTrue(BuildConfig.VERSION_NAME, Regex("""\d+\.\d+\.\d+""").matches(BuildConfig.VERSION_NAME))
        rule.onNodeWithText("Settings").performClick()
        scrollTo("Version ${BuildConfig.VERSION_NAME}")
        rule.onNodeWithText("Version ${BuildConfig.VERSION_NAME}").assertIsDisplayed()
    }

    @Test
    fun roomsStartsARoom() {
        rule.onNodeWithText("Rooms").performClick()
        if (BuildConfig.SFE_RELAY_URL.isEmpty()) {
            rule.onNodeWithText("has no room server", substring = true).assertIsDisplayed()
            return
        }
        rule.onNodeWithText("Start a room").performClick()
        rule.waitUntil(30_000) {
            rule.onAllNodesWithText("Give this code to the other person", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        // The room code card now holds a QR code, so it is taller: scroll to each button first.
        scrollTo("Cancel")
        rule.onNodeWithText("Cancel").performClick()
        scrollTo("Start a room")
        rule.onNodeWithText("Start a room").assertIsDisplayed()
    }
}
