package io.github.dazedcoder1.sfe

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Runs the crypto round trip on the phone's own runtime (ART), not just the JVM. */
@RunWith(AndroidJUnit4::class)
class CoreOnDeviceTest {
    @Test
    fun roundTripOnDevice() {
        assertEquals("SFE_SELFTEST OK", SelfTest.run())
    }
}
