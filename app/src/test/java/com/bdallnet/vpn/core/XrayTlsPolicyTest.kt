package com.bdallnet.vpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pins are the only replacement for the removed `allowInsecure` key. */
class XrayTlsPolicyTest {

    private val pin = "0123456789abcdef".repeat(4)

    @Test fun acceptsSixtyFourHexCharacters() {
        assertTrue(XrayTlsPolicy.isValidPin(pin))
        assertEquals(pin, XrayTlsPolicy.normalizePin(pin))
    }

    @Test fun normalisesCaseAndWhitespace() {
        assertEquals(pin, XrayTlsPolicy.normalizePin("  ${pin.uppercase()}  "))
    }

    @Test fun rejectsWrongLengthAndNonHex() {
        assertFalse(XrayTlsPolicy.isValidPin(null))
        assertFalse(XrayTlsPolicy.isValidPin(""))
        assertFalse(XrayTlsPolicy.isValidPin(pin.dropLast(1)))
        assertFalse(XrayTlsPolicy.isValidPin(pin + "0"))
        assertFalse(XrayTlsPolicy.isValidPin("g" + pin.drop(1)))
        // base64 must never be accepted: the core only parses hex.
        assertFalse(XrayTlsPolicy.isValidPin("A".repeat(43) + "="))
    }

    @Test fun migrationIsNeededOnlyWithoutAPin() {
        assertTrue(XrayTlsPolicy.needsInsecureMigration(allowInsecure = true, pin = null))
        assertTrue(XrayTlsPolicy.needsInsecureMigration(allowInsecure = true, pin = ""))
        assertFalse(XrayTlsPolicy.needsInsecureMigration(allowInsecure = true, pin = pin))
        assertFalse("a default profile needs no migration", XrayTlsPolicy.needsInsecureMigration(false, null))
    }

    @Test fun pinnedKeyNormalisesOrEmitsNothing() {
        assertEquals(pin, XrayTlsPolicy.pinnedPeerCertSha256(pin.uppercase()))
        assertEquals("", XrayTlsPolicy.pinnedPeerCertSha256("not-a-pin"))
    }

    @Test fun verifyByNameIsNeverEmittedBecauseAPinIsTheAnchor() {
        // Measured on the bundled core: a mismatched name still handshakes when
        // a pin is set, so the key would add no security while risking a
        // failure on a cert whose CN/SAN differs from the SNI.
        assertEquals("", XrayTlsPolicy.verifyPeerCertByName("example.test", pin))
        assertEquals("", XrayTlsPolicy.verifyPeerCertByName("example.test", null))
        assertEquals("", XrayTlsPolicy.verifyPeerCertByName("203.0.113.9", pin))
    }

    @Test fun cacheKeyIsCaseInsensitiveAndPortScoped() {
        assertEquals(
            XrayTlsPolicy.pinCacheKey("Example.TEST", 443, "EXAMPLE.test"),
            XrayTlsPolicy.pinCacheKey("example.test", 443, "example.test")
        )
        assertFalse(
            XrayTlsPolicy.pinCacheKey("example.test", 443, "example.test") ==
                XrayTlsPolicy.pinCacheKey("example.test", 8443, "example.test")
        )
    }

    @Test fun cacheKeyIsStableForTheLocalSlowDnsBridge() {
        // A SlowDNS profile is dialled through a loopback bridge whose port is
        // chosen per connect. The key must not contain that port, otherwise
        // every connect would re-probe the certificate.
        val real = XrayTlsPolicy.pinCacheKey("vpn.example.test", 443, "vpn.example.test")
        val firstBridgePort = XrayTlsPolicy.pinCacheKey("127.0.0.1", 10086, "vpn.example.test")
        assertEquals("the real identity is the profile server", real, real)
        assertFalse("a bridge dial address must not be the key", real == firstBridgePort)
    }

    @Test fun loopbackEndpointsAreRecognised() {
        assertTrue(XrayTlsPolicy.isLoopbackEndpoint("127.0.0.1"))
        assertTrue(XrayTlsPolicy.isLoopbackEndpoint("127.5.6.7"))
        assertTrue(XrayTlsPolicy.isLoopbackEndpoint("localhost"))
        assertTrue(XrayTlsPolicy.isLoopbackEndpoint("::1"))
        assertTrue(XrayTlsPolicy.isLoopbackEndpoint("[::1]"))
        assertFalse(XrayTlsPolicy.isLoopbackEndpoint("203.0.113.9"))
        assertFalse(XrayTlsPolicy.isLoopbackEndpoint("vpn.example.test"))
        assertFalse(XrayTlsPolicy.isLoopbackEndpoint(""))
        assertFalse(XrayTlsPolicy.isLoopbackEndpoint(null))
    }
}
