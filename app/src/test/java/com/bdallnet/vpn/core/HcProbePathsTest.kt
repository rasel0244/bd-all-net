package com.bdallnet.vpn.core

import com.bdallnet.vpn.core.SlowDnsProbe.HcPath
import com.bdallnet.vpn.core.SlowDnsProbe.TunnelCheck
import com.bdallnet.vpn.model.DnsType
import com.bdallnet.vpn.model.ResolverMode
import com.bdallnet.vpn.net.CancellationSignal
import com.bdallnet.vpn.net.ConnectionCancelledException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class HcProbePathsTest {
    private val google = ResolverCandidate("8.8.8.8:53", ResolverSource.PUBLIC, networkLabel = "mobile")
    private val carrier = ResolverCandidate("192.0.2.1:53", ResolverSource.CARRIER, networkLabel = "mobile")
    private val manual = google.copy(source = ResolverSource.MANUAL)
    private val mtus = listOf(1232, 1000, 800, 512)
    private val auto = HcProbePaths(ResolverMode.AUTO)
    private val proof = TunnelCheck(true, 678, "SSH banner")
    private val silence = TunnelCheck(false, 10000, "no tunnel reply")

    @Test fun alternateProofRetainsCarrierAndMtuAndDrainsSilentGoogle() {
        val closed = CountDownLatch(1)
        val started = CountDownLatch(1)
        val result = auto.probe(google, listOf(google, carrier), DnsType.RX, mtus, null, 25) { path, n, child, accept ->
            if (n == 1) {
                assertEquals(HcPath(google, 1232), path)
                val stop = CountDownLatch(1)
                child.onCancel { stop.countDown() }
                started.countDown()
                try {
                    check(stop.await(2, TimeUnit.SECONDS))
                    child.throwIfCancelled()
                    error("loser not cancelled")
                } finally { closed.countDown() }
            }
            assertTrue(started.await(2, TimeUnit.SECONDS))
            accept(proof)
            // A later return value cannot overwrite the first proof.
            silence
        }
        assertEquals(proof.copy(path = HcPath(carrier, 1232)), result)
        assertEquals(0L, closed.count)
    }

    @Test fun fastGoogleStillStartsExactlyOneClientInEitherMode() {
        for (mode in ResolverMode.entries) {
            val first = if (mode == ResolverMode.MANUAL) manual else google
            val opens = CopyOnWriteArrayList<HcPath>()
            val result = HcProbePaths(mode).probe(first, listOf(carrier), DnsType.RX, mtus, null) { path, _, _, accept ->
                opens += path
                proof.also(accept)
            }
            assertEquals(listOf(HcPath(first, 1232)), opens)
            assertEquals(opens.single(), result.path)
        }
    }

    @Test fun manualWithoutConfiguredSecondaryOnlyUsesItsOwnExistingMtuFallback() {
        val paths = HcProbePaths(ResolverMode.MANUAL)
        val opens = CopyOnWriteArrayList<HcPath>()
        val result = paths.probe(manual, listOf(carrier, google), DnsType.RX, mtus, null) { path, n, _, _ ->
            opens += path
            if (n == 1) silence else proof
        }
        assertEquals(listOf(HcPath(manual, 1232), HcPath(manual, 1000)), opens)
        assertEquals(HcPath(manual, 1000), result.path)
    }

    @Test fun manualChainKeepsConfiguredSecondaryAndPort() {
        val secondary = manual.copy(address = "192.0.2.2:5300")
        val paths = HcProbePaths(ResolverMode.MANUAL)
        val result = paths.probe(manual, listOf(carrier, manual, secondary), DnsType.TXT, mtus, null) { _, n, _, _ ->
            if (n == 1) silence else proof
        }
        assertEquals(HcPath(secondary, 1232), result.path)
    }

    @Test fun allFailuresAreFiniteAndNoPathRunsTwiceAcrossDiscovery() {
        val opens = CopyOnWriteArrayList<HcPath>()
        for (endpoint in listOf(google, carrier)) for (i in mtus.indices) {
            val before = opens.size
            val remaining = if (endpoint == google) listOf(carrier) else emptyList()
            val result = auto.probe(endpoint, remaining, DnsType.RX, mtus.drop(i), null) { path, _, _, _ ->
                opens += path
                silence
            }
            assertFalse(result.ok)
            assertNull(result.path)
            assertTrue(opens.size - before <= 2)
        }
        assertEquals(8, opens.size)
        assertEquals(opens.size, opens.distinct().size)
        // Record-type fallback remains independent.
        assertTrue(auto.probe(google, listOf(carrier), DnsType.FT, mtus, null) { _, _, _, _ -> proof }.ok)
    }

    @Test fun cachedLivenessFailureIsLocalToOneDiscovery() {
        auto.rejectLiveness(google.address)
        assertFalse(auto.eligible(google.address))
        val result = auto.probe(carrier, listOf(google), DnsType.RX, mtus, null) { _, n, _, _ ->
            if (n == 1) silence else proof
        }
        assertEquals(HcPath(carrier, 1000), result.path)
        assertTrue(HcProbePaths(ResolverMode.AUTO).eligible(google.address))
    }

    @Test fun lastMtuHasNoInventedFallbackOrDuplicate() {
        val opens = CopyOnWriteArrayList<HcPath>()
        val result = auto.probe(google, emptyList(), DnsType.VX, listOf(512), null) { path, _, _, _ ->
            opens += path
            silence
        }
        assertNull(result.path)
        assertEquals(listOf(HcPath(google, 512)), opens)
    }

    @Test fun disconnectDuringRaceClosesBothAndYieldsNoWinner() {
        val parent = CancellationSignal()
        val opened = CountDownLatch(2)
        val closed = CountDownLatch(2)
        val task = CompletableFuture.supplyAsync {
            runCatching {
                auto.probe(google, listOf(carrier), DnsType.RX, mtus, parent, 15) { _, _, child, _ ->
                    val stop = CountDownLatch(1)
                    child.onCancel { stop.countDown() }
                    opened.countDown()
                    try {
                        check(stop.await(3, TimeUnit.SECONDS))
                        child.throwIfCancelled()
                        proof
                    } finally { closed.countDown() }
                }
            }.exceptionOrNull()
        }
        try { assertTrue(opened.await(2, TimeUnit.SECONDS)) } finally { parent.cancel() }
        assertTrue(task.get(2, TimeUnit.SECONDS) is ConnectionCancelledException)
        assertEquals(0L, closed.count)
    }

    @Test fun loserTeardownFailureCannotPublishAWinningPath() {
        val stop = CountDownLatch(1)
        val ready = CountDownLatch(1)
        val failure = runCatching {
            auto.probe(google, listOf(carrier), DnsType.RX, mtus, null, 15) { _, n, child, accept ->
                if (n == 1) {
                    child.onCancel { stop.countDown() }
                    ready.countDown()
                    check(stop.await(2, TimeUnit.SECONDS))
                    throw HcProbeHedge.CleanupFailure()
                }
                check(ready.await(2, TimeUnit.SECONDS))
                proof.also(accept)
            }
        }.exceptionOrNull()
        assertTrue(failure is ConnectionCancelledException)
    }
}
