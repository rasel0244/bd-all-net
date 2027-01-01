package com.bdallnet.vpn.vpn

import com.bdallnet.vpn.core.ProcessTail
import java.io.*
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Test

class PerformanceRecoveryTest {
    private class TestProcess : Process() {
        val done = CountDownLatch(1)
        val waiting = CountDownLatch(1)
        override fun getInputStream() = ByteArrayInputStream(byteArrayOf())
        override fun getErrorStream() = inputStream
        override fun getOutputStream() = ByteArrayOutputStream()
        override fun waitFor(): Int { waiting.countDown(); done.await(); return 0 }
        override fun destroy() = done.countDown()
        override fun exitValue() = if (done.count == 0L) 0 else throw IllegalThreadStateException()
    }

    @Test fun logEofIsNotCoreDeathAndStoppingSuppressesCallback() {
        for (manual in listOf(false, true)) {
            val process = TestProcess()
            val tail = ProcessTail(process,"test") {}
            val signal = CountDownLatch(1)
            tail.onExit = { signal.countDown() }
            tail.start()
            try {
                assertTrue(process.waiting.await(2,TimeUnit.SECONDS))
                assertEquals(1L,signal.count)
                if (manual) tail.stop()
                process.destroy()
                assertEquals(!manual,signal.await(if (manual) 100 else 2000,TimeUnit.MILLISECONDS))
            } finally { tail.stop();process.destroy() }
        }
    }

    @Test fun duplicateDnsBurstLeavesRoomForUnrelatedLookup() {
        val gate = CountDownLatch(1)
        val calls = AtomicInteger()
        val f = DnsForwarder(opener={_,_,_->error("TCP not expected")},log={},timeoutMs=5000,
            slowDnsUdpMode=true,cellularHc=true,cacheScope="duplicate-burst",udpQuery={_,_,q,_->
                calls.incrementAndGet(); gate.await(3,TimeUnit.SECONDS)
                (q+byteArrayOf(0xc0.toByte(),12,0,1,0,1,0,0,0,30,0,4,1,2,3,4)).also {
                    it[2]=0x81.toByte();it[7]=1
                }
            })
        val replies=LinkedBlockingQueue<Int>()
        try {
            repeat(97) { id ->
                val q=byteArrayOf(0,id.toByte(),1,0,0,1,0,0,0,0,0,0,1,if(id==96) 98 else 97,3,99,111,109,0,0,1,0,1)
                f.handleQuery("1.1.1.1",q) { r -> replies.offer(if(r[7].toInt()==1 && r[1]==id.toByte()) id else -1) }
            }
            gate.countDown()
            assertEquals((0..96).toSet(),List(97){replies.poll(3,TimeUnit.SECONDS)?:error("missing reply")}.toSet())
            assertTrue(calls.get() in 2..5)
        } finally { gate.countDown(); f.close() }
    }
}
