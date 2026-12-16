package org.xrayrust.deviceprobe

import android.os.SystemClock
import java.io.DataInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Synthetic destination only. The matching fixture acknowledges verified upload bytes. */
internal object TunTrial {
    private val block = ByteArray(65536) { 42 }

    private fun transfer(port: Int, direction: String, size: Int) {
        Socket().use { socket ->
            socket.soTimeout = 90000
            socket.connect(InetSocketAddress("198.51.100.7", port), 10000)
            val input = DataInputStream(socket.getInputStream())
            val output = socket.getOutputStream()
            output.write((if (direction == "ping") "ping\n" else "$direction $size\n").toByteArray())
            if (direction == "up") repeat(size / block.size) { output.write(block) }
            if (direction == "down") {
                val buffer = ByteArray(block.size)
                repeat(size / block.size) {
                    input.readFully(buffer)
                    check(buffer.contentEquals(block))
                }
            } else {
                check(input.readUnsignedShort() == 0x6f6b)
            }
        }
    }

    fun run(port: Int, result: File) {
        val pool = Executors.newFixedThreadPool(64)
        try {
            result.writeText("started\n")
            for ((direction, flows) in listOf("up" to 1, "up" to 64, "down" to 8)) {
                transfer(port, "ping", 0)
                Thread.sleep(1000)
                val start = SystemClock.elapsedRealtime()
                val jobs = List(flows) {
                    pool.submit { transfer(port, direction, 32 * 1024 * 1024 / flows) }
                }
                jobs.forEach { it.get(100, TimeUnit.SECONDS) }
                val end = SystemClock.elapsedRealtime()
                result.appendText("$direction,$flows,$start,$end\n")
                Thread.sleep(2000)
            }
            result.appendText("complete\n")
        } catch (e: Exception) {
            result.appendText("failed " + (e.cause ?: e).javaClass.simpleName + "\n")
        } finally {
            pool.shutdownNow()
        }
    }
}
