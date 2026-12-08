package com.cezila.hades.demo.backend

import java.io.File
import java.security.SecureRandom
import kotlin.system.exitProcess

/**
 * `backend payload <dir>`: writes `envelope.bin` and `payload.bin` (iv ‖ C ‖ T) issued under the
 * published example root key. The demo app ships these as assets.
 *
 * `backend other-root <dir>`: writes `envelope-other-root.bin`, an envelope of the same shape issued
 * under a fresh random root key. It is a negative-control input for the demo's instrumented test
 * (docs/android.md §10 row 3.8: InvalidBlob) and only goes into the test APK.
 *
 * Nothing is printed about the key material; k is never written anywhere.
 */
fun main(args: Array<String>) {
    if (args.size != 2 || args[0] !in setOf("payload", "other-root")) {
        System.err.println("usage: backend payload|other-root <out-dir>")
        exitProcess(2)
    }
    val out = File(args[1]).apply { mkdirs() }
    val rnd = SecureRandom()
    when (args[0]) {
        "payload" -> {
            val issued = DemoBackend.issue(DemoBackend.EXAMPLE_ROOT_KEY, rnd)
            File(out, "envelope.bin").writeBytes(issued.envelope)
            File(out, "payload.bin").writeBytes(issued.payload)
        }
        "other-root" -> {
            val otherRoot = ByteArray(16).also { rnd.nextBytes(it) }
            try {
                File(out, "envelope-other-root.bin").writeBytes(DemoBackend.issue(otherRoot, rnd).envelope)
            } finally {
                otherRoot.fill(0)
            }
        }
    }
}
