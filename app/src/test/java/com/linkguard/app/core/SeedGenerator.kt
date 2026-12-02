package com.linkguard.app.core

import org.junit.Assume.assumeNotNull
import org.junit.Test
import java.io.File

/**
 * Not a real test: builds app/src/main/assets/seed/ from raw feed files with the exact runtime
 * code. Skipped unless run with -PseedIn=<dir containing openphish.txt, phishing_database.txt>.
 */
class SeedGenerator {
    @Test fun generate() {
        val inDir = System.getProperty("linkguard.seedIn")
        assumeNotNull(inDir)
        val outDir = File(System.getProperty("linkguard.seedOut")).apply { mkdirs() }
        for (feed in Feeds.ALL) {
            val src = File(inDir, "${feed.id}.txt")
            if (!src.exists()) continue
            val hashes = src.bufferedReader().use { FeedCompiler.compile(it, feed.format) }
            check(hashes.size >= feed.minEntries) { "${feed.id}: only ${hashes.size}" }
            val n = HashList.write(hashes, File(outDir, "${feed.id}.bin"))
            println("seed ${feed.id}: $n entries")
        }
        File(outDir, "timestamp.txt").writeText(System.currentTimeMillis().toString())
    }
}
