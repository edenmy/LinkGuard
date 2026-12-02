package com.linkguard.app.core

import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteOrder
import java.nio.LongBuffer
import java.nio.channels.FileChannel

/**
 * A sorted, de-duplicated array of 64-bit hashes stored as a flat big-endian file and
 * memory-mapped for lookups. No parsing at startup: opening a 1M-entry list costs ~nothing and a
 * lookup is a binary search (< 1 µs).
 */
class HashList private constructor(private val buf: LongBuffer) {

    val size: Int get() = buf.limit()

    operator fun contains(h: Long): Boolean {
        var lo = 0
        var hi = buf.limit() - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val v = buf.get(mid)
            when {
                v < h -> lo = mid + 1
                v > h -> hi = mid - 1
                else -> return true
            }
        }
        return false
    }

    companion object {
        fun open(file: File): HashList? {
            if (!file.exists() || file.length() % 8L != 0L) return null
            RandomAccessFile(file, "r").use { raf ->
                val mapped = raf.channel.map(FileChannel.MapMode.READ_ONLY, 0, raf.length())
                return HashList(mapped.order(ByteOrder.BIG_ENDIAN).asLongBuffer())
            }
        }

        fun fromArray(values: LongArray): HashList {
            val sorted = values.sortedDistinct()
            return HashList(LongBuffer.wrap(sorted))
        }

        /** Sorts, de-duplicates and writes [values] to [file] (via a temp file + rename). */
        fun write(values: LongArray, file: File): Int {
            val sorted = values.sortedDistinct()
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, file.name + ".tmp")
            DataOutputStream(FileOutputStream(tmp).buffered(1 shl 16)).use { out ->
                for (v in sorted) out.writeLong(v)
            }
            if (!tmp.renameTo(file)) {
                file.delete()
                check(tmp.renameTo(file)) { "rename failed for $file" }
            }
            return sorted.size
        }

        private fun LongArray.sortedDistinct(): LongArray {
            if (isEmpty()) return this
            val a = copyOf().also { it.sort() }
            var n = 1
            for (i in 1 until a.size) if (a[i] != a[n - 1]) a[n++] = a[i]
            return a.copyOf(n)
        }
    }
}
