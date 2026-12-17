package com.btcforplebs.fipssigner.engine

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class NodeKeyStoreTest {
    /** XOR stand-in for the Keystore seal; enough to see the file is not the raw key. */
    private class FakeSeal : KeySeal {
        var broken = false
        override fun seal(plain: ByteArray) = byteArrayOf(9) + plain.map { (it.toInt() xor 0x5a).toByte() }
        override fun open(sealed: ByteArray): ByteArray {
            check(!broken && sealed[0] == 9.toByte())
            return sealed.copyOfRange(1, sealed.size).map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
        }
    }

    @Test
    fun theKeyIsKeptAcrossRestartsAndStoredSealed() {
        val dir = Files.createTempDirectory("nk").toFile()
        val f = File(dir, "fipssigner/node_key.bin")
        val seal = FakeSeal()
        val a = NodeKeyStore(f, seal).loadOrCreate()
        val b = NodeKeyStore(f, seal).loadOrCreate() // a new process
        assertArrayEquals(a, b)
        assertEquals(32, a.size)
        assertFalse(f.readBytes().copyOfRange(1, 33).contentEquals(a))
        NodeKeyStore(f, seal).reset()
        assertFalse(NodeKeyStore(f, seal).loadOrCreate().contentEquals(a))
        dir.deleteRecursively()
    }

    @Test
    fun anUnreadableKeyIsReplacedNotFatal() {
        val dir = Files.createTempDirectory("nk").toFile()
        val f = File(dir, "node_key.bin")
        val seal = FakeSeal()
        val a = NodeKeyStore(f, seal).loadOrCreate()
        seal.broken = true // Keystore key gone (app data restored elsewhere)
        val b = runCatching { NodeKeyStore(f, seal).loadOrCreate() }
        // Opening fails, so a new key is made; sealing with a broken seal still works here.
        assertTrue(b.isSuccess)
        assertFalse(b.getOrThrow().contentEquals(a))
        dir.deleteRecursively()
    }
}
