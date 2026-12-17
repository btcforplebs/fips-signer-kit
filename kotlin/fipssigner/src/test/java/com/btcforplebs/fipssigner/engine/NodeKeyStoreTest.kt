package com.btcforplebs.fipssigner.engine

import com.btcforplebs.fipssigner.FipsSignerException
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
        var fail: Exception? = null
        override fun seal(plain: ByteArray) = ByteArray(12) { 9 } + plain.map { (it.toInt() xor 0x5a).toByte() } + ByteArray(16)
        override fun open(sealed: ByteArray): ByteArray {
            fail?.let { throw it }
            check(sealed[0] == 9.toByte())
            return sealed.copyOfRange(12, 44).map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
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
        assertFalse(f.readBytes().copyOfRange(12, 44).contentEquals(a))
        NodeKeyStore(f, seal).reset()
        assertFalse(NodeKeyStore(f, seal).loadOrCreate().contentEquals(a))
        dir.deleteRecursively()
    }

    @Test
    fun aTransientOpenErrorKeepsTheFileAndThrows() {
        val dir = Files.createTempDirectory("nk").toFile()
        val f = File(dir, "node_key.bin")
        val seal = FakeSeal()
        val a = NodeKeyStore(f, seal).loadOrCreate()
        val before = f.readBytes()
        seal.fail = java.security.ProviderException("keystore busy")
        val e = runCatching { NodeKeyStore(f, seal).loadOrCreate() }.exceptionOrNull()
        assertTrue("$e", e is FipsSignerException.NoMesh)
        assertArrayEquals(before, f.readBytes())
        seal.fail = null
        assertArrayEquals(a, NodeKeyStore(f, seal).loadOrCreate()) // same npub once the Keystore answers
        dir.deleteRecursively()
    }

    @Test
    fun onlyAPermanentFailureOrABrokenWriteMakesANewKey() {
        val dir = Files.createTempDirectory("nk").toFile()
        val f = File(dir, "node_key.bin")
        val seal = FakeSeal()
        val a = NodeKeyStore(f, seal).loadOrCreate()
        seal.fail = javax.crypto.AEADBadTagException("wrong key")
        val b = NodeKeyStore(f, seal).loadOrCreate()
        assertFalse(b.contentEquals(a))
        seal.fail = null
        assertArrayEquals(b, NodeKeyStore(f, seal).loadOrCreate())
        f.writeBytes(ByteArray(0)) // power lost mid-write on an old build
        val c = NodeKeyStore(f, seal).loadOrCreate()
        assertFalse(c.contentEquals(b))
        assertTrue(f.length() >= NodeKeyStore.MIN_SEALED)
        dir.deleteRecursively()
    }

    @Test
    fun anAliasWithNoKeyThrowsAndMakesNoNewKey() {
        val k = javax.crypto.spec.SecretKeySpec(ByteArray(32) { 1 }, "AES")
        var made = 0
        val create = { made++; javax.crypto.spec.SecretKeySpec(ByteArray(32) { 2 }, "AES") }
        assertEquals(k, existingOrNew(true, { k }, create))
        assertEquals(0, made)
        val e = runCatching { existingOrNew(true, { null }, create) }.exceptionOrNull()
        assertTrue("$e", e is FipsSignerException.NoMesh)
        assertEquals(0, made)
        existingOrNew(false, { null }, create)
        assertEquals(1, made)
    }
}
