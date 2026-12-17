package com.btcforplebs.fipssigner.engine

import com.btcforplebs.fipssigner.Keys
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Seals the node key at rest. On a phone: an AES key in the Android Keystore that never leaves it. */
internal interface KeySeal {
    fun seal(plain: ByteArray): ByteArray
    fun open(sealed: ByteArray): ByteArray
}

/**
 * The built-in engine's node key, kept across restarts so the npub stays the
 * same (Q-L5: a signer's door binds to the client's mesh npub). It is the
 * mesh identity only, never the user's Nostr key. Stored sealed in
 * no-backup storage, so it is not copied to another phone by a backup.
 */
internal class NodeKeyStore(private val file: File, private val seal: KeySeal) {
    /** The kept key, or a new one (saved first) when there is none or it can't be opened. */
    @Synchronized fun loadOrCreate(): ByteArray {
        if (file.exists()) {
            val k = runCatching { seal.open(file.readBytes()) }.getOrNull()
            if (k != null && k.size == 32 && runCatching { Keys.xOnly(k) }.isSuccess) return k
        }
        val k = generateSequence { Keys.randomBytes(32) }.first { runCatching { Keys.xOnly(it) }.isSuccess }
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(seal.seal(k))
        if (!tmp.renameTo(file)) throw IllegalStateException("could not save the node key")
        return k
    }

    /** Forgets the key: the next start makes a new npub. */
    @Synchronized fun reset() {
        file.delete()
    }
}

/** AES-GCM with a non-exportable Keystore key. */
internal class KeystoreSeal(private val alias: String = "fipssigner.node_key") : KeySeal {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        gen.init(
            android.security.keystore.KeyGenParameterSpec.Builder(
                alias,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or android.security.keystore.KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    override fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c.iv + c.doFinal(plain)
    }

    override fun open(sealed: ByteArray): ByteArray {
        require(sealed.size > 12 + 16)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed.copyOfRange(0, 12)))
        return c.doFinal(sealed.copyOfRange(12, sealed.size))
    }
}
