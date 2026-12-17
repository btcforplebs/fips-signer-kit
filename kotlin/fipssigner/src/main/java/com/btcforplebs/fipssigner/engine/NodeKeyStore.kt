package com.btcforplebs.fipssigner.engine

import com.btcforplebs.fipssigner.FipsSignerException
import com.btcforplebs.fipssigner.Keys
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Seals the node key at rest. On a phone: an AES key in the Android Keystore that never leaves it. */
internal interface KeySeal {
    fun seal(plain: ByteArray): ByteArray
    fun open(sealed: ByteArray): ByteArray

    /** True only when [e] from [open] means the sealed key can never be opened again (wrong tag, key invalidated). */
    fun isPermanent(e: Throwable): Boolean = e is javax.crypto.AEADBadTagException
}

/**
 * The built-in engine's node key, kept across restarts so the npub stays the
 * same (Q-L5: a signer's door binds to the client's mesh npub). It is the
 * mesh identity only, never the user's Nostr key. Stored sealed in
 * no-backup storage, so it is not copied to another phone by a backup.
 */
internal class NodeKeyStore(private val file: File, private val seal: KeySeal) {
    /**
     * The kept key, or a new one (saved first) when there is none or the
     * kept one can never be opened again (too short, wrong tag, Keystore key
     * invalidated). Any other error (Keystore busy, I/O) throws NoMesh and
     * leaves the file alone: a transient error must never change the npub.
     */
    @Synchronized fun loadOrCreate(): ByteArray {
        if (file.exists()) {
            val sealed = try {
                file.readBytes()
            } catch (e: java.io.IOException) {
                throw FipsSignerException.NoMesh("could not read the node key (${e.javaClass.simpleName})")
            }
            if (sealed.size >= MIN_SEALED) {
                val k = try {
                    seal.open(sealed)
                } catch (e: Exception) {
                    if (!seal.isPermanent(e)) throw FipsSignerException.NoMesh("could not open the node key (${e.javaClass.simpleName})")
                    null
                }
                if (k != null) {
                    if (k.size == 32 && runCatching { Keys.xOnly(k) }.isSuccess) return k
                    k.fill(0)
                }
            }
        }
        val k = generateSequence { Keys.randomBytes(32) }.first { runCatching { Keys.xOnly(it) }.isSuccess }
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        FileOutputStream(tmp).use {
            it.write(seal.seal(k))
            it.fd.sync()
        }
        if (!tmp.renameTo(file)) throw FipsSignerException.NoMesh("could not save the node key")
        return k
    }

    companion object {
        /** 12-byte IV + 1 byte + 16-byte tag: anything shorter is a broken write. */
        const val MIN_SEALED = 29
    }

    /** Forgets the key: the next start makes a new npub. */
    @Synchronized fun reset() {
        file.delete()
    }
}

/**
 * The Keystore key under an alias: the one there, or a new one only when the
 * alias is absent. An alias that exists but gives no key throws NoMesh;
 * making a new key would overwrite it and change the npub for good.
 */
internal fun existingOrNew(exists: Boolean, get: () -> SecretKey?, create: () -> SecretKey): SecretKey {
    if (!exists) return create()
    return get() ?: throw FipsSignerException.NoMesh("the Keystore has the node key's alias but gave no key")
}

/** AES-GCM with a non-exportable Keystore key. */
internal class KeystoreSeal(private val alias: String = "fipssigner.node_key") : KeySeal {
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return existingOrNew(ks.containsAlias(alias), { ks.getKey(alias, null) as? SecretKey }) { generate() }
    }

    private fun generate(): SecretKey {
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

    override fun isPermanent(e: Throwable): Boolean =
        e is javax.crypto.AEADBadTagException || e is android.security.keystore.KeyPermanentlyInvalidatedException

    override fun seal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c.iv + c.doFinal(plain)
    }

    override fun open(sealed: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, sealed.copyOfRange(0, 12)))
        return c.doFinal(sealed.copyOfRange(12, sealed.size))
    }
}
