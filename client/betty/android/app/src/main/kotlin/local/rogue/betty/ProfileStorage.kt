package local.rogue.betty

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Called only on the serial profile executor. No secrets go into intents or prefs. */
internal class ProfileStorage(context: Context) {
    private val directory = context.noBackupFilesDir
    private val alias = "betty.profiles.v1"

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create && !store.containsAlias(alias))
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }.generateKey()
    }

    fun access(op: Int, name: String, data: ByteArray): ByteArray {
        require(name == "profiles.v1" || name.matches(Regex("pending\\.[a-f0-9]{64}")))
        val file = AtomicFile(File(directory, name))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        when (op) {
            0 -> {
                val raw = try {
                    file.readFully()
                } catch (e: FileNotFoundException) {
                    if (file.baseFile.exists()) throw e
                    return byteArrayOf()
                }
                check(raw.size > 28)
                cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, raw, 0, 12))
                cipher.updateAAD(name.toByteArray())
                return cipher.doFinal(raw, 12, raw.size - 12)
            }
            1 -> {
                cipher.init(Cipher.ENCRYPT_MODE, key(true))
                cipher.updateAAD(name.toByteArray())
                val iv = cipher.iv
                check(iv.size == 12)
                val sealed = cipher.doFinal(data)
                val output = file.startWrite()
                // AtomicFile can log sync/rename failures without throwing.
                // Never redeem an invitation until its pending key is committed.
                val written = try {
                    output.write(iv)
                    output.write(sealed)
                    output.fd.sync()
                    Os.fstat(output.fd)
                } catch (e: Exception) {
                    file.failWrite(output)
                    throw e
                }
                file.finishWrite(output)
                val saved = Os.stat(file.baseFile.path)
                check(saved.st_dev == written.st_dev && saved.st_ino == written.st_ino)
            }
            2 -> {
                file.delete()
                check(!file.baseFile.exists())
            }
            else -> error("Unknown storage operation")
        }
        return byteArrayOf()
    }
}
