// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Платформенная обёртка Android Keystore для ключа восстановления,
 * который хранит автоматическая копия ([AutoBackup]).
 *
 * Только прячет и достаёт байты: AES-256-GCM ключом, который заведён
 * в Keystore и из оборудования не извлекается. Никакой криптографии
 * протокола здесь нет — копию шифрует и ключ растягивает ядро.
 * Отдельным файлом, чтобы исключение `check-no-crypto-in-ui.sh` было
 * выдано обёртке, а не логике копии (как `HardwareKey.kt`).
 */
internal object BackupKeyVault {

    /** Запечатать: IV (12 байт), затем шифротекст с тегом. */
    fun seal(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, existingOrNewKey())
        return cipher.iv + cipher.doFinal(plain)
    }

    /** Открыть запечатанное [seal]. */
    fun open(sealed: ByteArray): ByteArray {
        require(sealed.size > IV_BYTES) { "запись короче IV" }
        val key = keyStore().getKey(ALIAS, null) as? SecretKey ?: error("ключа в Keystore нет")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed.copyOfRange(0, IV_BYTES)))
        return cipher.doFinal(sealed.copyOfRange(IV_BYTES, sealed.size))
    }

    /** Удалить ключ из Keystore: запечатанное им больше не открыть. */
    fun destroy() {
        runCatching { keyStore().deleteEntry(ALIAS) }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun existingOrNewKey(): SecretKey {
        (keyStore().getKey(ALIAS, null) as? SecretKey)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_BITS)
            .apply {
                // Как у ключа базы (`TeeKey`): «только разблокированный
                // телефон» — с Android 15, где это работает надёжно.
                if (Build.VERSION.SDK_INT >= UNLOCKED_ONLY_SINCE) setUnlockedDeviceRequired(true)
            }
            .build()

        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
            .apply { init(spec) }
            .generateKey()
    }

    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "gasapp_backup_key_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val KEY_BITS = 256
    private const val UNLOCKED_ONLY_SINCE = 35
}
