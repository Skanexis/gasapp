// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import org.gasapp.app.R

/**
 * 🔐 Подтверждение владельцем телефона — для «Максимальной защиты»
 * ([TeeKey.createGuarded]): сильная биометрия или пароль устройства.
 * После него ключ базы в Keystore работает несколько секунд.
 */
object DeviceAuth {
    /** `true` — подтверждено; вызывать с главного потока. */
    suspend fun confirm(activity: FragmentActivity): Boolean = suspendCancellableCoroutine { continuation ->
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (continuation.isActive) continuation.resume(true)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (continuation.isActive) continuation.resume(false)
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(activity.getString(R.string.max_protection_prompt))
            .setSubtitle(activity.getString(R.string.max_protection_prompt_hint))
            .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
            .build()
        runCatching { prompt.authenticate(info) }.onFailure { if (continuation.isActive) continuation.resume(false) }
        continuation.invokeOnCancellation { runCatching { prompt.cancelAuthentication() } }
    }
}
