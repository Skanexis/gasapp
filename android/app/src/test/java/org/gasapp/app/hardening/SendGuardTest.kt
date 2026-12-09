// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.hardening

import org.gasapp.app.core.SendGuard
import org.gasapp.app.core.SendGuard.Mode
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * 🔐 Экран переписки показывает то же решение, что примет ядро.
 *
 * Само решение принимает ядро (`GasAppError::IdentityChanged`,
 * тесты — в `gasapp-core/tests/end_to_end.rs`); здесь проверяется, что
 * экран не предлагает писать туда, куда ядро не отправит, и не
 * запрещает там, где отправит.
 */
class SendGuardTest {

    @Test
    fun an_ordinary_contact_is_open() {
        assertEquals(Mode.OPEN, SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = true))
    }

    @Test
    fun two_keys_under_one_name_ask_to_choose() {
        assertEquals(Mode.CHOOSE_KEY, SendGuard.decide(keyChanged = true, replaced = false, keyConfirmed = true))
    }

    /** Заменённый ключ — только чтение, даже если имя снова стало неоднозначным. */
    @Test
    fun a_replaced_key_is_read_only() {
        assertEquals(Mode.REPLACED, SendGuard.decide(keyChanged = false, replaced = true, keyConfirmed = true))
        assertEquals(Mode.REPLACED, SendGuard.decide(keyChanged = true, replaced = true, keyConfirmed = true))
    }

    /** 🔐 Ключ, который назвал только сервер, — сначала сверка. */
    @Test
    fun an_unconfirmed_key_asks_to_confirm() {
        assertEquals(Mode.CONFIRM_KEY, SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = false))
        // Неоднозначность имени и замена важнее: о них надо сказать первыми.
        assertEquals(Mode.CHOOSE_KEY, SendGuard.decide(keyChanged = true, replaced = false, keyConfirmed = false))
        assertEquals(Mode.REPLACED, SendGuard.decide(keyChanged = false, replaced = true, keyConfirmed = false))
    }

    /**
     * 🔐 Боту пишут без личной сверки: у программы нет ни экрана, ни
     * голоса, и сверять код безопасности не с кем. Смена ключа бота —
     * по-прежнему выбор человека, блокировка — тоже.
     */
    @Test
    fun a_bot_needs_no_personal_check() {
        assertEquals(
            Mode.OPEN,
            SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = false, isBot = true),
        )
        assertEquals(
            Mode.CHOOSE_KEY,
            SendGuard.decide(keyChanged = true, replaced = false, keyConfirmed = false, isBot = true),
        )
        assertEquals(
            Mode.REPLACED,
            SendGuard.decide(keyChanged = false, replaced = true, keyConfirmed = false, isBot = true),
        )
        assertEquals(
            Mode.BLOCKED,
            SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = false, isBot = true, blocked = true),
        )
    }

    /** 🔐 Непринятый запрос закрыт до согласия — даже при сверенном ключе. */
    @Test
    fun an_incoming_request_waits_for_consent() {
        assertEquals(
            Mode.REQUEST,
            SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = true, request = true),
        )
        assertEquals(
            Mode.REQUEST,
            SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = false, request = true),
        )
        // Смена ключа важнее: о ней надо сказать первой.
        assertEquals(
            Mode.CHOOSE_KEY,
            SendGuard.decide(keyChanged = true, replaced = false, keyConfirmed = true, request = true),
        )
    }

    /** Заблокированному писать нельзя — что бы ни было с ключом и запросом. */
    @Test
    fun a_blocked_contact_cannot_be_written_to() {
        assertEquals(
            Mode.BLOCKED,
            SendGuard.decide(keyChanged = false, replaced = false, keyConfirmed = true, blocked = true),
        )
        assertEquals(
            Mode.BLOCKED,
            SendGuard.decide(keyChanged = true, replaced = true, keyConfirmed = false, request = true, blocked = true),
        )
    }
}
