package com.github.secretnarwhal.securechats

import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import com.aliucord.patcher.PreHook
import com.aliucord.utils.ReflectUtils
import com.discord.utilities.fcm.NotificationClient
import com.discord.utilities.persister.Persister

/**
 * Removes the reply button from notifications of secure chats. Aliucord only starts plugins when Discord is opened, so
 * a reply would be sent unencrypted if it wasn't. Discord saves this list, and uses it then too.
 */
class Notifications(private val chats: Chats, private val patcher: PatcherAPI) {
    private var last: NotificationClient.SettingsV2? = null
    private var isBackgrounded = false

    fun start() {
        val method = NotificationClient::class.java.getDeclaredMethod(
            "updateSettings\$app_productionGoogleRelease",
            NotificationClient.SettingsV2::class.java,
            Boolean::class.javaPrimitiveType!!,
        )
        patcher.patch(method, PreHook { param ->
            val settings = param.args[0] as NotificationClient.SettingsV2
            last = settings
            isBackgrounded = param.args[1] as Boolean
            // While the keys are loading it stays as it was
            val blocked = chats.getEncrypting() ?: getSaved().sendBlockedChannels
            param.args[0] = settings.with("sendBlockedChannels", settings.sendBlockedChannels + blocked)
        })
        patcher.patch(method, Hook {
            @Suppress("UNCHECKED_CAST")
            val persister = ReflectUtils.getField(NotificationClient::class.java, null, "settings")
                as Persister<NotificationClient.SettingsV2>
            persister.set(persister.get(), true)
        })
    }

    private fun getSaved() = NotificationClient.INSTANCE.`getSettings$app_productionGoogleRelease`()

    fun update() {
        val settings = last ?: getSaved()
        val blocked = chats.getEncrypting() ?: return
        if (getSaved().sendBlockedChannels == settings.sendBlockedChannels + blocked) return
        NotificationClient.INSTANCE.`updateSettings$app_productionGoogleRelease`(settings, isBackgrounded)
    }
}
