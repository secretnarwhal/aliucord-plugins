package com.github.secretnarwhal.securechats

import com.aliucord.PluginManager
import com.aliucord.entities.Plugin
import java.lang.reflect.InvocationTargetException

private const val NAME = "EncryptDMs"

/** EncryptDMs leaves all DMs and groups to this plugin, and does its part when it is asked here. It may not be installed */
object EncryptDMsLink : Passwords {
    private fun getPlugin(): Plugin? = PluginManager.plugins[NAME]?.takeIf { PluginManager.isPluginEnabled(NAME) }

    override fun encrypt(draft: Draft): String {
        val plugin = getPlugin() ?: return draft.text
        val long = Long::class.javaPrimitiveType!!
        val method = try {
            plugin.javaClass.getMethod("encryptFor", long, long, String::class.java, Boolean::class.javaPrimitiveType!!)
        } catch (_: NoSuchMethodException) {
            // Older versions did it before this plugin got the message
            return draft.text
        }
        try {
            return method.invoke(plugin, draft.channelId, draft.editedId, draft.text, draft.hasFiles) as String
        } catch (e: InvocationTargetException) {
            throw RefusedException("Not sent: ${e.targetException.message}", e.targetException, draft.hasFiles)
        }
    }

    override fun decrypt(text: String): String? = try {
        getPlugin()?.run { javaClass.getMethod("decryptText", String::class.java).invoke(this, text) as String? }
    } catch (_: ReflectiveOperationException) {
        null
    }
}
