package local.rogue.betty

import android.content.Context
import android.content.Intent
import android.os.Build
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

internal data class Tunnel(
    val token: Long, val address: String, val prefix: Int, val dns: String, val mtu: Int
)

internal object BettyCore {
    private val commands = Executors.newSingleThreadExecutor()
    private var storage: ProfileStorage? = null
    private val pending = AtomicReference<Tunnel?>()
    @Volatile var service: BettyVpnService? = null

    init { System.loadLibrary("betty") }

    private external fun request(data: ByteArray): ByteArray
    external fun run(token: Long, fd: Int)
    external fun cancel(token: Long, failed: Boolean)

    fun takeTunnel(token: Long): Tunnel? {
        val config = pending.get() ?: return null
        return if (config.token == token && pending.compareAndSet(config, null)) config else null
    }

    // JNI callbacks. Never use a service from a different connection.
    @JvmStatic fun protectSocket(token: Long, fd: Int): Boolean {
        val current = service ?: return false
        return current.token == token && current.protect(fd)
    }

    @JvmStatic fun secret(operation: Int, name: String, data: ByteArray): ByteArray {
        return try {
            checkNotNull(storage).access(operation, name, data)
        } finally {
            data.fill(0)
        }
    }

    private fun call(action: String, value: String = ""): JSONObject {
        val data = JSONObject().put("action", action).put("value", value).toString().toByteArray()
        return try {
            require(data.size <= 400 * 1024)
            JSONObject(String(request(data), Charsets.UTF_8))
        } finally {
            data.fill(0)
        }
    }

    fun command(context: Context, action: String, value: String, reply: (String?) -> Unit) {
        val app = context.applicationContext
        commands.execute {
            val result = try {
                if (storage == null) storage = ProfileStorage(app)
                val json = call(action, value)
                // Configuration stays in this process. Flutter receives only the
                // sanitized status and public profile cards.
                val setup = json.remove("setup") as? JSONObject
                if (action == "disconnect") pending.set(null)
                if (setup != null) {
                    val token = setup.getLong("token")
                    try {
                        pending.set(Tunnel(token, setup.getString("address"), setup.getInt("prefix"),
                            setup.getString("dns"), setup.getInt("mtu")))
                        val intent = Intent(app, BettyVpnService::class.java).putExtra("token", token)
                        checkNotNull(if (Build.VERSION.SDK_INT >= 26) app.startForegroundService(intent)
                            else app.startService(intent))
                        json
                    } catch (_: Exception) {
                        pending.set(null)
                        cancel(token, true)
                        call("profiles")
                    }
                } else json
            } catch (_: Exception) {
                null
            }
            reply(result?.toString())
        }
    }
}
