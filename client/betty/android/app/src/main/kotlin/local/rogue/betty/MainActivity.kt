package local.rogue.betty

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject

class MainActivity : FlutterActivity() {
    private val vpnRequest = 310
    private var permission: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "local.rogue.betty/vpn")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "connect" -> {
                        if (permission != null) {
                            result.error("busy", "Запрос уже открыт", null)
                            return@setMethodCallHandler
                        }
                        try {
                            val intent = VpnService.prepare(this)
                            if (intent == null) execute("connect", "", result)
                            else {
                                permission = result
                                startActivityForResult(intent, vpnRequest)
                            }
                        } catch (_: Exception) {
                            permission = null
                            denied(result)
                        }
                    }
                    "profiles", "status", "add", "delete", "select", "refresh", "disconnect" ->
                        execute(call.method, call.arguments as? String ?: "", result)
                    else -> result.notImplemented()
                }
            }
    }

    private fun execute(action: String, value: String, result: MethodChannel.Result) {
        BettyCore.command(applicationContext, action, value) { reply ->
            runOnUiThread {
                if (!isDestroyed) {
                    if (reply == null) result.error("core", "Команда Betty не выполнена", null)
                    else {
                        result.success(reply)
                        if (action == "connect" && JSONObject(reply).optBoolean("running")) {
                            offerNotifications()
                        }
                    }
                }
            }
        }
    }

    // Notification access is optional, independent of VPN consent.
    private fun offerNotifications() {
        if (Build.VERSION.SDK_INT < 33 || isFinishing ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        val prefs = getPreferences(MODE_PRIVATE)
        if (prefs.getBoolean("askedNotifications", false)) return
        prefs.edit().putBoolean("askedNotifications", true).apply()
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 311)
    }

    private fun denied(result: MethodChannel.Result) {
        BettyCore.command(applicationContext, "profiles", "") { reply ->
            val json = JSONObject(reply ?: """{"state":"off"}""")
            json.put("commandError", "Android не разрешил подключение VPN")
            runOnUiThread { if (!isDestroyed) result.success(json.toString()) }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode != vpnRequest) {
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        val result = permission ?: return
        permission = null
        // The service rechecks prepare() immediately before establishing TUN.
        if (resultCode == Activity.RESULT_OK) execute("connect", "", result)
        else denied(result)
    }
}
