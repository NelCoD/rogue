package local.rogue.betty

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import kotlin.concurrent.thread

class BettyVpnService : VpnService() {
    @Volatile internal var token = 0L
        private set
    private var lastStartId = 0

    private fun notification(id: Long): Notification {
        val channel = "betty.vpn"
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(channel, "VPN Betty", NotificationManager.IMPORTANCE_LOW)
            )
            Notification.Builder(this, channel)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, id.toInt(), Intent(this, BettyVpnService::class.java)
            .setAction("stop").putExtra("token", id), flags)
        return builder.setSmallIcon(R.drawable.ic_vpn)
            .setContentTitle("Betty VPN")
            .setContentText("Нажмите, чтобы проверить подключение")
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Отключить", stop).build())
            .build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        val id = intent?.getLongExtra("token", 0L) ?: 0L
        if (id == 0L || intent?.action == "stop") {
            if (id == token && id != 0L) BettyCore.cancel(id, false)
            if (token == 0L) stopSelf(startId)
            return START_NOT_STICKY
        }
        val config = BettyCore.takeTunnel(id)
        if (config == null && token != 0L) return START_NOT_STICKY
        token = id
        try {
            // Even a connect cancelled before delivery used startForegroundService.
            startForeground(1, notification(id))
            if (config == null) {
                finishTunnel(id)
                return START_NOT_STICKY
            }
            BettyCore.service = this
            check(prepare(this) == null)
            val tun = checkNotNull(Builder()
                .setSession("Betty")
                .setMtu(config.mtu)
                .setBlocking(false)
                .addAddress(config.address, config.prefix)
                .addDnsServer(config.dns)
                .addRoute("0.0.0.0", 0)
                // IPv4 only. Never allow the unsupported IPv6 family to bypass the VPN.
                .establish())
            try {
                thread(name = "Betty-TUN") {
                    try {
                        tun.use { BettyCore.run(id, it.detachFd()) }
                    } catch (_: Exception) {
                        BettyCore.cancel(id, true)
                    } finally {
                        Handler(Looper.getMainLooper()).post { finishTunnel(id) }
                    }
                }
            } catch (e: Exception) {
                tun.close()
                throw e
            }
        } catch (_: Exception) {
            BettyCore.cancel(id, true)
            finishTunnel(id)
        }
        return START_NOT_STICKY
    }

    private fun finishTunnel(id: Long) {
        if (id != token) return
        if (BettyCore.service === this) BettyCore.service = null
        token = 0
        // A fresh start can be queued before its onStartCommand is delivered.
        if (stopSelfResult(lastStartId)) stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        // The worker closes the TUN and posts finishTunnel on the main thread.
        // The default onRevoke would stop even a queued replacement session.
        BettyCore.cancel(token, true)
    }

    override fun onDestroy() {
        if (token != 0L) BettyCore.cancel(token, false)
        token = 0L
        if (BettyCore.service === this) BettyCore.service = null
        super.onDestroy()
    }
}
