package com.bdallnet.vpn

import android.app.Application
import android.content.Context
import com.bdallnet.vpn.data.UsageRepository

class BdApp : Application() {
    override fun onCreate() {
        super.onCreate()
        instance = this
        com.bdallnet.vpn.data.DiagnosticLog.startup()
        UsageRepository.load()
    }

    companion object {
        lateinit var instance: BdApp
            private set

        val context: Context get() = instance.applicationContext
    }
}
