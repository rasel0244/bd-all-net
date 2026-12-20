package com.bdallnet.vpn

import android.app.Application
import android.content.Context

class BdApp : Application() {
    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    companion object {
        lateinit var instance: BdApp
            private set

        val context: Context get() = instance.applicationContext
    }
}
