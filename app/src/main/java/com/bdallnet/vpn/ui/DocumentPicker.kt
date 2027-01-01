package com.bdallnet.vpn.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.widget.Toast

/** Some devices disable DocumentsUI or restrict it in a managed profile. */
internal fun launchDocumentPicker(context: Context, launch: () -> Unit): Boolean {
    val message = try {
        launch()
        return true
    } catch (_: ActivityNotFoundException) {
        "No system file picker is available"
    } catch (_: SecurityException) {
        "Android blocked access to the file picker"
    }
    Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    return false
}
