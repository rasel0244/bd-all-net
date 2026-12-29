package com.bdallnet.vpn.update

/**
 * Version comparison helpers shared by the update checker. versionCode is the
 * authoritative monotonic value; versionName is compared numerically (1.0.10
 * is newer than 1.0.9) when codes are equal or absent.
 */
object UpdateVersion {

    fun isNewer(
        installedVersionCode: Int,
        installedVersionName: String?,
        latestVersionCode: Int,
        latestVersionName: String?
    ): Boolean {
        if (installedVersionCode > 0 && latestVersionCode > 0 &&
            installedVersionCode != latestVersionCode
        ) {
            return latestVersionCode > installedVersionCode
        }
        return compareVersionNames(latestVersionName, installedVersionName) > 0
    }

    fun compareVersionNames(latest: String?, installed: String?): Int {
        val a = parseSegments(latest)
        val b = parseSegments(installed)
        val count = maxOf(a.size, b.size)
        for (i in 0 until count) {
            val x = a.getOrElse(i) { 0 }
            val y = b.getOrElse(i) { 0 }
            if (x != y) return x.compareTo(y)
        }
        return 0
    }

    private fun parseSegments(value: String?): List<Int> {
        if (value.isNullOrBlank()) return emptyList()
        return Regex("[0-9]+").findAll(value).mapNotNull { it.value.toIntOrNull() }.take(8).toList()
    }
}
