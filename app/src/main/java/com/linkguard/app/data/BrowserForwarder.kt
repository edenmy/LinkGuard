package com.linkguard.app.data

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import okhttp3.HttpUrl

data class BrowserApp(val packageName: String, val label: String, val icon: Drawable?)

object BrowserForwarder {

    private fun probe() = Intent(Intent.ACTION_VIEW, Uri.parse("http://example.com")).addCategory(Intent.CATEGORY_BROWSABLE)

    /** Every installed app that can open web links, except us. */
    fun installedBrowsers(context: Context): List<BrowserApp> {
        val pm = context.packageManager
        val infos = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(probe(), PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            @Suppress("DEPRECATION") pm.queryIntentActivities(probe(), PackageManager.MATCH_ALL)
        }
        return infos.map { it.activityInfo.packageName }
            .distinct()
            .filter { it != context.packageName }
            .map { pkg ->
                val ai = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull()
                BrowserApp(pkg, ai?.let { pm.getApplicationLabel(it).toString() } ?: pkg, ai?.let { pm.getApplicationIcon(it) })
            }
            .sortedBy { it.label.lowercase() }
    }

    fun isUsable(context: Context, pkg: String?): Boolean =
        pkg != null && pkg != context.packageName && context.packageManager.resolveActivity(probe().setPackage(pkg), 0) != null

    /**
     * Opens [url] in the chosen browser. A brand-new Intent is built – the incoming one is never
     * re-sent, so no extras, selector, ClipData or URI grants from the calling app leak through –
     * and it is pinned to the browser's package so it can never resolve back to us (no loop).
     * Returns false if the browser is gone; the caller then asks the user to pick another.
     */
    fun open(context: Context, url: HttpUrl, pkg: String?): Boolean {
        if (!isUsable(context, pkg)) return false
        require(url.scheme == "http" || url.scheme == "https")
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url.toString()))
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(pkg)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            context.startActivity(intent); true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
