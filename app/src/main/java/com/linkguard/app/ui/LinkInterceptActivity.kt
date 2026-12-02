package com.linkguard.app.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import com.linkguard.app.app
import com.linkguard.app.core.Level
import com.linkguard.app.core.UrlCanonicalizer
import com.linkguard.app.core.Verdict
import com.linkguard.app.data.BrowserForwarder
import com.linkguard.app.data.HistoryEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Entry point for every web link opened from another app (and for "Share -> check link").
 * Safe links are forwarded immediately without drawing anything; otherwise a warning is shown.
 */
class LinkInterceptActivity : ComponentActivity() {

    private sealed interface UiState {
        data object Checking : UiState
        data class Result(val verdict: Verdict, val shareMode: Boolean) : UiState
        data class PickBrowser(val verdict: Verdict) : UiState
    }

    private var state by mutableStateOf<UiState?>(null)
    private var job: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { LinkGuardTheme { Screen() } }
        handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent?) {
        val (raw, shareMode) = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.dataString to false
            Intent.ACTION_SEND -> extractUrl(intent.getStringExtra(Intent.EXTRA_TEXT)) to true
            ACTION_CHECK -> intent.getStringExtra(EXTRA_URL) to true
            else -> null to false
        }
        if (raw.isNullOrBlank()) {
            if (shareMode) Toast.makeText(this, "לא נמצא קישור בטקסט ששותף", Toast.LENGTH_SHORT).show()
            finish(); return
        }
        job?.cancel()
        job = lifecycleScope.launch {
            // Only show a spinner if the check is slow (e.g. expanding a shortener).
            val spinner = launch { delay(300); state = UiState.Checking }
            val verdict = withContext(Dispatchers.IO) { app.checker.check(raw) }
            spinner.cancel()
            if (verdict.level == Level.SAFE && !shareMode) proceed(verdict) else state = UiState.Result(verdict, shareMode)
        }
    }

    /** Forward to the real browser; if none is chosen or it was uninstalled, ask for one. */
    private fun proceed(v: Verdict) {
        val url = v.url ?: return finish()
        if (BrowserForwarder.open(this, url, app.settings.targetBrowser)) {
            finish()
        } else {
            state = UiState.PickBrowser(v)
        }
    }

    private fun log(v: Verdict, action: String) {
        val detail = (v.listSources + v.reasons.map { it.name }).joinToString(", ")
        app.history.add(HistoryEntry(System.currentTimeMillis(), v.url.toString(), v.level.name, action, detail))
    }

    @Composable
    private fun Screen() {
        when (val s = state) {
            null -> Unit // transparent pass-through
            UiState.Checking -> Box(Modifier.fillMaxSize().background(Color(0x66000000)), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
            is UiState.PickBrowser -> BrowserPickerDialog(
                onPick = { pkg -> app.settings.targetBrowser = pkg; proceed(s.verdict) },
                onDismiss = { finish() },
            )
            is UiState.Result -> ResultScreen(s.verdict, s.shareMode)
        }
    }

    @Composable
    private fun ResultScreen(v: Verdict, shareMode: Boolean) {
        val (color, title, subtitle) = when (v.level) {
            Level.MALICIOUS -> Triple(Danger, "אתר מסוכן!", "הקישור מופיע ברשימות של אתרי פישינג או נוזקות.")
            Level.SUSPICIOUS -> Triple(Warn, "הקישור נראה חשוד", "לא מופיע ברשימות, אבל יש בו סימנים של הונאה.")
            Level.UNCHECKED -> Triple(Neutral, "הקישור לא נבדק", "רשימות ההגנה עדיין לא נטענו. פתח את LinkGuard ועדכן רשימות.")
            Level.INVALID -> Triple(Neutral, "קישור לא תקין", "LinkGuard פותח רק קישורי http/https.")
            Level.SAFE -> Triple(Ok, "לא נמצאה בעיה", if (v.userAllowed) "האתר ברשימת האתרים שאישרת." else "הקישור לא מופיע ברשימות ולא נמצאו סימנים חשודים.")
        }
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(
                Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(Modifier.fillMaxWidth().background(color, RoundedCornerShape(16.dp)).padding(20.dp)) {
                    Column {
                        Text(title, color = Color.White, fontSize = 26.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text(subtitle, color = Color.White)
                    }
                }
                if (v.finalUrl != null) {
                    Text("האתר האמיתי:", style = MaterialTheme.typography.labelLarge)
                    // ASCII form first: lookalike Unicode letters cannot fake it.
                    Ltr(v.asciiHost, fontSize = 22.sp, bold = true)
                    if (v.unicodeHost != v.asciiHost) {
                        Text("מוצג בדפדפן כ:", style = MaterialTheme.typography.labelMedium)
                        Ltr(v.unicodeHost, fontSize = 16.sp)
                    }
                    if (v.url != v.finalUrl) {
                        Text("הקישור עובר דרך הפניה:", style = MaterialTheme.typography.labelMedium)
                        Ltr(v.url.toString(), fontSize = 12.sp, maxLines = 2)
                    }
                    Text("כתובת מלאה:", style = MaterialTheme.typography.labelMedium)
                    Ltr(v.finalUrl.toString(), fontSize = 12.sp, maxLines = 4)
                }
                if (v.listSources.isNotEmpty()) {
                    Text("נמצא ברשימות: " + v.listSources.joinToString(", "), fontWeight = FontWeight.SemiBold)
                }
                if (v.reasons.isNotEmpty() && v.level != Level.SAFE) {
                    Text("סימנים שנמצאו:", fontWeight = FontWeight.SemiBold)
                    v.reasons.sortedByDescending { it.weight }.forEach { Text("• " + T.reason(it)) }
                }
                Spacer(Modifier.height(8.dp))
                Actions(v, shareMode)
            }
        }
    }

    @Composable
    private fun Actions(v: Verdict, shareMode: Boolean) {
        val close = { finish() }
        when (v.level) {
            Level.MALICIOUS, Level.SUSPICIOUS -> {
                Button(
                    onClick = { log(v, "blocked"); close() },
                    modifier = Modifier.fillMaxWidth().height(56.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Danger),
                ) { Text("חסום – אל תפתח (מומלץ)", fontSize = 18.sp) }
                OutlinedButton(onClick = { log(v, "continued"); proceed(v) }, modifier = Modifier.fillMaxWidth()) {
                    Text("אני מבין את הסיכון – המשך לאתר")
                }
                // Agreed in review: "always allow" is never offered for a known-malicious link.
                if (v.level == Level.SUSPICIOUS && v.finalUrl != null) {
                    val host = UrlCanonicalizer.matchHost(v.finalUrl)
                    TextButton(onClick = {
                        app.settings.allowedHosts = app.settings.allowedHosts + host
                        log(v, "allowed"); proceed(v)
                    }, modifier = Modifier.fillMaxWidth()) { Text("סמוך תמיד על $host") }
                }
            }
            Level.UNCHECKED -> {
                Button(onClick = { close() }, modifier = Modifier.fillMaxWidth()) { Text("ביטול") }
                OutlinedButton(onClick = { log(v, "continued-unchecked"); proceed(v) }, modifier = Modifier.fillMaxWidth()) {
                    Text("פתח בכל זאת")
                }
            }
            Level.INVALID -> Button(onClick = { close() }, modifier = Modifier.fillMaxWidth()) { Text("סגור") }
            Level.SAFE -> {
                Button(onClick = { proceed(v) }, modifier = Modifier.fillMaxWidth()) { Text("פתח בדפדפן") }
                if (shareMode) OutlinedButton(onClick = { close() }, modifier = Modifier.fillMaxWidth()) { Text("סגור") }
            }
        }
    }

    @Composable
    private fun Ltr(text: String, fontSize: androidx.compose.ui.unit.TextUnit, bold: Boolean = false, maxLines: Int = 1) {
        Text(
            text,
            fontSize = fontSize,
            fontFamily = FontFamily.Monospace,
            fontWeight = if (bold) FontWeight.Bold else FontWeight.Normal,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
    }

    companion object {
        const val ACTION_CHECK = "com.linkguard.app.CHECK"
        const val EXTRA_URL = "url"

        private val URL_IN_TEXT = Regex("""(https?://[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?)""", RegexOption.IGNORE_CASE)

        fun extractUrl(text: String?): String? = text?.let { URL_IN_TEXT.find(it)?.value?.trimEnd('.', ',', ')', ']', '!', '?') }
    }
}
