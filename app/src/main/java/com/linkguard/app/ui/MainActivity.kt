package com.linkguard.app.ui

import android.app.role.RoleManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.work.WorkInfo
import com.linkguard.app.app
import com.linkguard.app.core.Feeds
import com.linkguard.app.data.BrowserForwarder
import com.linkguard.app.data.UpdateWorker
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    /** Bumped on resume / after actions so status cards re-read their state. */
    private var tick by mutableIntStateOf(0)

    private val roleRequest = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { LinkGuardTheme { Surface(color = MaterialTheme.colorScheme.background) { Home() } } }
        lifecycleScope.launch { repeatOnLifecycle(Lifecycle.State.RESUMED) { tick++ } }
    }

    private fun isDefaultBrowser(): Boolean {
        if (Build.VERSION.SDK_INT >= 29) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) return rm.isRoleHeld(RoleManager.ROLE_BROWSER)
        }
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("http://example.com")).addCategory(Intent.CATEGORY_BROWSABLE)
        return packageManager.resolveActivity(probe, android.content.pm.PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo?.packageName == packageName
    }

    private fun requestDefaultBrowser() {
        if (Build.VERSION.SDK_INT >= 29) {
            val rm = getSystemService(RoleManager::class.java)
            if (rm.isRoleAvailable(RoleManager.ROLE_BROWSER) && !rm.isRoleHeld(RoleManager.ROLE_BROWSER)) {
                roleRequest.launch(rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER)); return
            }
        }
        // Older Android, or the system dialog was declined too often: open the settings screen.
        runCatching { startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) }
            .onFailure { startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }

    @Composable
    private fun Home() {
        val t = tick
        var showPicker by remember { mutableStateOf(false) }
        Column(
            Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("LinkGuard", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
            Text("זה לא דפדפן. LinkGuard רק בודק כל קישור שנפתח מאפליקציה אחרת, ומעביר קישורים בטוחים לדפדפן הרגיל שלך.")

            // 1. Default browser
            val isDefault = remember(t) { isDefaultBrowser() }
            StatusCard(
                ok = isDefault,
                title = if (isDefault) "בדיקת קישורים פעילה" else "בדיקת קישורים כבויה",
                body = if (isDefault) "כל קישור מאפליקציה אחרת נבדק ואז נפתח בדפדפן שבחרת." else "אנדרואיד יציג את LinkGuard ברשימת הדפדפנים. זה רק כדי שקישורים יעברו דרכו לבדיקה, הגלישה עצמה נשארת בדפדפן שלך.",
            ) { if (!isDefault) Button(onClick = { requestDefaultBrowser() }) { Text("הפעל בדיקת קישורים") } }

            // 2. Forward-to browser
            val target = remember(t) { app.settings.targetBrowser }
            val usable = remember(t) { BrowserForwarder.isUsable(this@MainActivity, target) }
            val label = remember(t) { BrowserForwarder.installedBrowsers(this@MainActivity).firstOrNull { it.packageName == target }?.label }
            StatusCard(
                ok = usable,
                title = "דפדפן לפתיחת קישורים: " + (if (usable) label ?: target else "לא נבחר"),
                body = "קישורים שעברו את הבדיקה ייפתחו בדפדפן הזה.",
            ) { OutlinedButton(onClick = { showPicker = true }) { Text(if (usable) "החלף דפדפן" else "בחר דפדפן") } }

            ListsCard(t)
            CheckLinkCard()
            OptionsCard()
            PrivateDnsCard()
            AllowedCard(t)
            HistoryCard(t)
            LimitationsCard()
        }
        if (showPicker) BrowserPickerDialog(
            onPick = { app.settings.targetBrowser = it; showPicker = false; tick++ },
            onDismiss = { showPicker = false },
        )
    }

    @Composable
    private fun StatusCard(ok: Boolean, title: String, body: String, action: @Composable () -> Unit) {
        Card(colors = CardDefaults.cardColors(containerColor = if (ok) Color(0x1A2E7D32) else Color(0x1AE65100))) {
            Column(Modifier.padding(16.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text((if (ok) "✓ " else "! ") + title, fontWeight = FontWeight.Bold, color = if (ok) Ok else Warn)
                Text(body)
                action()
            }
        }
    }

    @Composable
    private fun Section(title: String, content: @Composable () -> Unit) {
        Card {
            Column(Modifier.padding(16.dp).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                content()
            }
        }
    }

    @Composable
    private fun ListsCard(t: Int) {
        val flow = remember { UpdateWorker.nowWorkInfo(this) }
        val infos by flow.collectAsState(initial = emptyList())
        val running = infos.any { it.state == WorkInfo.State.RUNNING || it.state == WorkInfo.State.ENQUEUED }
        LaunchedEffect(infos.firstOrNull()?.state) { tick++ }
        val total = remember(t) { app.repo.totalEntries() }
        Section("רשימות הגנה (${"%,d".format(total)} רשומות)") {
            Feeds.ALL.forEach { feed ->
                val st = remember(t) { app.settings.feedStatus(feed.id) }
                val sub = when {
                    feed.needsAuthKey && app.settings.urlhausAuthKey.isBlank() -> "כבוי – דורש Auth-Key (ראה הגדרות)"
                    st.updatedAt == 0L -> "עדיין לא נטען"
                    else -> "%,d רשומות · עודכן %s%s".format(
                        st.entries,
                        DateUtils.getRelativeTimeSpanString(st.updatedAt),
                        if (st.fromSeed) " (רשימה מובנית)" else "",
                    )
                }
                Column {
                    Text(feed.displayName, fontWeight = FontWeight.SemiBold)
                    Text(sub, style = MaterialTheme.typography.bodySmall)
                    st.lastError?.let { Text("שגיאה בעדכון האחרון: $it", color = Warn, style = MaterialTheme.typography.bodySmall) }
                }
            }
            Text("הרשימות מתעדכנות אוטומטית כל 6 שעות. רשימה גדולה מתעדכנת רק ב־Wi‑Fi.", style = MaterialTheme.typography.bodySmall)
            Button(onClick = { UpdateWorker.runNow(this@MainActivity) }, enabled = !running) {
                Text(if (running) "מעדכן…" else "עדכן עכשיו")
            }
        }
    }

    @Composable
    private fun CheckLinkCard() {
        var text by remember { mutableStateOf("") }
        Section("בדיקת קישור ידנית") {
            Text("אפשר גם לשתף קישור מכל אפליקציה (כולל מהדפדפן) אל LinkGuard.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(
                value = text, onValueChange = { text = it }, singleLine = true,
                placeholder = { Text("https://…") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
            Button(onClick = {
                startActivity(Intent(this@MainActivity, LinkInterceptActivity::class.java)
                    .setAction(LinkInterceptActivity.ACTION_CHECK).putExtra(LinkInterceptActivity.EXTRA_URL, text))
            }, enabled = text.isNotBlank()) { Text("בדוק") }
        }
    }

    @Composable
    private fun OptionsCard() {
        var expand by remember { mutableStateOf(app.settings.expandShorteners) }
        var key by remember { mutableStateOf(app.settings.urlhausAuthKey) }
        Section("הגדרות") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("פתיחת קישורים מקוצרים (bit.ly וכו׳)")
                    Text(
                        "בודק לאן קישור מקוצר מוביל לפני הפתיחה. שולח בקשה לשירות הקיצור.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = expand, onCheckedChange = { expand = it; app.settings.expandShorteners = it })
            }
            HorizontalDivider()
            Text("URLhaus (abuse.ch) – רשימת אתרי נוזקות. נדרש Auth-Key חינמי מ־auth.abuse.ch")
            OutlinedTextField(
                value = key, onValueChange = { key = it }, singleLine = true, label = { Text("Auth-Key") },
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { app.settings.urlhausAuthKey = key; UpdateWorker.runNow(this@MainActivity); tick++ }) {
                    Text("שמור ועדכן")
                }
                TextButton(onClick = { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://auth.abuse.ch/"))) }) {
                    Text("קבלת מפתח")
                }
            }
        }
    }

    @Composable
    private fun PrivateDnsCard() {
        Section("הגנה גם בתוך הדפדפן (מומלץ)") {
            Text(
                "LinkGuard בודק קישורים שנפתחים מאפליקציות אחרות. כדי לחסום אתרים מסוכנים גם בזמן גלישה, " +
                    "הגדר DNS פרטי מסנן: הגדרות ← רשת ואינטרנט ← DNS פרטי ← שם מארח:",
            )
            Text(
                PRIVATE_DNS, fontWeight = FontWeight.Bold,
                style = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("dns", PRIVATE_DNS))
                }) { Text("העתק") }
                OutlinedButton(onClick = {
                    runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
                }) { Text("פתח הגדרות רשת") }
            }
            Text("חלופה: security.cloudflare-dns.com", style = MaterialTheme.typography.bodySmall)
        }
    }

    @Composable
    private fun AllowedCard(t: Int) {
        val hosts = remember(t) { app.settings.allowedHosts.sorted() }
        if (hosts.isEmpty()) return
        Section("אתרים שסימנת כאמינים") {
            Text("אתרים אלה לא יקבלו אזהרת \"חשוד\". אתר שמופיע ברשימות זדוניות ייחסם בכל מקרה.", style = MaterialTheme.typography.bodySmall)
            hosts.forEach { h ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(h, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr))
                    TextButton(onClick = { app.settings.allowedHosts = app.settings.allowedHosts - h; tick++ }) { Text("הסר") }
                }
            }
        }
    }

    @Composable
    private fun HistoryCard(t: Int) {
        val entries = remember(t) { app.history.all().take(50) }
        Section("היסטוריית אזהרות") {
            if (entries.isEmpty()) Text("עדיין לא נחסמו קישורים.")
            entries.forEach { e ->
                val action = when (e.action) {
                    "blocked" -> "נחסם"; "continued" -> "המשכת"; "allowed" -> "סומן כאמין"; else -> "נפתח ללא בדיקה"
                }
                val level = when (e.level) { "MALICIOUS" -> "מסוכן"; "SUSPICIOUS" -> "חשוד"; else -> "לא נבדק" }
                Column {
                    Text("$level · $action · ${DateUtils.getRelativeTimeSpanString(e.time)}", style = MaterialTheme.typography.labelMedium)
                    Text(e.url, maxLines = 1, style = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr), modifier = Modifier.fillMaxWidth())
                }
            }
            if (entries.isNotEmpty()) TextButton(onClick = { app.history.clear(); tick++ }) { Text("נקה היסטוריה") }
        }
    }

    @Composable
    private fun LimitationsCard() {
        Section("מה LinkGuard לא מכסה") {
            Text("• מעברים בין דפים בתוך הדפדפן עצמו (לכך – DNS פרטי למעלה).", style = MaterialTheme.typography.bodySmall)
            Text("• קישורים שנפתחים ישירות באפליקציה שלהם (למשל YouTube) כש\"פתיחת קישורים נתמכים\" מופעלת.", style = MaterialTheme.typography.bodySmall)
            Text("• אתרים חדשים שעדיין לא נכנסו לרשימות – לכן יש גם בדיקת סימנים חשודים.", style = MaterialTheme.typography.bodySmall)
        }
    }

    companion object { const val PRIVATE_DNS = "dns.quad9.net" }
}
