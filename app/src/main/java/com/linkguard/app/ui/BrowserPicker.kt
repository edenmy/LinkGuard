package com.linkguard.app.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import com.linkguard.app.data.BrowserForwarder

@Composable
fun BrowserPickerDialog(onPick: (String) -> Unit, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val browsers = remember { BrowserForwarder.installedBrowsers(ctx) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("באיזה דפדפן אתה גולש? קישורים בטוחים ייפתחו בו") },
        text = {
            if (browsers.isEmpty()) {
                Text("לא נמצא דפדפן מותקן. התקן דפדפן (למשל Chrome או Firefox) ונסה שוב.")
            } else {
                LazyColumn {
                    items(browsers, key = { it.packageName }) { b ->
                        Row(
                            Modifier.fillMaxWidth().clickable { onPick(b.packageName) }.padding(vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            b.icon?.let {
                                Image(it.toBitmap(96, 96).asImageBitmap(), contentDescription = null, modifier = Modifier.size(32.dp))
                            }
                            Text(b.label)
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("ביטול") } },
    )
}
