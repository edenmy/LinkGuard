package com.linkguard.app

import android.app.Application
import com.linkguard.app.core.LinkChecker
import com.linkguard.app.data.History
import com.linkguard.app.data.ListRepository
import com.linkguard.app.data.Settings
import com.linkguard.app.data.ShortenerExpander
import com.linkguard.app.data.UpdateWorker
import java.util.concurrent.Executors

class LinkGuardApp : Application() {
    lateinit var settings: Settings; private set
    lateinit var repo: ListRepository; private set
    lateinit var history: History; private set
    private val expander = ShortenerExpander()

    val checker: LinkChecker by lazy {
        LinkChecker(
            lists = { repo.lists() },
            userAllowedHosts = { settings.allowedHosts },
            expandShortener = { url -> if (settings.expandShorteners) expander.expand(url) else null },
        )
    }

    override fun onCreate() {
        super.onCreate()
        settings = Settings(this)
        repo = ListRepository(this, settings)
        history = History(this)
        // Copy the seed + map the lists off the main thread so the first link check is fast.
        Executors.newSingleThreadExecutor().execute { repo.lists() }
        UpdateWorker.schedule(this)
    }
}

val android.content.Context.app: LinkGuardApp get() = applicationContext as LinkGuardApp
