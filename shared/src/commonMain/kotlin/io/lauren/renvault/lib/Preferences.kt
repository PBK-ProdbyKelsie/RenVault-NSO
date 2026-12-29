package io.lauren.renvault.lib

expect fun readPlatformPreference(key: String): String?

expect fun writePlatformPreference(key: String, value: String)

private var preferenceChanged: ((String, String) -> Unit)? = null
private var applyingSyncedPreferences = false

fun setPreferenceChangedListener(listener: ((String, String) -> Unit)?) { preferenceChanged = listener }

fun applySyncedPreferences(values: Map<String, String>) {
    applyingSyncedPreferences = true
    try { values.forEach(::writePlatformPreference) } finally { applyingSyncedPreferences = false }
}

fun readPreference(key: String): String? = readPlatformPreference(key)

fun writePreference(key: String, value: String) {
    writePlatformPreference(key, value)
    if (!applyingSyncedPreferences) preferenceChanged?.invoke(key, value)
}
