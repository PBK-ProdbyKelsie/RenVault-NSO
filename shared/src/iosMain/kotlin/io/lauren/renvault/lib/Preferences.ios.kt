package io.lauren.renvault.lib

import platform.Foundation.NSUserDefaults

actual fun readPlatformPreference(key: String): String? =
    NSUserDefaults.standardUserDefaults.stringForKey("renvault.$key")

actual fun writePlatformPreference(key: String, value: String) {
    NSUserDefaults.standardUserDefaults.setObject(value, forKey = "renvault.$key")
}
