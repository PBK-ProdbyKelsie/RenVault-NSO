package io.lauren.renvault.ui.components

import io.lauren.renvault.bridge.RemoteSyncConfig

internal fun validRemoteSyncSetup(config: RemoteSyncConfig): Boolean {
    val server = config.server.trim()
    val path = config.path.trim()
    if (server.isEmpty() || server.length > 2048 || path.length > 2048 || config.username.length > 512 ||
        config.password.length > 4096 || path.split('/', '\\').any { it == "." || it == ".." }
    ) return false
    return when (config.provider) {
        "webdav" -> {
            val marker = server.indexOf("://")
            if (marker < 0) return false
            val scheme = server.substring(0, marker).lowercase()
            if (scheme != "http" && scheme != "https") return false
            val authority = server.substring(marker + 3).substringBefore('/').substringBefore('?').substringBefore('#')
            if (authority.isBlank() || '@' in authority) return false
            val host = if (authority.startsWith("[")) {
                val closingBracket = authority.indexOf(']')
                if (closingBracket <= 1) return false
                if (closingBracket < authority.lastIndex && authority[closingBracket + 1] != ':') return false
                authority.substring(1, closingBracket)
            } else {
                authority.substringBeforeLast(':').takeIf { authority.lastIndexOf(':') > 0 } ?: authority
            }
            if (host.isBlank()) return false
            val hasPort = if (authority.startsWith('[')) authority.indexOf(']') < authority.lastIndex else ':' in authority
            val port = if (hasPort) authority.substringAfterLast(':').toIntOrNull() else null
            if (hasPort && (port == null || port !in 1..65535)) return false
            if (!authority.startsWith('[') && authority.count { it == ':' } > 1) return false
            if (scheme == "https") true else {
                val normalizedHost = host.lowercase()
                val octets = normalizedHost.split('.').mapNotNull(String::toIntOrNull)
                normalizedHost == "localhost" || normalizedHost.endsWith(".local") ||
                    octets.size == 4 && octets.all { it in 0..255 } &&
                    (octets[0] == 10 || octets[0] == 127 || octets[0] == 192 && octets[1] == 168 ||
                        octets[0] == 172 && octets[1] in 16..31)
            }
        }
        "ftp", "smb" -> {
            val separator = server.lastIndexOf(':')
            if (separator <= 0) return false
            val rawHost = server.substring(0, separator)
            val host = rawHost.removePrefix("[").removeSuffix("]")
            val port = server.substring(separator + 1).toIntOrNull()
            host.isNotBlank() && (':' !in host || rawHost.startsWith('[') && rawHost.endsWith(']')) &&
                port != null && port in 1..65535
        }
        else -> false
    }
}
