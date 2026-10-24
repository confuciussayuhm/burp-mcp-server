package burp.mcp.history

/**
 * The destination of one proxy request: method, path and host. A [ProxyHandlerCapture] is merged onto
 * a proxy history item only when both name the same destination.
 *
 * WHY: the capture store is keyed by the proxy `messageId()`, assumed to equal the history item id. When
 * that assumption fails (a Burp restart on a project whose history continues, or any other client on the
 * listener taking the id), the capture under an item's id is some other message. Merged by id alone it
 * is presented as the item's "final request" or "original response", which is exactly how a test
 * device's background traffic once appeared as a finding's modified request. Comparing destinations
 * catches that. A proxy handler that rewrites a message changes its headers or body, never where it goes.
 *
 * The path is compared without its query string, because a rewrite may add a parameter (a signature or a
 * tag) without changing the destination. Host comparison ignores case, a port and a trailing dot.
 */
data class RequestIdentity(val method: String, val path: String, val host: String) {

    /** True when [other] names the same method, path and host. */
    fun sameDestination(other: RequestIdentity): Boolean =
        method.equals(other.method, ignoreCase = true) &&
            pathWithoutQuery(path) == pathWithoutQuery(other.path) &&
            normalisedHost(host) == normalisedHost(other.host)

    override fun toString(): String = "$method $host${pathWithoutQuery(path)}"

    companion object {
        /** The identity of a request, or null when any part is missing or blank. */
        fun of(method: String?, path: String?, host: String?): RequestIdentity? {
            if (method.isNullOrBlank() || path.isNullOrBlank() || host.isNullOrBlank()) return null
            return RequestIdentity(method.trim(), path.trim(), host.trim())
        }

        private fun pathWithoutQuery(path: String): String = path.substringBefore('?').substringBefore('#')

        private fun normalisedHost(host: String): String {
            val lower = host.trim().lowercase()
            val withoutPort = when {
                lower.startsWith("[") -> lower.substringBefore(']') + "]"
                lower.count { it == ':' } == 1 -> lower.substringBefore(':')
                else -> lower
            }
            return withoutPort.removeSuffix(".")
        }
    }
}
