package burp.mcp.tools

/**
 * Returns [content], a raw HTTP request, with its header block (request line and headers) ending every
 * line in CRLF. The header block ends at the first empty line; everything after that line is the body,
 * returned unchanged so its bytes and length stay as given. A request with no empty line has no body, and
 * gets the blank line that closes its header block.
 */
internal fun withCrlfHeaderBlock(content: String): String {
    val out = StringBuilder(content.length + 16)
    var pos = 0
    while (pos < content.length) {
        val lf = content.indexOf('\n', pos)
        val end = if (lf < 0) content.length else lf
        val line = content.substring(pos, end).removeSuffix("\r")
        pos = end + 1
        if (line.isEmpty()) {
            out.append("\r\n")
            if (pos < content.length) out.append(content, pos, content.length)
            return out.toString()
        }
        out.append(line).append("\r\n")
    }
    // No empty line: the request has no body, so close the header block with the blank line it lacks.
    return out.append("\r\n").toString()
}
