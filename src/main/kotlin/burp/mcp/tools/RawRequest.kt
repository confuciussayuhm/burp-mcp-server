package burp.mcp.tools

/**
 * Tool-description sentence for the tools that pass a raw HTTP request or response through [withCrlfHeaderBlock]. A
 * tool that needs to say more, such as which argument it applies to, says it after this sentence.
 */
internal const val CRLF_HEADER_BLOCK = "The start line and headers get CRLF line endings and the blank line that " +
    "ends them, so LF-only text works; the body is passed through unchanged."

/**
 * Returns [content], a raw HTTP request or response, with its header block (start line and headers) ending
 * every line in CRLF. Blank lines before the start line are dropped, as HTTP parsers do. The header block ends
 * at the next empty line; everything after that line is the body, returned unchanged. A message with no
 * empty line has no body, and gets the blank line that closes its header block.
 */
internal fun withCrlfHeaderBlock(content: String): String {
    val out = StringBuilder(content.length + 16)
    var pos = 0
    while (pos < content.length) {
        val lf = content.indexOf('\n', pos)
        val end = if (lf < 0) content.length else lf
        val line = content.substring(pos, end).trimEnd('\r')
        pos = end + 1
        if (line.isEmpty()) {
            if (out.isEmpty()) continue
            out.append("\r\n")
            if (pos < content.length) out.append(content, pos, content.length)
            return out.toString()
        }
        out.append(line).append("\r\n")
    }
    // No empty line: the request has no body, so close the header block with the blank line it lacks.
    return out.append("\r\n").toString()
}
