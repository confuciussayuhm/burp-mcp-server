package burp.mcp.http

import kotlin.test.Test
import kotlin.test.assertEquals

class RawHttpMessageTest {
    @Test fun `an LF-only header block gets CRLF line endings`() {
        assertEquals(
            "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
            withCrlfHeaderBlock("GET /a HTTP/1.1\nHost: example.com\nAccept: */*\n\n")
        )
    }

    @Test fun `the body is passed through byte for byte`() {
        val body = "line one\nline two\r\nline three\r\rtail\n\n"
        assertEquals(
            "POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 37\r\n\r\n$body",
            withCrlfHeaderBlock("POST /a HTTP/1.1\nHost: example.com\nContent-Length: 37\n\n$body")
        )
    }

    @Test fun `a header block without its closing blank line gets one`() {
        val expected = "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
        assertEquals(expected, withCrlfHeaderBlock("GET /a HTTP/1.1\nHost: example.com"))
        assertEquals(expected, withCrlfHeaderBlock("GET /a HTTP/1.1\nHost: example.com\n"))
        assertEquals(expected, withCrlfHeaderBlock("GET /a HTTP/1.1\r\nHost: example.com\r\n"))
    }

    @Test fun `a well-formed CRLF request is returned unchanged`() {
        val bodyless = "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
        val withBody = "POST /a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\na=1\nb=2"
        assertEquals(bodyless, withCrlfHeaderBlock(bodyless))
        assertEquals(withBody, withCrlfHeaderBlock(withBody))
    }

    @Test fun `blank lines before the request line are dropped`() {
        assertEquals(
            "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
            withCrlfHeaderBlock("\n\r\nGET /a HTTP/1.1\nHost: example.com\n\n")
        )
    }

    @Test fun `extra carriage returns at the end of a header line are dropped`() {
        assertEquals(
            "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\nbody",
            withCrlfHeaderBlock("GET /a HTTP/1.1\r\r\nHost: example.com\r\r\n\r\r\nbody")
        )
    }

    @Test fun `a header block mixing CRLF and LF lines gets CRLF throughout`() {
        assertEquals(
            "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nbody\n",
            withCrlfHeaderBlock("GET /a HTTP/1.1\r\nHost: example.com\nAccept: */*\r\n\nbody\n")
        )
    }
}
