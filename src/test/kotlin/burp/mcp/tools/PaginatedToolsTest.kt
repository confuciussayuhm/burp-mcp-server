package burp.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.BurpSuite
import burp.api.montoya.core.Annotations
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.Version
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.persistence.PersistedList
import burp.api.montoya.persistence.PersistedObject
import burp.api.montoya.proxy.ProxyHistoryFilter
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.proxy.ProxyWebSocketHistoryFilter
import burp.api.montoya.proxy.ProxyWebSocketMessage
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition
import burp.api.montoya.sitemap.SiteMap
import burp.api.montoya.websocket.Direction
import burp.mcp.collab.CollaboratorBroker
import burp.mcp.history.McpRequestHistory
import burp.mcp.history.ProxyHandlerCaptureStore
import burp.mcp.intercept.InterceptManager
import burp.mcp.session.SessionStore
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.CallToolRequest
import io.modelcontextprotocol.kotlin.sdk.types.CallToolRequestParams
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.lang.reflect.InvocationHandler
import java.net.URI
import java.util.regex.Pattern
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import burp.api.montoya.core.ByteArray as BurpBytes
import burp.api.montoya.proxy.Proxy as BurpProxy
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence as BurpConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity as BurpSeverity
import java.lang.reflect.Proxy as JavaProxy

class PaginatedToolsTest {
    /** One request and its response (none when [status] is null), as Burp would hold them. */
    private data class Exchange(
        val method: String,
        val url: String,
        val requestBody: String = "",
        val inScope: Boolean = false,
        val status: Int? = 200,
        val mime: MimeType = MimeType.HTML,
        val responseBody: String = "",
        val notes: String? = null,
    ) {
        val host: String get() = URI(url).host
        val rawRequest get() = "$method ${URI(url).rawPath} HTTP/1.1\r\nHost: $host\r\n\r\n$requestBody"
        val rawResponse get() = status?.let { "HTTP/1.1 $it\r\nServer: fake\r\n\r\n$responseBody" }
    }

    /** One request this MCP server sent, as its request log keeps it. */
    private data class McpLogEntry(val exchange: Exchange, val httpVersion: String, val timestamp: Long)

    /** Every call made on a fake, as "<label>.<method>", in order. */
    private val calls = mutableListOf<String>()

    /** A Burp interface whose calls are recorded in [calls] and answered by [answer]. */
    private inline fun <reified T : Any> fake(label: String, crossinline answer: (method: String, args: List<Any?>) -> Any?): T =
        JavaProxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java), InvocationHandler { _, method, args ->
            calls += "$label.${method.name}"
            answer(method.name, args?.toList().orEmpty())
        }) as T

    // An Error, so the serialisers' catch (Exception) blocks cannot turn a missing answer into a null field.
    private fun unexpected(label: String, method: String): Nothing = throw AssertionError("Unexpected call $label.$method")

    private fun bytes(label: String, text: String): BurpBytes = fake(label) { m, _ ->
        when (m) { "length" -> text.length; "toString" -> text; else -> unexpected(label, m) }
    }

    private fun header(name: String, value: String): HttpHeader = fake("header") { m, _ ->
        when (m) { "name" -> name; "value" -> value; else -> unexpected("header", m) }
    }

    private fun service(host: String): HttpService = fake("service") { m, _ ->
        when (m) { "host" -> host; "port" -> 443; "secure" -> true; else -> unexpected("service", m) }
    }

    private fun annotations(notes: String?): Annotations = fake("annotations") { m, _ ->
        when (m) { "notes" -> notes; else -> unexpected("annotations", m) }
    }

    private fun request(label: String, e: Exchange): HttpRequest = fake(label) { m, _ ->
        when (m) {
            "method" -> e.method
            "url" -> e.url
            "httpService" -> service(e.host)
            "isInScope" -> e.inScope
            "headers" -> listOf(header("Host", e.host))
            "bodyToString" -> e.requestBody
            "toByteArray" -> bytes("$label.bytes", e.rawRequest)
            "toString" -> e.rawRequest
            else -> unexpected(label, m)
        }
    }

    private fun response(label: String, e: Exchange): HttpResponse? = e.rawResponse?.let { raw ->
        fake(label) { m, _ ->
            when (m) {
                "statusCode" -> e.status!!.toShort()
                "mimeType" -> e.mime
                "headers" -> listOf(header("Server", "fake"))
                "bodyToString" -> e.responseBody
                "toByteArray" -> bytes("$label.bytes", raw)
                "toString" -> raw
                else -> unexpected(label, m)
            }
        }
    }

    private fun requestResponse(label: String, e: Exchange): HttpRequestResponse = fake(label) { m, _ ->
        when (m) {
            "request" -> request("$label.request", e)
            "response" -> response("$label.response", e)
            "annotations" -> annotations(e.notes)
            else -> unexpected(label, m)
        }
    }

    private fun proxyItem(id: Int, e: Exchange): ProxyHttpRequestResponse = fake("proxy#$id") { m, args ->
        when (m) {
            "id" -> id
            "request", "finalRequest" -> request("proxy#$id.request", e)
            "response", "originalResponse" -> response("proxy#$id.response", e)
            "httpService" -> service(e.host)
            "mimeType" -> if (e.status == null) MimeType.NONE else e.mime
            "edited" -> false
            "annotations" -> annotations(e.notes)
            "contains" -> (args[0] as Pattern).matcher(e.rawRequest + e.rawResponse.orEmpty()).find()
            else -> unexpected("proxy#$id", m)
        }
    }

    private fun webSocketMessage(id: Int, payload: String, direction: Direction, notes: String? = null): ProxyWebSocketMessage =
        fake("ws#$id") { m, args ->
            when (m) {
                "payload" -> bytes("ws#$id.payload", payload)
                "direction" -> direction
                "annotations" -> annotations(notes)
                "contains" -> (args[0] as Pattern).matcher(payload).find()
                else -> unexpected("ws#$id", m)
            }
        }

    private fun issue(id: Int, name: String, severity: BurpSeverity, e: Exchange): AuditIssue = fake("issue#$id") { m, _ ->
        when (m) {
            "name" -> name
            "detail" -> "detail $id"
            "remediation" -> null
            "httpService" -> service(e.host)
            "baseUrl" -> e.url
            "severity" -> severity
            "confidence" -> BurpConfidence.FIRM
            "requestResponses" -> listOf(requestResponse("issue#$id.evidence", e))
            "collaboratorInteractions" -> emptyList<Any>()
            "definition" -> fake<AuditIssueDefinition>("issue#$id.definition") { d, _ ->
                when (d) {
                    "name" -> name
                    "background" -> "background $id"
                    "remediation" -> null
                    "typeIndex" -> id
                    else -> unexpected("issue#$id.definition", d)
                }
            }
            else -> unexpected("issue#$id", m)
        }
    }

    /** A Burp list kept in the project file, read through [items]. */
    private fun persistedList(items: List<Any?>): PersistedList<*> =
        JavaProxy.newProxyInstance(PersistedList::class.java.classLoader, arrayOf(PersistedList::class.java),
            InvocationHandler { _, method, args -> method.invoke(items, *(args ?: emptyArray())) }) as PersistedList<*>

    /** An MCP request log reloaded from a project file holding [log], oldest first. The id of each is its position from 1. */
    private fun mcpHistory(log: List<McpLogEntry>): McpRequestHistory {
        val lists = mapOf(
            "getHttpRequestResponseList" to log.mapIndexed { i, entry -> requestResponse("mcp#${i + 1}", entry.exchange) },
            "getBooleanList" to log.map { it.exchange.status != null },
            "getStringList" to log.map { it.httpVersion },
            "getLongList" to log.map { it.timestamp },
        )
        return McpRequestHistory(fake<PersistedObject>("project") { m, _ ->
            persistedList(lists[m] ?: unexpected("project", m))
        })
    }

    /** Burp Professional holding the given items, with every MCP tool registered against it. */
    private inner class Burp(
        proxyHistory: List<ProxyHttpRequestResponse> = emptyList(),
        mcpLog: List<McpLogEntry> = emptyList(),
        webSockets: List<ProxyWebSocketMessage> = emptyList(),
        issues: List<AuditIssue> = emptyList(),
        siteMap: List<HttpRequestResponse> = emptyList(),
    ) {
        private val proxy = fake<BurpProxy>("proxy") { m, args ->
            when (m) {
                "history" -> args.firstOrNull()?.let { f -> proxyHistory.filter { (f as ProxyHistoryFilter).matches(it) } } ?: proxyHistory
                "webSocketHistory" -> args.firstOrNull()?.let { f -> webSockets.filter { (f as ProxyWebSocketHistoryFilter).matches(it) } } ?: webSockets
                else -> unexpected("proxy", m)
            }
        }
        private val sites = fake<SiteMap>("siteMap") { m, args ->
            when {
                args.isNotEmpty() -> unexpected("siteMap", m)
                m == "requestResponses" -> siteMap
                m == "issues" -> issues
                else -> unexpected("siteMap", m)
            }
        }
        private val version = fake<Version>("version") { m, _ -> if (m == "edition") BurpSuiteEdition.PROFESSIONAL else unexpected("version", m) }
        private val suite = fake<BurpSuite>("burpSuite") { m, _ -> if (m == "version") version else unexpected("burpSuite", m) }
        private val api = fake<MontoyaApi>("api") { m, _ ->
            when (m) { "proxy" -> proxy; "siteMap" -> sites; "burpSuite" -> suite; else -> unexpected("api", m) }
        }
        val server = Server(Implementation("paginated-tools-test", "1"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools())))

        init {
            server.registerTools(api, InterceptManager(api), mcpHistory(mcpLog), SessionStore(), CollaboratorBroker(api), ProxyHandlerCaptureStore())
        }

        fun call(tool: String, args: String) = runBlocking {
            server.tools.getValue(tool).handler(CallToolRequest(CallToolRequestParams(tool, Json.parseToJsonElement(args).jsonObject)))
        }

        fun text(tool: String, args: String): String {
            val result = call(tool, args)
            assertTrue(result.isError != true, "MCP error from $tool $args: ${result.content}")
            return (result.content.single() as TextContent).text
        }
    }

    // A small fixed Burp project. The expected outputs below are each tool's exact output for it; how a page is
    // built may change, but any byte of difference here is a change in what clients see.

    private val one = Exchange("GET", "https://a.example/one", responseBody = "<p>one</p>", notes = "first")
    private val two = Exchange("POST", "https://b.example/two", requestBody = "x=1", inScope = true, status = 404, mime = MimeType.JSON, responseBody = """{"e":1}""")
    private val three = Exchange("GET", "https://a.example/three", inScope = true, status = null)
    private val big = Exchange("GET", "https://a.example/big", mime = MimeType.JSON, responseBody = "y".repeat(5003))

    private val m1 = Exchange("GET", "https://a.example/m1", mime = MimeType.JSON, responseBody = "ok")
    private val m2 = Exchange("POST", "https://b.example/m2", requestBody = "p=2", status = null)
    private val m3 = Exchange("GET", "https://a.example/m3", responseBody = "z".repeat(6000))

    private val small = Burp(
        proxyHistory = listOf(one, two, three, big).mapIndexed { i, e -> proxyItem(i + 1, e) },
        mcpLog = listOf(
            McpLogEntry(m1, "HTTP/1.1", 1_700_000_000_001),
            McpLogEntry(m2, "HTTP/2", 1_700_000_000_002),
            McpLogEntry(m3, "HTTP/1.1", 1_700_000_000_003),
        ),
        webSockets = listOf(
            webSocketMessage(1, "hello", Direction.CLIENT_TO_SERVER, notes = "ws note"),
            webSocketMessage(2, "world", Direction.SERVER_TO_CLIENT),
            webSocketMessage(3, "w".repeat(6000), Direction.CLIENT_TO_SERVER),
        ),
        issues = listOf(issue(1, "Issue one", BurpSeverity.HIGH, one), issue(2, "Issue two", BurpSeverity.LOW, two)),
        siteMap = listOf(
            Exchange("GET", "https://a.example/"),
            Exchange("POST", "https://a.example/login", status = null),
            Exchange("GET", "https://b.example/x", status = 404, mime = MimeType.JSON),
        ).mapIndexed { i, e -> requestResponse("site#$i", e) },
    )

    private val end = "Reached end of items"

    private val p1 = """{"id":1,"host":"a.example","port":443,"secure":true,"method":"GET","url":"https://a.example/one","statusCode":200,"mimeType":"HTML",""" +
        """"requestHeaders":"Host: a.example","responseHeaders":"Server: fake","responseBody":"<p>one</p>","requestModified":false,"responseModified":false,"edited":false,"notes":"first"}"""
    private val p2 = """{"id":2,"host":"b.example","port":443,"secure":true,"method":"POST","url":"https://b.example/two","statusCode":404,"mimeType":"JSON",""" +
        """"requestHeaders":"Host: b.example","requestBody":"x=1","responseHeaders":"Server: fake","responseBody":"{\"e\":1}","requestModified":false,"responseModified":false,"edited":false}"""
    private val p3 = """{"id":3,"host":"a.example","port":443,"secure":true,"method":"GET","url":"https://a.example/three","mimeType":"NONE",""" +
        """"requestHeaders":"Host: a.example","requestModified":false,"responseModified":false,"edited":false}"""
    private val p4 = """{"id":4,"host":"a.example","port":443,"secure":true,"method":"GET","url":"https://a.example/big","statusCode":200,"mimeType":"JSON",""" +
        """"requestHeaders":"Host: a.example","responseHeaders":"Server: fake","responseBody":"${"y".repeat(5000)}…[+3 chars truncated — use get_proxy_http_history_item or _raw for full body]",""" +
        """"requestModified":false,"responseModified":false,"edited":false}"""
    private val p1Compact = """{"id":1,"host":"a.example","port":443,"secure":true,"method":"GET","url":"https://a.example/one","statusCode":200,"mimeType":"HTML",""" +
        """"requestModified":false,"responseModified":false,"edited":false,"notes":"first"}"""
    private val p4Compact = """{"id":4,"host":"a.example","port":443,"secure":true,"method":"GET","url":"https://a.example/big","statusCode":200,"mimeType":"JSON",""" +
        """"requestModified":false,"responseModified":false,"edited":false}"""

    @Test fun `proxy history pages are unchanged, filters apply before the offset and bodies stay capped`() {
        val tool = "get_proxy_http_history"
        assertEquals("$p1\n\n$p2", small.text(tool, """{"count":2,"offset":0}"""))
        assertEquals("$p3\n\n$p4", small.text(tool, """{"count":10,"offset":2}"""))
        assertEquals(end, small.text(tool, """{"count":10,"offset":4}"""))
        assertEquals(end, small.text(tool, """{"count":0,"offset":0}"""))
        assertEquals(p3, small.text(tool, """{"count":1,"offset":1,"host":"a.example"}"""))
        assertEquals("$p1Compact\n\n$p4Compact", small.text(tool,
            """{"count":10,"offset":0,"statusCodes":"2xx","includeHeaders":false,"includeRequestBody":false,"includeResponseBody":false}"""))
        val negative = small.call(tool, """{"count":1,"offset":-1}""")
        assertEquals(true, negative.isError)
        assertEquals("Error: Requested element count -1 is less than zero.", (negative.content.single() as TextContent).text)
    }

    @Test fun `proxy history regex pages are unchanged and bodies stay capped`() {
        val tool = "get_proxy_http_history_regex"
        assertEquals("$p2\n\n$p3", small.text(tool, """{"regex":"/t","count":10,"offset":0}"""))
        assertEquals(p3, small.text(tool, """{"regex":"/t","count":10,"offset":1}"""))
        assertEquals(end, small.text(tool, """{"regex":"/t","count":10,"offset":2}"""))
        assertEquals(p2, small.text(tool, """{"regex":"/t","count":10,"offset":0,"inScopeOnly":true,"methods":"POST"}"""))
        assertEquals(p4, small.text(tool, """{"regex":"/big","count":10,"offset":0}"""))
    }

    private val mcp1 = """{"id":1,"timestamp":1700000000001,"httpVersion":"HTTP/1.1","host":"a.example","port":443,"secure":true,"method":"GET",""" +
        """"url":"https://a.example/m1","statusCode":200,"mimeType":"JSON","requestLength":37,"responseLength":32,""" +
        """"requestHeaders":"Host: a.example","responseHeaders":"Server: fake","responseBody":"ok"}"""
    private val mcp2 = """{"id":2,"timestamp":1700000000002,"httpVersion":"HTTP/2","host":"b.example","port":443,"secure":true,"method":"POST",""" +
        """"url":"https://b.example/m2","requestLength":41,"requestHeaders":"Host: b.example","requestBody":"p=2"}"""
    private val mcp2Compact = """{"id":2,"timestamp":1700000000002,"httpVersion":"HTTP/2","host":"b.example","port":443,"secure":true,"method":"POST",""" +
        """"url":"https://b.example/m2","requestLength":41}"""
    private val mcp3 = ("""{"id":3,"timestamp":1700000000003,"httpVersion":"HTTP/1.1","host":"a.example","port":443,"secure":true,"method":"GET",""" +
        """"url":"https://a.example/m3","statusCode":200,"mimeType":"HTML","requestLength":37,"responseLength":6030,""" +
        """"requestHeaders":"Host: a.example","responseHeaders":"Server: fake","responseBody":"${"z".repeat(6000)}"}""").take(5000) + "... (truncated)"

    @Test fun `MCP request history pages are unchanged, newest first, and long items stay truncated`() {
        val tool = "get_mcp_request_history"
        assertEquals("$mcp3\n\n$mcp2", small.text(tool, """{"count":2,"offset":0}"""))
        assertEquals(mcp1, small.text(tool, """{"count":10,"offset":2}"""))
        assertEquals(end, small.text(tool, """{"count":10,"offset":3}"""))
        assertEquals(mcp1, small.text(tool, """{"count":1,"offset":1,"host":"a.example"}"""))
        assertEquals(mcp2Compact, small.text(tool,
            """{"count":10,"offset":0,"methods":"POST","includeHeaders":false,"includeRequestBody":false,"includeResponseBody":false}"""))
    }

    @Test fun `MCP request history regex pages are unchanged and long items stay truncated`() {
        val tool = "get_mcp_request_history_regex"
        assertEquals("$mcp2\n\n$mcp1", small.text(tool, """{"regex":"m[12] ","count":10,"offset":0}"""))
        assertEquals(mcp1, small.text(tool, """{"regex":"m[12] ","count":10,"offset":1}"""))
        assertEquals(end, small.text(tool, """{"regex":"m[12] ","count":10,"offset":2}"""))
        assertEquals(mcp3, small.text(tool, """{"regex":"m3 ","count":10,"offset":0}"""))
    }

    private val ws1 = """{"payload":"hello","direction":"CLIENT_TO_SERVER","notes":"ws note"}"""
    private val ws2 = """{"payload":"world","direction":"SERVER_TO_CLIENT","notes":null}"""
    private val ws3 = """{"payload":"${"w".repeat(4988)}... (truncated)"""

    @Test fun `WebSocket history pages are unchanged and long messages stay truncated`() {
        assertEquals("$ws2\n\n$ws3", small.text("get_proxy_websocket_history", """{"count":2,"offset":1}"""))
        assertEquals(end, small.text("get_proxy_websocket_history", """{"count":10,"offset":3}"""))
        assertEquals("$ws1\n\n$ws2", small.text("get_proxy_websocket_history_regex", """{"regex":"o","count":10,"offset":0}"""))
        assertEquals(ws2, small.text("get_proxy_websocket_history_regex", """{"regex":"o","count":10,"offset":1}"""))
        assertEquals(end, small.text("get_proxy_websocket_history_regex", """{"regex":"o","count":10,"offset":2}"""))
        assertEquals(ws3, small.text("get_proxy_websocket_history_regex", """{"regex":"ww","count":10,"offset":0}"""))
    }

    private val issue1 = """{"name":"Issue one","detail":"detail 1","remediation":null,"httpService":{"host":"a.example","port":443,"secure":true},""" +
        """"baseUrl":"https://a.example/one","severity":"HIGH","confidence":"FIRM","requestResponses":[{"request":"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n",""" +
        """"response":"HTTP/1.1 200\r\nServer: fake\r\n\r\n<p>one</p>","notes":"first"}],"collaboratorInteractions":[],""" +
        """"definition":{"id":"Issue one","background":"background 1","remediation":null,"typeIndex":1}}"""
    private val issue2 = """{"name":"Issue two","detail":"detail 2","remediation":null,"httpService":{"host":"b.example","port":443,"secure":true},""" +
        """"baseUrl":"https://b.example/two","severity":"LOW","confidence":"FIRM","requestResponses":[{"request":"POST /two HTTP/1.1\r\nHost: b.example\r\n\r\nx=1",""" +
        """"response":"HTTP/1.1 404\r\nServer: fake\r\n\r\n{\"e\":1}","notes":null}],"collaboratorInteractions":[],""" +
        """"definition":{"id":"Issue two","background":"background 2","remediation":null,"typeIndex":2}}"""

    @Test fun `scanner issue pages are unchanged`() {
        assertEquals("$issue1\n\n$issue2", small.text("get_scanner_issues", """{"count":10,"offset":0}"""))
        assertEquals(issue2, small.text("get_scanner_issues", """{"count":1,"offset":1}"""))
        assertEquals(end, small.text("get_scanner_issues", """{"count":10,"offset":2}"""))
    }

    @Test fun `site map pages are unchanged and the prefix applies before the offset`() {
        val root = """{"url":"https://a.example/","method":"GET","statusCode":200,"mimeType":"HTML"}"""
        val login = """{"url":"https://a.example/login","method":"POST"}"""
        val other = """{"url":"https://b.example/x","method":"GET","statusCode":404,"mimeType":"JSON"}"""
        assertEquals("$root\n\n$login\n\n$other", small.text("get_site_map", """{"count":10,"offset":0}"""))
        assertEquals(login, small.text("get_site_map", """{"count":10,"offset":1,"prefix":"https://a.example/"}"""))
        assertEquals(end, small.text("get_site_map", """{"count":10,"offset":2,"prefix":"https://a.example/"}"""))
    }

    @Test fun `paginated tools keep their input schemas`() {
        val history = """"count":{"type":"integer"},"offset":{"type":"integer"},"includeRequestBody":{"type":"boolean"},""" +
            """"includeResponseBody":{"type":"boolean"},"includeHeaders":{"type":"boolean"},"statusCodes":{"type":"string"},""" +
            """"methods":{"type":"string"},"host":{"type":"string"},"mimeTypes":{"type":"string"},"inScopeOnly":{"type":"boolean"}"""
        val page = """"count":{"type":"integer"},"offset":{"type":"integer"}"""
        val expected = mapOf(
            "get_proxy_http_history" to ("{$history}" to listOf("count", "offset")),
            "get_proxy_http_history_regex" to ("""{"regex":{"type":"string"},$history}""" to listOf("count", "offset", "regex")),
            "get_mcp_request_history" to ("{$history}" to listOf("count", "offset")),
            "get_mcp_request_history_regex" to ("""{"regex":{"type":"string"},$history}""" to listOf("count", "offset", "regex")),
            "get_proxy_websocket_history" to ("{$page}" to listOf("count", "offset")),
            "get_proxy_websocket_history_regex" to ("""{"regex":{"type":"string"},$page}""" to listOf("count", "offset", "regex")),
            "get_scanner_issues" to ("{$page}" to listOf("count", "offset")),
            "get_site_map" to ("""{$page,"prefix":{"type":"string"}}""" to listOf("count", "offset")),
        )
        for ((tool, schema) in expected) {
            val actual = small.server.tools.getValue(tool).tool.inputSchema
            assertEquals<JsonObject?>(Json.parseToJsonElement(schema.first).jsonObject, actual.properties, tool)
            assertEquals(schema.second, actual.required, tool)
        }
    }

    /**
     * Labels of the items rendered during one call of [tool], found by [perItemCall]: a call ("<label suffix>.<method>")
     * that rendering makes once per item and no filter makes.
     */
    private fun Burp.rendered(tool: String, args: String, perItemCall: String): List<String> {
        calls.clear()
        text(tool, args)
        return calls.filter { it.endsWith(".$perItemCall") }.map { it.removeSuffix(".$perItemCall") }
    }

    private fun assertRendered(expected: List<String>, actual: List<String>, tool: String) =
        assertTrue(actual == expected, "$tool rendered ${actual.size} items, starting ${actual.take(5)}; expected $expected")

    @Test fun `each paginated tool renders only the items on the page it returns`() {
        val n = 40_000
        val burp = Burp(
            proxyHistory = List(n) { proxyItem(it, Exchange("GET", "https://a.example/$it")) },
            mcpLog = List(n) { McpLogEntry(Exchange("GET", "https://a.example/$it"), "HTTP/1.1", it.toLong()) },
            webSockets = List(n) { webSocketMessage(it, "message $it", Direction.CLIENT_TO_SERVER) },
            issues = List(n) { issue(it, "Issue $it", BurpSeverity.INFORMATION, Exchange("GET", "https://a.example/$it")) },
            siteMap = List(n) { requestResponse("site#$it", Exchange("GET", "https://a.example/$it")) },
        )
        val page = """"count":5,"offset":39990"""
        val positions = 39_990 until 39_995
        val proxy = positions.map { "proxy#$it" }
        val mcp = positions.map { "mcp#${n - it}" } // newest first: position p holds id n - p
        val ws = positions.map { "ws#$it" }

        for ((tool, args, perItemCall, expected) in listOf(
            Probe("get_proxy_http_history", "{$page}", "edited", proxy),
            Probe("get_proxy_http_history_regex", """{"regex":".",$page}""", "edited", proxy),
            Probe("get_mcp_request_history", "{$page}", "request.toByteArray", mcp),
            Probe("get_mcp_request_history_regex", """{"regex":".",$page}""", "request.toByteArray", mcp),
            Probe("get_proxy_websocket_history", "{$page}", "direction", ws),
            Probe("get_proxy_websocket_history_regex", """{"regex":".",$page}""", "direction", ws),
            Probe("get_scanner_issues", "{$page}", "baseUrl", positions.map { "issue#$it" }),
            Probe("get_site_map", "{$page}", "response", positions.map { "site#$it" }),
        )) {
            assertRendered(expected, burp.rendered(tool, args, perItemCall), tool)
        }
    }

    private data class Probe(val tool: String, val args: String, val perItemCall: String, val expected: List<String>)

    @Test fun `a filtered page renders only its matching items`() {
        // Every thousandth item is on the target host; the offset counts those items only.
        val burp = Burp(proxyHistory = List(40_000) { i ->
            proxyItem(i, Exchange("GET", if (i % 1000 == 0) "https://target.example/$i" else "https://a.example/$i"))
        })
        assertRendered(listOf("proxy#3000", "proxy#4000"),
            burp.rendered("get_proxy_http_history", """{"count":2,"offset":3,"host":"target.example"}""", "edited"), "get_proxy_http_history")
    }
}
