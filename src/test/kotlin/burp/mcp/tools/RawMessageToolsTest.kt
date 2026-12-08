package burp.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.BurpSuite
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.Version
import burp.api.montoya.http.Http
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.internal.MontoyaObjectFactory
import burp.api.montoya.internal.ObjectFactoryLocator
import burp.api.montoya.logging.Logging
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
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.lang.reflect.InvocationHandler
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import burp.api.montoya.proxy.Proxy as BurpProxy
import java.lang.reflect.Proxy as JavaProxy

/**
 * The tools that take a raw HTTP message as text, checked by what they hand Burp to send or forward. Each one
 * gives the start line and headers CRLF line endings and passes the body through unchanged.
 */
class RawMessageToolsTest {
    /** A Burp interface whose calls are answered by [answer]. */
    private inline fun <reified T : Any> fake(crossinline answer: (method: String, args: List<Any?>) -> Any?): T =
        JavaProxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java), InvocationHandler { _, method, args ->
            answer(method.name, args?.toList().orEmpty())
        }) as T

    // An Error, so the tools' catch (Exception) blocks cannot turn a missing answer into a fallback.
    private fun unexpected(label: String, method: String): Nothing = throw AssertionError("Unexpected call $label.$method")

    /** Every raw message the tools handed Burp to send or forward, in order. */
    private val sent = mutableListOf<String>()

    private fun service(host: String, port: Int, secure: Boolean): HttpService = fake { m, _ ->
        when (m) { "host" -> host; "port" -> port; "secure" -> secure; "toString" -> "$host:$port"; else -> unexpected("service", m) }
    }

    /** A request as Burp's message factory builds it from [raw]. */
    private fun request(service: HttpService, raw: String): HttpRequest = fake { m, _ ->
        when (m) { "httpService" -> service; "toString" -> raw; else -> unexpected("request", m) }
    }

    /** Burp's message factory, which every HttpRequest.httpRequest(...) and similar static call reaches. */
    private val factory: MontoyaObjectFactory = fake { m, args ->
        when (m) {
            "httpService" -> service(args[0] as String, args[1] as Int, args[2] as Boolean)
            "httpRequest" -> request(args[0] as HttpService, args[1] as String)
            else -> unexpected("factory", m)
        }
    }

    private val previousFactory: MontoyaObjectFactory? = ObjectFactoryLocator.FACTORY.also { ObjectFactoryLocator.FACTORY = factory }

    @AfterTest fun restoreFactory() {
        ObjectFactoryLocator.FACTORY = previousFactory
    }

    private val http = fake<Http> { m, args ->
        when (m) {
            "sendRequest" -> { sent += args[0].toString(); null }
            else -> unexpected("http", m)
        }
    }
    private val logging = fake<Logging> { m, _ -> if (m == "logToOutput") null else unexpected("logging", m) }
    private val proxy = fake<BurpProxy> { m, _ -> unexpected("proxy", m) }
    private val version = fake<Version> { m, _ -> if (m == "edition") BurpSuiteEdition.PROFESSIONAL else unexpected("version", m) }
    private val suite = fake<BurpSuite> { m, _ -> if (m == "version") version else unexpected("burpSuite", m) }
    private val api = fake<MontoyaApi> { m, _ ->
        when (m) { "http" -> http; "logging" -> logging; "proxy" -> proxy; "burpSuite" -> suite; else -> unexpected("api", m) }
    }

    private val interceptManager = InterceptManager(api)
    private val server = Server(Implementation("raw-message-tools-test", "1"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools())))
        .apply { registerTools(api, interceptManager, McpRequestHistory(), SessionStore(), CollaboratorBroker(api), ProxyHandlerCaptureStore()) }

    private fun text(tool: String, args: JsonObjectBuilder.() -> Unit): String {
        val arguments: JsonObject = buildJsonObject(args)
        val result = runBlocking { server.tools.getValue(tool).handler(CallToolRequest(CallToolRequestParams(tool, arguments))) }
        assertTrue(result.isError != true, "MCP error from $tool $arguments: ${result.content}")
        return (result.content.single() as TextContent).text
    }

    /** Asserts that the tools handed Burp exactly [expected], showing each CR and LF on a mismatch. */
    private fun assertSent(vararg expected: String) {
        fun visible(raw: String) = raw.replace("\r", "\\r").replace("\n", "\\n")
        assertEquals(expected.map(::visible), sent.map(::visible))
    }

    // Pretty-printed JSON: 22 bytes, three of them LFs.
    private val jsonBody = "{\n  \"a\": 1,\n  \"b\": 2\n}"

    @Test fun `send_http1_request sends the body unchanged, with CRLF in the request line and headers`() {
        text("send_http1_request") {
            put("content", "POST /upload HTTP/1.1\nHost: a.example\nContent-Type: application/json\nContent-Length: 22\n\n$jsonBody")
            put("targetHostname", "a.example"); put("targetPort", 443); put("usesHttps", true)
        }

        assertSent("POST /upload HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/json\r\nContent-Length: 22\r\n\r\n{\n  \"a\": 1,\n  \"b\": 2\n}")
    }

    @Test fun `intruder_batch keeps the LFs in a baseContent body, apart from the marker substitution`() {
        text("intruder_batch") {
            put("baseContent", "POST /notes HTTP/1.1\nHost: a.example\nContent-Type: text/plain\n\nfirst line\nFUZZ\nlast line\n")
            put("targetHostname", "a.example"); put("targetPort", 443); put("usesHttps", true)
            put("marker", "FUZZ")
            put("payloads", buildJsonArray { add("one"); add("two\nthree") })
        }

        assertSent(
            "POST /notes HTTP/1.1\r\nHost: a.example\r\nContent-Type: text/plain\r\n\r\nfirst line\none\nlast line\n",
            "POST /notes HTTP/1.1\r\nHost: a.example\r\nContent-Type: text/plain\r\n\r\nfirst line\ntwo\nthree\nlast line\n",
        )
    }
}
