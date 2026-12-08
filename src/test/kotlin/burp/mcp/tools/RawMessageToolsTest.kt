package burp.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.BurpSuite
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.Registration
import burp.api.montoya.core.Version
import burp.api.montoya.http.Http
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.internal.MontoyaObjectFactory
import burp.api.montoya.internal.ObjectFactoryLocator
import burp.api.montoya.logging.Logging
import burp.api.montoya.proxy.http.InterceptedRequest
import burp.api.montoya.proxy.http.InterceptedResponse
import burp.api.montoya.proxy.http.ProxyRequestHandler
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction
import burp.api.montoya.proxy.http.ProxyResponseHandler
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction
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
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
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

    /** A response as Burp's message factory builds it from [raw]. */
    private fun response(raw: String): HttpResponse = fake { m, _ ->
        when (m) { "toString" -> raw; else -> unexpected("response", m) }
    }

    /** Burp's message factory, which every HttpRequest.httpRequest(...) and similar static call reaches. */
    private val factory: MontoyaObjectFactory = fake { m, args ->
        when (m) {
            "httpService" -> service(args[0] as String, args[1] as Int, args[2] as Boolean)
            "httpRequest" -> request(args[0] as HttpService, args[1] as String)
            "httpResponse" -> response(args[0] as String)
            // What a proxy handler returns to forward a message: Burp forwards the message it is given.
            "requestInitialInterceptResultDoNotIntercept" -> {
                sent += args[0].toString()
                fake<ProxyRequestReceivedAction> { a, _ -> unexpected("requestAction", a) }
            }
            "responseInitialInterceptResultDoNotIntercept" -> {
                sent += args[0].toString()
                fake<ProxyResponseReceivedAction> { a, _ -> unexpected("responseAction", a) }
            }
            else -> unexpected("factory", m)
        }
    }

    private val previousFactory: MontoyaObjectFactory? = ObjectFactoryLocator.FACTORY.also { ObjectFactoryLocator.FACTORY = factory }

    @AfterTest fun releaseHeldMessagesAndRestoreFactory() {
        interceptManager.disable()
        ObjectFactoryLocator.FACTORY = previousFactory
    }

    private val http = fake<Http> { m, args ->
        when (m) {
            "sendRequest" -> { sent += args[0].toString(); null }
            else -> unexpected("http", m)
        }
    }
    private val logging = fake<Logging> { m, _ -> if (m == "logToOutput") null else unexpected("logging", m) }
    private lateinit var requestHandler: ProxyRequestHandler
    private lateinit var responseHandler: ProxyResponseHandler
    private val proxy = fake<BurpProxy> { m, args ->
        when (m) {
            "registerRequestHandler" -> { requestHandler = args[0] as ProxyRequestHandler; fake<Registration> { r, _ -> unexpected("registration", r) } }
            "registerResponseHandler" -> { responseHandler = args[0] as ProxyResponseHandler; fake<Registration> { r, _ -> unexpected("registration", r) } }
            else -> unexpected("proxy", m)
        }
    }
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

    /** A request from the browser, passing through Burp Proxy as [raw]. */
    private fun proxiedRequest(raw: String): InterceptedRequest = fake { m, _ ->
        when (m) {
            "method" -> "POST"
            "url" -> "https://a.example/upload"
            "httpService" -> service("a.example", 443, true)
            "listenerInterface" -> "127.0.0.1:8080"
            "toString" -> raw
            else -> unexpected("proxiedRequest", m)
        }
    }

    /** A response from the server to a proxied request, passing through Burp Proxy as [raw]. */
    private fun proxiedResponse(raw: String): InterceptedResponse = fake { m, _ ->
        when (m) {
            "statusCode" -> 200.toShort()
            "listenerInterface" -> "127.0.0.1:8080"
            "initiatingRequest" -> proxiedRequest("POST /upload HTTP/1.1\r\nHost: a.example\r\n\r\n")
            "toString" -> raw
            else -> unexpected("proxiedResponse", m)
        }
    }

    /**
     * Turns the agent intercept on and has Burp Proxy pass on a message through [proxyHandler], which holds it.
     * Once it is held, [decide] runs with its message id; then this waits for the handler to tell Burp what to forward.
     */
    private fun intercept(proxyHandler: () -> Any, decide: (messageId: String) -> Unit) {
        interceptManager.register()
        interceptManager.enable()
        val proxyThread = CompletableFuture.supplyAsync(proxyHandler)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        var held = interceptManager.store.pendingMessages().firstOrNull()
        while (held == null) {
            if (proxyThread.isDone) proxyThread.get() // a handler that returned without holding: surface why
            assertTrue(System.nanoTime() < deadline, "The agent intercept never held the message")
            Thread.sleep(5)
            held = interceptManager.store.pendingMessages().firstOrNull()
        }
        decide(held.id)
        proxyThread.get(10, TimeUnit.SECONDS)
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

    @Test fun `a request modified through the intercept tools keeps the LFs in its body, with CRLF in its request line and headers`() {
        intercept({ requestHandler.handleRequestReceived(proxiedRequest("POST /upload HTTP/1.1\r\nHost: a.example\r\nContent-Length: 2\r\n\r\n{}")) }) { id ->
            text("forward_intercepted_message") {
                put("messageId", id)
                put("modifiedRaw", "POST /upload HTTP/1.1\nHost: a.example\nContent-Type: application/json\nContent-Length: 22\n\n$jsonBody")
            }
        }

        assertSent("POST /upload HTTP/1.1\r\nHost: a.example\r\nContent-Type: application/json\r\nContent-Length: 22\r\n\r\n{\n  \"a\": 1,\n  \"b\": 2\n}")
    }

    @Test fun `a response modified through the intercept tools keeps the LFs in its body, with CRLF in its status line and headers`() {
        intercept({ responseHandler.handleResponseReceived(proxiedResponse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")) }) { id ->
            text("forward_intercepted_message") {
                put("messageId", id)
                put("modifiedRaw", "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 22\n\n$jsonBody")
            }
        }

        assertSent("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 22\r\n\r\n{\n  \"a\": 1,\n  \"b\": 2\n}")
    }
}
