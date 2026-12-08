package burp.mcp.tools

import burp.api.montoya.http.HttpService
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Proxy

// Fakes of Burp's Montoya interfaces, shared by the tool tests.

/** A Burp interface whose calls are answered by [answer]. */
internal inline fun <reified T : Any> fake(crossinline answer: (method: String, args: List<Any?>) -> Any?): T =
    Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java), InvocationHandler { _, method, args ->
        answer(method.name, args?.toList().orEmpty())
    }) as T

/**
 * Fails on a call a fake has no answer for. It throws an Error, so the catch (Exception) blocks in the code under test
 * cannot turn a missing answer into a fallback or a null field.
 */
internal fun unexpected(label: String, method: String): Nothing = throw AssertionError("Unexpected call $label.$method")

internal fun fakeService(host: String, port: Int = 443, secure: Boolean = true): HttpService = fake { m, _ ->
    when (m) { "host" -> host; "port" -> port; "secure" -> secure; "toString" -> "$host:$port"; else -> unexpected("service", m) }
}
