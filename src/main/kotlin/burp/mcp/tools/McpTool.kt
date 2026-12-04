package burp.mcp.tools

import burp.mcp.schema.asInputSchema
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.ContentBlock
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import io.modelcontextprotocol.kotlin.sdk.types.ToolSchema
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.serialization.InternalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.serializer
import kotlin.experimental.ExperimentalTypeInference

@OptIn(InternalSerializationApi::class)
inline fun <reified I : Any> Server.mcpTool(
    description: String,
    crossinline execute: I.() -> List<ContentBlock>
) {
    val toolName = I::class.simpleName?.toLowerSnakeCase() ?: error("Couldn't find name for ${I::class}")

    addTool(
        name = toolName,
        description = description,
        inputSchema = I::class.asInputSchema(),
        handler = { request ->
            try {
                CallToolResult(
                    content = execute(
                        Json.decodeFromJsonElement(
                            I::class.serializer(),
                            request.arguments ?: JsonObject(emptyMap())
                        )
                    )
                )
            } catch (e: Exception) {
                CallToolResult(
                    content = listOf(TextContent("Error: ${e.message}")),
                    isError = true
                )
            }
        }
    )
}

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
@JvmName("mcpToolString")
inline fun <reified I : Any> Server.mcpTool(
    description: String,
    crossinline execute: I.() -> String
) {
    mcpTool<I>(description, execute = {
        listOf(TextContent(execute(this)))
    })
}

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
@JvmName("mcpToolUnit")
inline fun <reified I : Any> Server.mcpTool(
    description: String,
    crossinline execute: I.() -> Unit
) {
    mcpTool<I>(description, execute = {
        execute(this)
        listOf(TextContent("Executed tool"))
    })
}

/**
 * The items a paginated tool lists, and how to render one of them. A page renders only the items it returns, so
 * a deep offset costs reading past the skipped items, not rendering them.
 */
class PagedItems<T>(private val items: Sequence<T>, private val render: (T) -> String) {
    /** The items from [offset] to [offset] + [count], rendered and separated by blank lines. */
    fun page(offset: Int, count: Int): String {
        val rendered = items.drop(offset).take(count).map(render).toList()
        return if (rendered.isEmpty()) "Reached end of items" else rendered.joinToString(separator = "\n\n")
    }
}

/** These items, listed a page at a time, each rendered with [render] only when it is on the page asked for. */
fun <T> Sequence<T>.renderedOnPage(render: (T) -> String): PagedItems<T> = PagedItems(this, render)

inline fun <reified I : Paginated> Server.mcpPaginatedTool(
    description: String,
    crossinline execute: I.() -> PagedItems<*>
) {
    mcpTool<I>(description, execute = {
        listOf(TextContent(execute(this).page(offset, count)))
    })
}

inline fun Server.mcpTool(
    name: String,
    description: String,
    crossinline execute: () -> String
) {
    addTool(
        name = name,
        description = description,
        inputSchema = ToolSchema(),
        handler = {
            CallToolResult(
                content = listOf(TextContent(execute()))
            )
        }
    )
}

fun String.toLowerSnakeCase(): String {
    return this
        .replace(Regex("([a-z0-9])([A-Z])"), "$1_$2")
        .replace(Regex("([A-Z])([A-Z][a-z])"), "$1_$2")
        .replace(Regex("[\\s-]+"), "_")
        .lowercase()
}

interface Paginated {
    val count: Int
    val offset: Int
}
