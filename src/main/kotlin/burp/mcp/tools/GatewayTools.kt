package burp.mcp.tools

import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonTransformingSerializer
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.lang.management.ManagementFactory
import java.net.URI
import java.net.URISyntaxException
import javax.management.InstanceNotFoundException
import javax.management.JMException
import javax.management.MBeanException
import javax.management.MBeanServer
import javax.management.ObjectName
import javax.management.RuntimeMBeanException

@Serializable
internal class ListAwsGatewayRegions

@Serializable
internal enum class GatewayKind { REST, V2 }

@Serializable
internal data class ListAwsGateways(
    val region: String,
    val kind: GatewayKind? = null,
    val position: String? = null,
    val targetUrl: String? = null
)

@Serializable
internal data class ListRotatorGateways(val regions: List<String>? = null, val targetUrl: String? = null)

@Serializable
private enum class ScanStatus { COMPLETE, PARTIAL, ERROR, TIMEOUT }

@Serializable
private data class RegionScan(val region: String, val status: ScanStatus, val uninspected: Int? = null, val error: String? = null)

// targetUrl is the literal integration URI stored in AWS; it is reported, never resolved.
@Serializable
private data class RotatorGateway(
    val region: String,
    val apiId: String,
    val name: String? = null,
    val createdDate: String? = null,
    val targetUrl: String,
    val proxyUrl: String? = null
)

@Serializable
private data class RotatorListing(val complete: Boolean, val regions: List<RegionScan>, val gateways: List<RotatorGateway>)

@Serializable
internal data class GatewayRef(val region: String, val apiId: String)

@Serializable
internal data class DeleteAwsGateways(val gateways: List<GatewayRef>)

@Serializable
internal data class GetAwsGatewayDeletionProgress(val waitSeconds: Int? = DEFAULT_PROGRESS_WAIT)

@Serializable
private enum class DeletionStatus(val finished: Boolean) {
    QUEUED(false), CHECKING(false), DELETING(false), DELETED(true), NOT_FOUND(true), REFUSED(true), FAILED(true)
}

@Serializable
private data class RemovedMapping(val domain: String, val removed: Int, val gatewayCount: Int, val effective: Boolean)

@Serializable
private data class GatewayDeletion(
    val region: String,
    val apiId: String,
    val status: DeletionStatus,
    val error: String? = null,
    val mappings: List<RemovedMapping>? = null,
    val mappingError: String? = null
)

@Serializable
private data class DeletionResult(
    val state: JobState,
    val completed: Int,
    val total: Int,
    val elapsedSeconds: Long,
    val results: List<GatewayDeletion>
)

@Serializable
internal data class CreateAwsGateways(
    val targetUrl: String,
    val stageName: String? = "v1", // Nullable marks it optional in the MCP schema; explicit null is invalid.
    val regions: List<String>,
    val addToDomainMapping: Boolean? = false
)

@Serializable
internal data class GetAwsGatewayCreationProgress(val waitSeconds: Int? = DEFAULT_PROGRESS_WAIT)

@Serializable
private enum class JobState { RUNNING, COMPLETE }

@Serializable
private enum class CreationStatus(val finished: Boolean) {
    QUEUED(false), CHECKING(false), CREATING(false), CREATED(true), EXISTS(true), UNVERIFIED(true), FAILED(true)
}

@Serializable
private data class RegionCreation(
    val region: String,
    val status: CreationStatus,
    val apiId: String? = null,
    val proxyUrl: String? = null,
    val apiIds: List<String>? = null,
    val error: String? = null
)

@Serializable
private data class CreationMapping(
    val domain: String? = null,
    val added: Int? = null,
    val gatewayCount: Int? = null,
    val enabled: Boolean? = null,
    val effective: Boolean? = null,
    val error: String? = null
)

// targetUrl echoes the request; note, present only when targetUrl has a path, says the path was dropped and names the
// target the gateways are for.
@Serializable
private data class CreationResult(
    val targetUrl: String,
    val stageName: String,
    val note: String? = null,
    val state: JobState,
    val completed: Int,
    val total: Int,
    val elapsedSeconds: Long,
    val results: List<RegionCreation>,
    val mapping: CreationMapping? = null
)

@Serializable
internal class ListDomainMappings

// The JSON tree decoder also accepts quoted booleans; a state change requires a JSON boolean.
private object MappingBoolean : JsonTransformingSerializer<Boolean>(Boolean.serializer()) {
    override fun transformDeserialize(element: JsonElement): JsonElement {
        require(element is JsonPrimitive && !element.isString && element.booleanOrNull != null) {
            "Supply enabled as true or false (a JSON boolean)."
        }
        return element
    }
}

@Serializable
internal data class SetDomainMappingState(
    val domain: String,
    @Serializable(with = MappingBoolean::class) val enabled: Boolean
)

@Serializable
private data class MappingStates(val masterEnabled: Boolean, val mappings: List<Mapping>)

@Serializable
private data class Mapping(val domain: String, val enabled: Boolean, val effective: Boolean, val gatewayCount: Int)

@Serializable
private enum class MappingStatus { APPLIED, UNCHANGED }

@Serializable
private data class MappingStateResult(val domain: String, val enabled: Boolean, val effective: Boolean, val status: MappingStatus)

@Serializable
internal data class TestAwsGateways(
    val domain: String? = null,
    val gatewayUrls: List<String>? = null,
    val path: String? = "/",
    val method: String? = "GET",
    val headers: List<String>? = null,
    val timeoutSeconds: Int? = DEFAULT_TEST_TIMEOUT
)

private enum class ProbeStatus { RESPONDED, AWS_ERROR, NO_RESPONSE }

private const val MAX_TEST_HEADERS = 20
private const val MAX_TEST_HEADER_VALUE = 4096
private val headerName = Regex("[!#\$%&'*+.^_`|~0-9A-Za-z-]{1,64}")
private val headerValue = Regex("[\\x20-\\x7E\\t]{0,$MAX_TEST_HEADER_VALUE}")
// Host must stay the gateway's; the rest belong to the connection or the message framing, which Burp manages.
private val reservedHeaders = setOf(
    "host", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "keep-alive",
    "proxy-connection", "expect"
)

private const val DEFAULT_TEST_TIMEOUT = 10
private const val MAX_TEST_TIMEOUT = 20
private const val MAX_TESTED_GATEWAYS = 32
private const val PREVIEW_CHARS = 200
private val gatewayUrlPattern =
    Regex("https://[a-z0-9]{1,32}\\.execute-api\\.[a-z0-9]+(?:-[a-z0-9]+)*\\.amazonaws\\.com(?:\\.cn)?/[A-Za-z0-9_-]{1,128}/?")
private val requestPath = Regex("/[\\x21-\\x7E&&[^#]]{0,2047}")

private const val DEFAULT_PROGRESS_WAIT = 20
private const val MAX_PROGRESS_WAIT = 25
private val administration = ObjectName("burp.rotator:type=GatewayAdministration,version=1")
private val restApiId = Regex("[a-z0-9]{1,32}")
private val stagePattern = Regex("[A-Za-z0-9_-]{1,128}")
private val regionPattern = Regex("[a-z0-9]+(?:-[a-z0-9]+)*")
private val errorCode = Regex("[A-Za-z]{1,64}")
private val scanError = Regex("[A-Z_]{1,32}")
private val refusalReasons = setOf("NotARotatorGateway", "MappingAccessDisabled")
private const val MAX_DELETIONS = 500

/**
 * Whether the AWS IP Rotator's MCP operations read value as a target, which they do with Target.parseBackend: after one
 * terminal slash is dropped, a literal URL of printable ASCII up to 2048 characters, http or https, with a host
 * (underscores allowed), any port from 1 to 65535, and no credentials, query or fragment. A path is allowed; the rotator
 * drops it.
 */
private fun isRotatorTarget(value: String): Boolean = try {
    val text = value.removeSuffix("/")
    val uri = URI(text)
    val authority = uri.rawAuthority
    // java.net.URI reads a host only in RFC 2396's grammar, which has no underscore, while DNS names and the rotator
    // allow one. Read the authority again with each underscore replaced by an x, as the rotator does.
    val underscoresAsX = if (uri.host == null && authority != null && '_' in authority) URI("//" + authority.replace('_', 'x')) else uri
    text.length <= 2048 && text.all { it.code in 33..126 } &&
        (uri.scheme.equals("http", true) || uri.scheme.equals("https", true)) && underscoresAsX.host != null &&
        underscoresAsX.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
        underscoresAsX.port != 0 && underscoresAsX.port <= 65535 && !authority.endsWith(":")
} catch (_: URISyntaxException) {
    false
}

/**
 * Refuses, before the rotator is called, a targetUrl that isRotatorTarget rejects. An optional targetUrl may also be
 * null or empty, which means no filter.
 */
private fun requireTarget(targetUrl: String?, optional: Boolean = false) =
    require(if (targetUrl.isNullOrEmpty()) optional else isRotatorTarget(targetUrl)) { OUR_TARGET_REFUSAL }

private const val OPT_IN = "Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab."
private const val MAPPING_ACCESS = "Enable mapping access in the rotator Domain Mappings tab."
private const val WAIT_RANGE = "Supply waitSeconds from 0 to $MAX_PROGRESS_WAIT."
/** The rotator's own refusal of a targetUrl (its Target.INVALID), passed on to the client only when it matches exactly. */
private const val ROTATOR_TARGET_REFUSAL = "Supply one literal HTTP(S) base URL without credentials, query or fragment."
/** This server's refusal of a targetUrl the rotator would refuse, which every gateway tool gives before calling the rotator. */
private const val OUR_TARGET_REFUSAL = "Supply one HTTP(S) base targetUrl without credentials, query or fragment."

/** Tool-description sentences on which gateways a targetUrl finds, for every gateway tool that takes one. */
private const val TARGET_URL_NAMING = "targetUrl matches by the rotator's gateway naming: only gateways named " +
    "aws_ip_rotator_<target host, dots as underscores> (case ignored) whose backend is targetUrl without its path count. " +
    "A gateway renamed, or made by another tool under another name, is found only by listing without targetUrl."

// Provider messages are forwarded only on an exact match: SDK exceptions and responses may contain sensitive data.
private class Refusals(
    val safe: Set<String>,
    val fallback: String,
    val missing: String = "Load a compatible AWS IP Rotator in the same Burp instance and enable MCP administration.",
    val busy: String? = null,
    val progressTool: String? = null
)

private val inventoryRefusals = Refusals(
    setOf(OPT_IN),
    "AWS IP Rotator could not read the gateway inventory. Check its version, AWS connection and MCP opt-in in Burp."
)

private val listingRefusals = Refusals(
    setOf(OPT_IN, ROTATOR_TARGET_REFUSAL, "Supply distinct REST API regions of the connected AWS partition."),
    "AWS IP Rotator could not list rotator gateways. Check its version, AWS connection and MCP opt-in in Burp.",
    "Load an AWS IP Rotator that supports listing and deleting rotator gateways in the same Burp instance and enable MCP administration."
)

private val deletionRefusals = Refusals(
    setOf(
        OPT_IN,
        WAIT_RANGE,
        "Supply 1 to $MAX_DELETIONS distinct gateways, each a REST API region of the connected AWS partition and an API ID.",
        "No gateway deletion has started since MCP administration was enabled."
    ),
    "AWS IP Rotator could not delete gateways. Check its version, AWS connection and MCP opt-in in Burp, then list rotator gateways before retrying.",
    "Load an AWS IP Rotator that supports listing and deleting rotator gateways in the same Burp instance and enable MCP administration.",
    busy = "Another gateway deletion is in progress.",
    progressTool = "get_aws_gateway_deletion_progress"
)

private val creationRefusals = Refusals(
    setOf(
        OPT_IN,
        MAPPING_ACCESS,
        WAIT_RANGE,
        ROTATOR_TARGET_REFUSAL,
        "No gateway creation has started since MCP administration was enabled.",
        "Supply a stage name accepted by the Create Gateway dialog.",
        "Select distinct regions supported by the Create Gateway dialog."
    ),
    "AWS IP Rotator could not create gateways. Check its version, AWS connection and MCP opt-in in Burp, then list gateways before retrying.",
    "Load an AWS IP Rotator that supports MCP gateway creation in the same Burp instance and enable MCP administration.",
    busy = "Another gateway creation is in progress.",
    progressTool = "get_aws_gateway_creation_progress"
)

private val mappingRefusals = Refusals(
    setOf(MAPPING_ACCESS, "Domain mapping not found. Refresh the mapping list.", "No project record exists for this mapping. The change was not applied."),
    "AWS IP Rotator could not complete the mapping operation. Check its version and mapping access in Domain Mappings, then refresh the mapping list.",
    "Load a compatible AWS IP Rotator in the same Burp instance and enable mapping access in the Domain Mappings tab."
)

private const val TEST_SELECTION = "Supply either one domain or 1 to $MAX_TESTED_GATEWAYS gatewayUrls."
private const val TEST_URLS = "Supply each gateway URL once, as https://<api-id>.execute-api.<region>.amazonaws.com/<stage>/."
private const val TEST_METHOD = "Supply method GET or HEAD."
private const val TEST_PATH = "Supply a path that starts with / and has no spaces, control characters or fragment (up to 2048 characters)."
private const val TEST_TIMEOUT = "Supply timeoutSeconds from 1 to $MAX_TEST_TIMEOUT."
private const val TEST_HEADERS = "Supply up to $MAX_TEST_HEADERS headers as \"Name: value\", each name once, with printable " +
    "ASCII values up to $MAX_TEST_HEADER_VALUE characters. Host, Connection, Content-Length, Transfer-Encoding, " +
    "Upgrade, TE, Trailer, Keep-Alive, Proxy-Connection and Expect are not allowed."

/** Header names from "Name: value" lines, or null when one is unusable. Mirrors the Rotator's own check. */
private fun headerNames(lines: List<String>): List<String>? {
    if (lines.size > MAX_TEST_HEADERS) return null
    val names = lines.map { line ->
        val colon = line.indexOf(':')
        if (colon <= 0) return null
        val name = line.substring(0, colon)
        val value = line.substring(colon + 1).trim()
        if (!headerName.matches(name) || !headerValue.matches(value) || name.lowercase() in reservedHeaders) return null
        name
    }
    return names.takeIf { it.map(String::lowercase).distinct().size == it.size }
}

private val testRefusals = Refusals(
    setOf(
        OPT_IN,
        MAPPING_ACCESS,
        TEST_SELECTION,
        TEST_URLS,
        TEST_METHOD,
        TEST_PATH,
        TEST_TIMEOUT,
        TEST_HEADERS,
        "Domain mapping not found. Refresh the mapping list.",
        "This domain mapping has no gateways.",
        "This domain mapping has more than $MAX_TESTED_GATEWAYS gateways; test them with gatewayUrls, $MAX_TESTED_GATEWAYS at a time.",
        "Gateway testing is unavailable in this Burp session."
    ),
    "AWS IP Rotator could not test the gateways. Check that it supports gateway testing and that the opt-ins in Burp are on.",
    "Load an AWS IP Rotator that supports gateway testing in the same Burp instance."
)

private fun refusals(operation: String) = when (operation) {
    "testGateways" -> testRefusals
    "createGateways", "creationProgress" -> creationRefusals
    "deleteGateways", "deletionProgress" -> deletionRefusals
    "rotatorGateways" -> listingRefusals
    "mappingStates", "setMappingState" -> mappingRefusals
    else -> inventoryRefusals
}

private fun refusal(operation: String, detail: String?): String {
    val group = refusals(operation)
    if (detail != null && detail == group.busy) return "$detail Follow it with ${group.progressTool}."
    return detail?.takeIf { it in group.safe } ?: group.fallback
}

// Round-trip the typed object to reject coerced values (e.g. "false" instead of false).
// Forward the original JSON only if it matches the public contract, never an arbitrary provider payload.
private inline fun <reified T> JsonObject.matchesContract(): Boolean = this == Json.encodeToJsonElement(Json.decodeFromJsonElement<T>(this))

private fun RegionCreation.isValid(): Boolean {
    val ids = apiIds.orEmpty()
    val validId = apiId == null || restApiId.matches(apiId)
    val validUrl = proxyUrl == null || (proxyUrl.startsWith("https://") && proxyUrl.contains(".execute-api."))
    return validId && validUrl && ids.all(restApiId::matches) && (error == null || errorCode.matches(error)) && when (status) {
        CreationStatus.CREATED -> apiId != null && proxyUrl != null && apiIds == null && error == null
        CreationStatus.EXISTS -> ids.isNotEmpty() && apiId == null && proxyUrl == null && error == null
        CreationStatus.FAILED -> error != null && proxyUrl == null && apiIds == null
        CreationStatus.UNVERIFIED, CreationStatus.QUEUED, CreationStatus.CHECKING, CreationStatus.CREATING ->
            apiId == null && proxyUrl == null && apiIds == null && error == null
    }
}

private fun CreationResult.isConsistent(): Boolean {
    val finished = results.count { it.status.finished }
    return total == results.size && completed == finished && elapsedSeconds >= 0 &&
        regionPattern.let { p -> results.all { p.matches(it.region) } } &&
        results.map { it.region }.distinct().size == results.size && results.all { it.isValid() } &&
        (state == JobState.RUNNING || finished == total) &&
        (mapping == null || state == JobState.COMPLETE) &&
        (mapping?.error == null || errorCode.matches(mapping.error))
}

private fun RegionScan.isValid(): Boolean = regionPattern.matches(region) && when (status) {
    ScanStatus.COMPLETE, ScanStatus.TIMEOUT -> uninspected == null && error == null
    ScanStatus.PARTIAL -> uninspected != null && uninspected > 0 && error == null
    ScanStatus.ERROR -> uninspected == null && error != null && scanError.matches(error)
}

private fun RotatorGateway.isValid(): Boolean = restApiId.matches(apiId) &&
    (proxyUrl == null || proxyUrl.startsWith("https://$apiId.execute-api.$region."))

private fun RotatorListing.isConsistent(requested: List<String>?): Boolean {
    val scanned = regions.map { it.region }
    return scanned.isNotEmpty() && scanned.distinct().size == scanned.size && (requested == null || scanned == requested) &&
        complete == regions.all { it.status == ScanStatus.COMPLETE } && regions.all { it.isValid() } &&
        gateways.all { it.region in scanned && it.isValid() } &&
        gateways.map { it.region to it.apiId }.distinct().size == gateways.size
}

private fun GatewayDeletion.isValid(): Boolean {
    val noMapping = mappings == null && mappingError == null
    return regionPattern.matches(region) && restApiId.matches(apiId) &&
        (mappings == null || mappingError == null) && (mappingError == null || errorCode.matches(mappingError)) && when (status) {
        DeletionStatus.DELETED, DeletionStatus.NOT_FOUND -> error == null
        DeletionStatus.REFUSED -> error in refusalReasons && noMapping
        DeletionStatus.FAILED -> error != null && errorCode.matches(error) && noMapping
        DeletionStatus.QUEUED, DeletionStatus.CHECKING, DeletionStatus.DELETING -> error == null && noMapping
    }
}

private fun DeletionResult.isConsistent(): Boolean {
    val finished = results.count { it.status.finished }
    return total == results.size && completed == finished && elapsedSeconds >= 0 && results.all { it.isValid() } &&
        results.map { it.region to it.apiId }.distinct().size == results.size &&
        (state == JobState.RUNNING || finished == total)
}

/** Carries the part of a provider reply that breaks the contract, such as results[3].contentType; never provider data. */
private class ContractBreach(val part: String) : RuntimeException(part, null, false, false)

private fun JsonElement.stringOrNull(): String? = (this as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content

/** A JSON integer written the plain way; `95.0`, `1e2`, `095` and `"95"` are not. */
private fun JsonElement.plainLongOrNull(): Long? =
    (this as? JsonPrimitive)?.takeUnless(JsonPrimitive::isString)?.longOrNull?.takeIf { it.toString() == content }

/**
 * One object of a provider reply, read field by field. Each read takes the rule its value must meet, null when absent, so
 * a field that breaks the contract is named by its path.
 */
private class ReplyFields(private val obj: JsonObject, private val at: String) {
    private val read = mutableSetOf<String>()

    private fun path(key: String) = if (at.isEmpty()) key else "$at.$key"
    fun breach(key: String): Nothing = throw ContractBreach(path(key))

    private fun <T> field(key: String, convert: (JsonElement) -> T?, rule: (T?) -> Boolean): T? {
        read += key
        val value = obj[key]?.let { convert(it) ?: breach(key) }
        return if (rule(value)) value else breach(key)
    }
    fun string(key: String, rule: (String?) -> Boolean) = field(key, JsonElement::stringOrNull, rule)
    fun long(key: String, rule: (Long?) -> Boolean) = field(key, JsonElement::plainLongOrNull, rule)
    fun strings(key: String, rule: (List<String>?) -> Boolean) = field(key, { array ->
        (array as? JsonArray)?.mapIndexed { i, e -> e.stringOrNull() ?: throw ContractBreach("${path(key)}[$i]") }
    }, rule)
    fun objects(key: String, rule: (List<ReplyFields>?) -> Boolean) = field(key, { array ->
        (array as? JsonArray)?.mapIndexed { i, e -> "${path(key)}[$i]".let { at -> ReplyFields(e as? JsonObject ?: throw ContractBreach(at), at) } }
    }, rule)

    /** Rejects a field no read asked for. Its name is provider data, so only the object holding it is named. */
    fun noOtherFields() {
        if (!read.containsAll(obj.keys)) throw ContractBreach(if (at.isEmpty()) "an unknown top-level field" else "an unknown field in $at")
    }
}

/** Checks one testGateways probe result against the contract and returns its gatewayUrl. */
private fun ReplyFields.checkProbe(): String {
    val url = string("gatewayUrl") { it != null }!!
    string("region") { it == null || regionPattern.matches(it) }
    string("apiId") { it == null || restApiId.matches(it) }
    val status = ProbeStatus.valueOf(string("status") { s -> ProbeStatus.entries.any { it.name == s } }!!)
    long("elapsedMs") { it != null && it >= 0 }
    // RESPONDED and AWS_ERROR carry the reply; NO_RESPONSE carries only the error.
    val replied = status != ProbeStatus.NO_RESPONSE
    long("httpStatus") { if (replied) it != null && it in 100..599 else it == null }
    long("bodyLength") { if (replied) it != null && it in 0..Int.MAX_VALUE else it == null }
    string("contentType") { if (replied) it == null || it.length <= 128 else it == null }
    string("bodyPreview") { if (replied) it == null || it.length <= PREVIEW_CHARS else it == null }
    string("awsError") { if (status == ProbeStatus.AWS_ERROR) it != null && errorCode.matches(it) else it == null }
    string("targetAwsError") { if (status == ProbeStatus.RESPONDED) it == null || errorCode.matches(it) else it == null }
    string("error") { if (replied) it == null else it != null && errorCode.matches(it) }
    noOtherFields()
    return url
}

/**
 * Names the first part of a testGateways reply outside the contract for this request, or returns null when there is none.
 * domain is null for a test by gatewayUrls, which must then come back in order; headerNames is empty when none were sent.
 */
private fun testReplyBreach(reply: JsonObject, domain: String?, method: String, path: String, headerNames: List<String>,
                            gatewayUrls: List<String>): String? = try {
    with(ReplyFields(reply, "")) {
        string("domain") { it == domain }
        string("method") { it == method }
        string("path") { it == path }
        strings("headerNames") { it == headerNames.ifEmpty { null } }
        val results = objects("results") {
            it != null && it.size in 1..MAX_TESTED_GATEWAYS && (gatewayUrls.isEmpty() || it.size == gatewayUrls.size)
        }!!
        val seen = mutableSetOf<String>()
        results.forEachIndexed { i, result ->
            val url = result.checkProbe()
            if (!seen.add(url) || (gatewayUrls.isNotEmpty() && url != gatewayUrls[i])) result.breach("gatewayUrl")
        }
        noOtherFields()
    }
    null
} catch (e: ContractBreach) {
    e.part
}

private fun checkedResponse(operation: String, result: Any?): String {
    val invalid = if (operation == "regions" || operation == "list") "AWS IP Rotator did not return a JSON object for $operation."
        else "AWS IP Rotator returned an invalid response for $operation."
    check(result is String) { invalid }
    try {
        val obj = Json.parseToJsonElement(result)
        check(obj is JsonObject) { invalid }
        when (operation) {
            "createGateways", "creationProgress" -> check(obj.matchesContract<CreationResult>()) { invalid }
            "rotatorGateways" -> check(obj.matchesContract<RotatorListing>()) { invalid }
            "deleteGateways", "deletionProgress" -> check(obj.matchesContract<DeletionResult>()) { invalid }
            "mappingStates" -> check(obj.matchesContract<MappingStates>()) { invalid }
            "setMappingState" -> check(obj.matchesContract<MappingStateResult>()) { invalid }
            // testGateways is checked field by field against the request, in test_aws_gateways.
        }
        return result
    } catch (_: IllegalArgumentException) {
        // Decoding exceptions can contain excerpts of the provider response.
        throw IllegalStateException(invalid)
    }
}

// Called after checkedResponse, so the response already matches T's contract.
private inline fun <reified T> checked(operation: String, response: String, accept: T.() -> Boolean): String {
    val parsed = Json.decodeFromString<T>(response)
    check(parsed.accept()) { "AWS IP Rotator returned an invalid response for $operation." }
    return response
}

internal fun Server.registerGatewayTools(mbeans: () -> MBeanServer = ManagementFactory::getPlatformMBeanServer) {
    // Resolve the bean on every call: extensions can be loaded or unloaded independently.
    fun invoke(operation: String, vararg args: Any): String {
        val signature = Array(args.size) { i ->
            when (args[i]) {
                is Boolean -> "boolean"
                is Int -> "int"
                else -> args[i].javaClass.name // String[] becomes "[Ljava.lang.String;", as JMX expects.
            }
        }
        val result = try {
            mbeans().invoke(administration, operation, args, signature)
        } catch (e: InstanceNotFoundException) {
            throw IllegalStateException(refusals(operation).missing, e)
        } catch (e: MBeanException) {
            throw IllegalStateException(refusal(operation, e.targetException?.message), e)
        } catch (e: RuntimeMBeanException) {
            throw IllegalStateException(refusal(operation, e.targetException?.message), e)
        } catch (e: JMException) {
            throw IllegalStateException(refusal(operation, null), e)
        } catch (e: RuntimeException) {
            throw IllegalStateException(refusal(operation, null), e)
        }
        return checkedResponse(operation, result)
    }

    mcpTool<ListAwsGatewayRegions>("List the AWS partition and its REST and V2 inventory regions for the connected AWS IP Rotator.") {
        invoke("regions")
    }
    mcpTool<ListAwsGateways>(
        "Read one AWS API Gateway inventory page for region and kind (REST by default, V2 for HTTP/WebSocket). " +
            "For a full inventory, use every region returned for each kind and pass each nextPosition back as position until exhausted. " +
            "Both position and targetUrl default to empty; targetUrl is for REST only. $TARGET_URL_NAMING A page covers up " +
            "to 500 APIs with targetUrl and 25 without. COMPLETE covers this page only; PARTIAL can include UNKNOWN matches; " +
            "ERROR means unreadable."
    ) {
        val apiKind = kind ?: GatewayKind.REST
        require(region.isNotBlank()) { "Supply one AWS region." }
        require(apiKind == GatewayKind.REST || targetUrl.isNullOrEmpty()) { "targetUrl is supported for REST only." }
        requireTarget(targetUrl, optional = true)
        invoke("list", region, apiKind.name, position.orEmpty(), targetUrl.orEmpty())
    }
    mcpTool<ListRotatorGateways>(
        "List every rotator gateway in the connected AWS account, whichever Burp project or machine created it: REST APIs " +
            "with the shape the Rotator UI lists (a /{proxy+} ANY HTTP_PROXY integration). Scans regions (default: the Rotator " +
            "UI's 16 regions) in full and returns within $MAX_PROGRESS_WAIT seconds. Each gateway has region, apiId, name, " +
            "createdDate, targetUrl (its backend) and proxyUrl (first stage; absent if undeployed). targetUrl is optional; use " +
            "it to check whether a target already has gateways. $TARGET_URL_NAMING complete=false means some region " +
            "status is PARTIAL (uninspected APIs), ERROR or TIMEOUT; list those regions again before relying on a gateway's absence. " +
            "Requires MCP administration in AWS Configuration."
    ) {
        val scan = regions
        require(scan == null || (scan.size in 1..32 && scan.all(regionPattern::matches) && scan.distinct().size == scan.size)) {
            "Supply 1–32 distinct region names, or omit regions for the Rotator UI regions."
        }
        requireTarget(targetUrl, optional = true)
        val response = invoke("rotatorGateways", scan.orEmpty().toTypedArray(), targetUrl.orEmpty())
        checked<RotatorListing>("rotatorGateways", response) { isConsistent(scan) }
    }
    mcpTool<DeleteAwsGateways>(
        "Delete rotator gateways in the connected AWS account by region and apiId (1–$MAX_DELETIONS, e.g. all or some of " +
            "list_rotator_gateways), with no Burp prompt, whichever Burp project or machine created them. Requires MCP " +
            "administration in AWS Configuration. Runs in Burp in the background and returns within $MAX_PROGRESS_WAIT seconds: " +
            "AWS allows about one deletion per region every 30 seconds, so a long batch returns state RUNNING and " +
            "get_aws_gateway_deletion_progress returns the rest. Do not call this again to wait: one deletion batch runs at a time. " +
            "Per gateway: DELETED, NOT_FOUND (already gone), REFUSED (error NotARotatorGateway for any other API; " +
            "MappingAccessDisabled if a domain mapping uses it and mapping access is off in Domain Mappings) or FAILED (AWS error code). " +
            "A deleted gateway is removed from domain mappings (mappings lists them; mappingError if that update failed)."
    ) {
        require(gateways.size in 1..MAX_DELETIONS) { "Supply 1–$MAX_DELETIONS gateways." }
        require(gateways.all { regionPattern.matches(it.region) && restApiId.matches(it.apiId) }) {
            "Supply each gateway as a region and a REST API ID (1–32 lowercase letters or digits)."
        }
        require(gateways.distinct().size == gateways.size) { "Supply each gateway once." }
        val response = invoke("deleteGateways", gateways.map { it.region }.toTypedArray(), gateways.map { it.apiId }.toTypedArray())
        checked<DeletionResult>("deleteGateways", response) {
            isConsistent() && results.map { GatewayRef(it.region, it.apiId) } == gateways
        }
    }
    mcpTool<GetAwsGatewayDeletionProgress>(
        "Report the latest delete_aws_gateways batch in this Burp session: state RUNNING or COMPLETE, completed/total, " +
            "elapsedSeconds and each gateway's status (QUEUED, CHECKING, DELETING or a final status), in the same shape as " +
            "delete_aws_gateways. Waits up to waitSeconds (0–$MAX_PROGRESS_WAIT, default $DEFAULT_PROGRESS_WAIT) for the batch " +
            "to finish. Call again while state is RUNNING."
    ) {
        val wait = requireNotNull(waitSeconds) { WAIT_RANGE }
        require(wait in 0..MAX_PROGRESS_WAIT) { WAIT_RANGE }
        checked<DeletionResult>("deletionProgress", invoke("deletionProgress", wait)) { isConsistent() }
    }

    mcpTool<CreateAwsGateways>(
        "Create rotator gateways (AWS API Gateway REST APIs) for one HTTP(S) base targetUrl in the connected AWS account, " +
            "one per region, with no Burp prompt. A gateway serves a whole host, so a path in targetUrl is dropped: the " +
            "gateways are for scheme://host[:port], and the reply then has a note saying so. " +
            "regions: 1–16 distinct names from the Rotator UI; stageName defaults to v1. " +
            "Returns within $MAX_PROGRESS_WAIT seconds. state COMPLETE means every region finished; state RUNNING means creation " +
            "continues in Burp: completed/total and each region's status (QUEUED, CHECKING, CREATING) show progress, and " +
            "get_aws_gateway_creation_progress returns the rest. Do not call this again to wait: only one creation runs at a time. " +
            "Each region is checked first: one that already has a gateway for that host is returned as EXISTS with their apiIds, " +
            "and nothing is created there. $TARGET_URL_NAMING UNVERIFIED means the check was incomplete and nothing was " +
            "created there. FAILED can carry an apiId whose stage did not deploy; " +
            "delete it with delete_aws_gateways. addToDomainMapping=true (default false) adds to the target host's domain " +
            "mapping, once every region has finished (a new mapping starts enabled): every gateway the run created (but see below), and for an " +
            "EXISTS region its oldest gateway with a deployed stage, or none if no stage is deployed or the stages can't be " +
            "read. FAILED and UNVERIFIED regions add none. A region the mapping already holds a gateway from gains nothing, " +
            "whether the run created a gateway there or found one; the rotator does not check that the mapped gateway still exists in AWS. A " +
            "gateway already in the mapping is not added twice, so mapping.added counts only new ones. Needs mapping access " +
            "in the Domain Mappings tab. Never changes the master switch. Requires MCP administration in AWS Configuration."
    ) {
        requireTarget(targetUrl)
        require(stageName != null && stagePattern.matches(stageName)) { "Supply a stageName of 1–128 letters, digits, underscores or hyphens." }
        require(regions.size in 1..16 && regions.all(regionPattern::matches) && regions.distinct().size == regions.size) {
            "Supply 1–16 distinct region names from the Rotator UI."
        }
        val addToMapping = requireNotNull(addToDomainMapping) { "Supply addToDomainMapping as true or false." }
        val request = this
        val response = invoke("createGateways", targetUrl, stageName, regions.toTypedArray(), addToMapping)
        checked<CreationResult>("createGateways", response) {
            isConsistent() && targetUrl == request.targetUrl && stageName == request.stageName && results.map { it.region } == request.regions
        }
    }
    mcpTool<GetAwsGatewayCreationProgress>(
        "Report the latest create_aws_gateways run in this Burp session: state RUNNING or COMPLETE, completed/total, " +
            "elapsedSeconds and each region's status, in the same shape as create_aws_gateways. Waits up to waitSeconds " +
            "(0–$MAX_PROGRESS_WAIT, default $DEFAULT_PROGRESS_WAIT) for the run to finish, then returns the current progress. " +
            "Call again while state is RUNNING. A COMPLETE result stays available until the next creation starts."
    ) {
        val wait = requireNotNull(waitSeconds) { WAIT_RANGE }
        require(wait in 0..MAX_PROGRESS_WAIT) { WAIT_RANGE }
        checked<CreationResult>("creationProgress", invoke("creationProgress", wait)) { isConsistent() }
    }

    mcpTool<ListDomainMappings>(
        "List local Rotator domain mappings: masterEnabled and each domain's configured enabled state, effective state and gatewayCount. " +
            "Requires mapping access in the Domain Mappings tab. Does not contact AWS."
    ) {
        invoke("mappingStates")
    }
    mcpTool<SetDomainMappingState>(
        "Pause (enabled=false) or resume (enabled=true) one exact domain from list_domain_mappings, with no Burp prompt. " +
            "Requires mapping access in the Domain Mappings tab. Returns domain, the configured enabled value, effective " +
            "(also needs the master switch on and at least one gateway) and status APPLIED or UNCHANGED. Never toggles the master switch."
    ) {
        require(domain.isNotBlank()) { "Supply one exact domain from the mapping list." }
        invoke("setMappingState", domain, enabled)
    }

    mcpTool<TestAwsGateways>(
        "Send one test request through each chosen gateway, all at once, to see which gateways work region by region. " +
            "Choose either domain (every gateway of that domain mapping; needs mapping access in the Domain Mappings tab) or " +
            "gatewayUrls (1–$MAX_TESTED_GATEWAYS proxy URLs such as list_rotator_gateways proxyUrl; needs MCP administration " +
            "in AWS Configuration). path (default /) is appended to the gateway's stage path, as the Rotator does for real " +
            "traffic, so the target sees the same path; method is GET (default) or HEAD; headers (optional, up to " +
            "$MAX_TEST_HEADERS \"Name: value\" lines, e.g. \"Cookie: a=b\") go on every request, and only their names are " +
            "echoed back; timeoutSeconds 1–$MAX_TEST_TIMEOUT (default $DEFAULT_TEST_TIMEOUT). Per gateway: RESPONDED (the " +
            "request went through and the target answered; httpStatus is the target's; targetAwsError is set when the " +
            "target is itself served by API Gateway and answered with one of its errors), AWS_ERROR (our gateway answered " +
            "itself; awsError is its error type, e.g. ForbiddenException or MissingAuthenticationTokenException for a " +
            "deleted gateway or wrong stage), or NO_RESPONSE (error Timeout, NoResponse or SendFailed), with elapsedMs and " +
            "the first $PREVIEW_CHARS characters of the body. Requests appear in Burp's Logger. The test ignores the master " +
            "switch and mapping state and never changes routing."
    ) {
        val byDomain = !domain.isNullOrEmpty()
        val urls = gatewayUrls.orEmpty()
        require(byDomain != urls.isNotEmpty() && urls.size <= MAX_TESTED_GATEWAYS) { TEST_SELECTION }
        require(urls.all(gatewayUrlPattern::matches) && urls.distinct().size == urls.size) { TEST_URLS }
        val verb = requireNotNull(method?.takeIf { it == "GET" || it == "HEAD" }) { TEST_METHOD }
        require(path != null && requestPath.matches(path)) { TEST_PATH }
        val timeout = requireNotNull(timeoutSeconds) { TEST_TIMEOUT }
        require(timeout in 1..MAX_TEST_TIMEOUT) { TEST_TIMEOUT }
        val lines = headers.orEmpty()
        val names = requireNotNull(headerNames(lines)) { TEST_HEADERS }
        val response = invoke("testGateways", domain.orEmpty(), urls.toTypedArray(), verb, path, lines.toTypedArray(), timeout)
        val breach = testReplyBreach(Json.parseToJsonElement(response).jsonObject, domain?.takeIf { byDomain }, verb, path, names, urls)
        check(breach == null) {
            "AWS IP Rotator returned an invalid response for testGateways: $breach is outside the contract. " +
                "Check that the AWS IP Rotator and MCP server builds loaded in Burp match."
        }
        response
    }
}
