package burp.mcp.tools

import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonTransformingSerializer
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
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

@Serializable
private data class CreationResult(
    val targetUrl: String,
    val stageName: String,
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

@Serializable
private enum class ProbeStatus { RESPONDED, AWS_ERROR, NO_RESPONSE }

@Serializable
private data class GatewayProbe(
    val gatewayUrl: String,
    val region: String? = null,
    val apiId: String? = null,
    val status: ProbeStatus,
    val httpStatus: Int? = null,
    val elapsedMs: Long,
    val awsError: String? = null,
    val targetAwsError: String? = null,
    val contentType: String? = null,
    val bodyLength: Int? = null,
    val bodyPreview: String? = null,
    val error: String? = null
)

@Serializable
private data class GatewayTestResult(
    val domain: String? = null,
    val method: String,
    val path: String,
    val headerNames: List<String>? = null,
    val results: List<GatewayProbe>
)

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

private fun isHttpBaseUrl(value: String): Boolean = try {
    val uri = URI(value)
    (uri.scheme.equals("http", true) || uri.scheme.equals("https", true)) && uri.host != null &&
        uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null
} catch (_: URISyntaxException) {
    false
}

private const val OPT_IN = "Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab."
private const val MAPPING_ACCESS = "Enable mapping access in the rotator Domain Mappings tab."
private const val WAIT_RANGE = "Supply waitSeconds from 0 to $MAX_PROGRESS_WAIT."
private const val TARGET_URL = "Supply one literal HTTP(S) base URL without credentials, query or fragment."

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
    setOf(OPT_IN, TARGET_URL, "Supply distinct REST API regions of the connected AWS partition."),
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
        TARGET_URL,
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

private fun GatewayProbe.isValid(): Boolean {
    val noReply = httpStatus == null && awsError == null && targetAwsError == null && contentType == null &&
        bodyLength == null && bodyPreview == null
    return elapsedMs >= 0 && (region == null || regionPattern.matches(region)) && (apiId == null || restApiId.matches(apiId)) &&
        (contentType == null || contentType.length <= 128) && (bodyPreview == null || bodyPreview.length <= PREVIEW_CHARS) &&
        (bodyLength == null || bodyLength >= 0) && when (status) {
        ProbeStatus.RESPONDED -> httpStatus != null && httpStatus in 100..599 && bodyLength != null && awsError == null &&
            (targetAwsError == null || errorCode.matches(targetAwsError)) && error == null
        ProbeStatus.AWS_ERROR -> httpStatus != null && httpStatus in 100..599 && bodyLength != null &&
            awsError != null && errorCode.matches(awsError) && targetAwsError == null && error == null
        ProbeStatus.NO_RESPONSE -> noReply && error != null && errorCode.matches(error)
    }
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
            "testGateways" -> check(obj.matchesContract<GatewayTestResult>()) { invalid }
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
            "Both position and targetUrl default to empty. targetUrl filters only REST rotator-style integrations. " +
            "COMPLETE covers this page only; PARTIAL can include UNKNOWN matches; ERROR means unreadable."
    ) {
        val apiKind = kind ?: GatewayKind.REST
        require(region.isNotBlank()) { "Supply one AWS region." }
        require(apiKind == GatewayKind.REST || targetUrl.isNullOrEmpty()) { "targetUrl is supported for REST only." }
        invoke("list", region, apiKind.name, position.orEmpty(), targetUrl.orEmpty())
    }
    mcpTool<ListRotatorGateways>(
        "List every rotator gateway in the connected AWS account, whichever Burp project or machine created it: REST APIs " +
            "with the shape the Rotator UI lists (a /{proxy+} ANY HTTP_PROXY integration). Scans regions (default: the Rotator " +
            "UI's 16 regions) in full and returns within $MAX_PROGRESS_WAIT seconds. Each gateway has region, apiId, name, " +
            "createdDate, targetUrl (its backend) and proxyUrl (first stage; absent if undeployed). targetUrl, if given, keeps only " +
            "gateways for that backend: use it to check whether a target already has gateways. complete=false means some region " +
            "status is PARTIAL (uninspected APIs), ERROR or TIMEOUT; list those regions again before relying on a gateway's absence. " +
            "Requires MCP administration in AWS Configuration."
    ) {
        val scan = regions
        require(scan == null || (scan.size in 1..32 && scan.all(regionPattern::matches) && scan.distinct().size == scan.size)) {
            "Supply 1–32 distinct region names, or omit regions for the Rotator UI regions."
        }
        require(targetUrl.isNullOrEmpty() || isHttpBaseUrl(targetUrl)) { "Supply one HTTP(S) base targetUrl without credentials, query or fragment." }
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
            "one per region, with no Burp prompt. regions: 1–16 distinct names from the Rotator UI; stageName defaults to v1. " +
            "Returns within $MAX_PROGRESS_WAIT seconds. state COMPLETE means every region finished; state RUNNING means creation " +
            "continues in Burp: completed/total and each region's status (QUEUED, CHECKING, CREATING) show progress, and " +
            "get_aws_gateway_creation_progress returns the rest. Do not call this again to wait: only one creation runs at a time. " +
            "Each region is checked first: an existing matching rotator gateway is returned as EXISTS with its apiIds instead of " +
            "creating a duplicate; UNVERIFIED means the check was incomplete and nothing was created there. FAILED can carry an " +
            "apiId whose stage did not deploy; delete it with delete_aws_gateways. addToDomainMapping=true (default false) " +
            "adds the CREATED gateways to the target host's domain mapping when every region has finished (a new mapping starts " +
            "enabled) and needs mapping access in the Domain Mappings tab. Never changes the master switch. Requires MCP " +
            "administration in AWS Configuration."
    ) {
        require(isHttpBaseUrl(targetUrl)) { "Supply one HTTP(S) base targetUrl without credentials, query or fragment." }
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
        val request = this
        val response = invoke("testGateways", domain.orEmpty(), urls.toTypedArray(), verb, path, lines.toTypedArray(), timeout)
        checked<GatewayTestResult>("testGateways", response) {
            results.isNotEmpty() && results.size <= MAX_TESTED_GATEWAYS && results.all { it.isValid() } &&
                results.map { it.gatewayUrl }.distinct().size == results.size &&
                (headerNames ?: emptyList()) == names && headerNames?.isEmpty() != true &&
                method == verb && path == request.path && domain == request.domain?.takeIf { byDomain } &&
                (byDomain || results.map { it.gatewayUrl } == urls)
        }
    }
}
