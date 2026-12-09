package burp.mcp.tools

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.CallToolRequest
import io.modelcontextprotocol.kotlin.sdk.types.CallToolRequestParams
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.jupiter.api.DynamicTest.dynamicTest
import org.junit.jupiter.api.TestFactory
import javax.management.MBeanServerFactory
import javax.management.ObjectName
import javax.management.StandardMBean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class GatewayToolsTest {
    interface OldMBean {
        fun regions(): String
    }
    interface FakeMBean : OldMBean {
        fun createGateways(targetUrl: String, stageName: String, regions: Array<String>, addToDomainMapping: Boolean): String
        fun creationProgress(waitSeconds: Int): String
        fun list(region: String, kind: String, position: String, targetUrl: String): String
        fun rotatorGateways(regions: Array<String>, targetUrl: String): String
        fun deleteGateways(regions: Array<String>, apiIds: Array<String>): String
        fun deletionProgress(waitSeconds: Int): String
        fun mappingStates(): String
        fun setMappingState(domain: String, enabled: Boolean): String
        fun testGateways(domain: String, gatewayUrls: Array<String>, method: String, path: String, headers: Array<String>, timeoutSeconds: Int): String
    }

    private val calls = mutableListOf<List<String>>()
    private var listResult = """{"region":"r1","kind":"REST","items":[],"status":"COMPLETE","nextPosition":"opaque+/="}"""
    private val regionsResult = """{"partition":"aws","regions":{"REST":["r1"],"V2":["r2"]}}"""
    private val gateway = """{"region":"us-east-1","apiId":"abc123","name":"AWS IP Rotator","createdDate":"2026-12-01T10:00:00Z",""" +
        """"targetUrl":"https://Example.invalid/base","proxyUrl":"https://abc123.execute-api.us-east-1.amazonaws.com/v1/"}"""
    private var listing = """{"complete":true,"regions":[{"region":"us-east-1","status":"COMPLETE"},{"region":"eu-west-1","status":"COMPLETE"}],"gateways":[$gateway]}"""
    private val deleteArgs = """{"gateways":[{"region":"us-east-1","apiId":"abc123"},{"region":"eu-west-1","apiId":"def456"},{"region":"us-east-1","apiId":"ghi789"}]}"""
    private val deleted = """{"region":"us-east-1","apiId":"abc123","status":"DELETED","mappings":[{"domain":"Example.invalid","removed":1,"gatewayCount":0,"effective":false}]}"""
    private val refused = """{"region":"eu-west-1","apiId":"def456","status":"REFUSED","error":"NotARotatorGateway"}"""
    private val notFound = """{"region":"us-east-1","apiId":"ghi789","status":"NOT_FOUND"}"""
    private var deleteResult = """{"state":"COMPLETE","completed":3,"total":3,"elapsedSeconds":31,"results":[$deleted,$refused,$notFound]}"""
    private var deletionProgress = deleteResult
    private var snapshot = """{"masterEnabled":false,"mappings":[{"domain":"Example.invalid","enabled":true,"effective":false,"gatewayCount":2}]}"""
    private var mappingResult = """{"domain":"Example.invalid","enabled":false,"effective":false,"status":"APPLIED"}"""
    private val creationArgs = """{"targetUrl":"https://example.invalid/base","regions":["us-east-1","eu-west-1"]}"""
    private val created = """{"region":"us-east-1","status":"CREATED","apiId":"abc123","proxyUrl":"https://abc123.execute-api.us-east-1.amazonaws.com/v1/"}"""
    private val exists = """{"region":"eu-west-1","status":"EXISTS","apiIds":["def456"]}"""
    private val head = """"targetUrl":"https://example.invalid/base","stageName":"v1""""
    private var creationResult = """{$head,"state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":14,"results":[$created,$exists]}"""
    private var progressResult = creationResult
    private var creationFailure: Exception? = null
    private var mappingFailure: Exception? = null
    private var deleteFailure: Exception? = null
    private var listingFailure: Exception? = null
    private val east = "https://abc123.execute-api.us-east-1.amazonaws.com/v1"
    private val west = "https://def456.execute-api.eu-west-1.amazonaws.com/v1/"
    private val responded = """{"gatewayUrl":"$east","region":"us-east-1","apiId":"abc123","status":"RESPONDED","httpStatus":404,""" +
        """"elapsedMs":180,"contentType":"text/html","bodyLength":1200,"bodyPreview":"<html>Not found"}"""
    private val awsError = """{"gatewayUrl":"$west","region":"eu-west-1","apiId":"def456","status":"AWS_ERROR","httpStatus":403,""" +
        """"elapsedMs":95,"awsError":"ForbiddenException","contentType":"application/json","bodyLength":23,"bodyPreview":"Forbidden"}"""
    private val silent = """{"gatewayUrl":"$west","region":"eu-west-1","apiId":"def456","status":"NO_RESPONSE","elapsedMs":10000,"error":"Timeout"}"""
    private var testResult = """{"method":"GET","path":"/","results":[$responded,$awsError]}"""
    private var testFailure: Exception? = null
    private val bean = object : FakeMBean {
        override fun regions(): String {
            calls.add(listOf("regions"))
            return regionsResult
        }
        override fun list(region: String, kind: String, position: String, targetUrl: String): String {
            calls.add(listOf("list", region, kind, position, targetUrl))
            check(region != "disconnected") { "Not connected" }
            return listResult
        }
        override fun rotatorGateways(regions: Array<String>, targetUrl: String): String {
            calls.add(listOf("rotatorGateways") + regions + targetUrl)
            listingFailure?.let { throw it }
            return listing
        }
        override fun deleteGateways(regions: Array<String>, apiIds: Array<String>): String {
            calls.add(listOf("deleteGateways") + regions + apiIds)
            deleteFailure?.let { throw it }
            return deleteResult
        }
        override fun deletionProgress(waitSeconds: Int): String {
            calls.add(listOf("deletionProgress", waitSeconds.toString()))
            deleteFailure?.let { throw it }
            return deletionProgress
        }
        override fun createGateways(targetUrl: String, stageName: String, regions: Array<String>, addToDomainMapping: Boolean): String {
            calls.add(listOf("createGateways", targetUrl, stageName) + regions + addToDomainMapping.toString())
            creationFailure?.let { throw it }
            return creationResult
        }
        override fun creationProgress(waitSeconds: Int): String {
            calls.add(listOf("creationProgress", waitSeconds.toString()))
            creationFailure?.let { throw it }
            return progressResult
        }
        override fun mappingStates(): String {
            calls.add(listOf("mappingStates"))
            mappingFailure?.let { throw it }
            return snapshot
        }
        override fun setMappingState(domain: String, enabled: Boolean): String {
            calls.add(listOf("setMappingState", domain, enabled.toString()))
            mappingFailure?.let { throw it }
            return mappingResult
        }
        override fun testGateways(domain: String, gatewayUrls: Array<String>, method: String, path: String, headers: Array<String>, timeoutSeconds: Int): String {
            calls.add(listOf("testGateways", domain) + gatewayUrls + listOf(method, path) + headers + listOf(timeoutSeconds.toString()))
            testFailure?.let { throw it }
            return testResult
        }
    }
    private val name = ObjectName("burp.rotator:type=GatewayAdministration,version=1")
    private val beans = MBeanServerFactory.newMBeanServer()
    private val server = Server(Implementation("gateway-adapter-test", "1"), ServerOptions(ServerCapabilities(tools = ServerCapabilities.Tools())))

    init {
        server.registerGatewayTools { beans }
        beans.registerMBean(StandardMBean(bean, FakeMBean::class.java), name)
    }

    private fun call(tool: String, args: String = "{}") = runBlocking {
        server.tools.getValue(tool).handler(CallToolRequest(CallToolRequestParams(tool, Json.parseToJsonElement(args).jsonObject)))
    }

    private fun CallToolResult.successText(): String {
        assertTrue(isError != true, "MCP error: $content")
        return (content.single() as TextContent).text
    }

    private fun invalidTestReply(fault: String) = "Error: AWS IP Rotator returned an invalid response for testGateways: " +
        "$fault is outside the contract. Check that the AWS IP Rotator and MCP server builds loaded in Burp match."

    private fun CallToolResult.errorText(): String {
        assertTrue(isError == true, "Expected an MCP error: $content")
        return (content.single() as TextContent).text
    }

    @Test fun `only requested tools and required arguments are advertised`() {
        assertEquals(setOf("list_aws_gateway_regions", "list_aws_gateways", "list_rotator_gateways", "delete_aws_gateways",
            "get_aws_gateway_deletion_progress", "list_domain_mappings", "set_domain_mapping_state", "create_aws_gateways",
            "get_aws_gateway_creation_progress", "test_aws_gateways"), server.tools.keys)
        val test = server.tools.getValue("test_aws_gateways").tool.inputSchema
        assertTrue(test.required.isNullOrEmpty())
        assertEquals(Json.parseToJsonElement("""{"domain":{"type":"string"},"gatewayUrls":{"type":"array","items":{"type":"string"}},""" +
            """"path":{"type":"string"},"method":{"type":"string"},"headers":{"type":"array","items":{"type":"string"}},""" +
            """"timeoutSeconds":{"type":"integer"}}""").jsonObject, test.properties)
        val creation = server.tools.getValue("create_aws_gateways").tool.inputSchema
        assertEquals(setOf("targetUrl", "regions"), creation.required?.toSet())
        assertEquals(Json.parseToJsonElement("""{"targetUrl":{"type":"string"},"stageName":{"type":"string"},"regions":{"type":"array","items":{"type":"string"}},"addToDomainMapping":{"type":"boolean"}}""").jsonObject, creation.properties)
        val progress = server.tools.getValue("get_aws_gateway_creation_progress").tool.inputSchema
        assertTrue(progress.required.isNullOrEmpty())
        assertEquals(Json.parseToJsonElement("""{"waitSeconds":{"type":"integer"}}""").jsonObject, progress.properties)
        assertTrue(server.tools.getValue("list_domain_mappings").tool.inputSchema.properties.isNullOrEmpty())
        val mapping = server.tools.getValue("set_domain_mapping_state").tool.inputSchema
        assertEquals(setOf("domain", "enabled"), mapping.required?.toSet())
        assertEquals(Json.parseToJsonElement("""{"domain":{"type":"string"},"enabled":{"type":"boolean"}}""").jsonObject, mapping.properties)
        assertTrue(server.tools.getValue("list_aws_gateway_regions").tool.inputSchema.properties.isNullOrEmpty())
        val list = server.tools.getValue("list_aws_gateways").tool.inputSchema
        assertEquals(setOf("region", "kind", "position", "targetUrl"), list.properties?.keys)
        assertEquals(listOf("region"), list.required)
        val rotators = server.tools.getValue("list_rotator_gateways").tool.inputSchema
        assertTrue(rotators.required.isNullOrEmpty())
        assertEquals(Json.parseToJsonElement("""{"regions":{"type":"array","items":{"type":"string"}},"targetUrl":{"type":"string"}}""").jsonObject, rotators.properties)
        val deletion = server.tools.getValue("delete_aws_gateways").tool.inputSchema
        assertEquals(listOf("gateways"), deletion.required)
        assertEquals(setOf("gateways"), deletion.properties?.keys)
        val deletionProgress = server.tools.getValue("get_aws_gateway_deletion_progress").tool.inputSchema
        assertTrue(deletionProgress.required.isNullOrEmpty())
        assertEquals(Json.parseToJsonElement("""{"waitSeconds":{"type":"integer"}}""").jsonObject, deletionProgress.properties)
    }

    @Test fun `regions and a default page are each one JMX operation`() {
        assertEquals(regionsResult, call("list_aws_gateway_regions").successText())
        assertEquals(listResult, call("list_aws_gateways", """{"region":"r1"}""").successText())
        assertEquals(listOf(listOf("regions"), listOf("list", "r1", "REST", "", "")), calls)
    }

    @Test fun `cursor kind and REST filter reach JMX unchanged`() {
        listResult = """{"region":"r1","kind":"REST","status":"PARTIAL","items":[{"targetMatch":"UNKNOWN"}],"nextPosition":null}"""
        assertEquals(listResult, call("list_aws_gateways", """{"region":"r1","position":"opaque+/=","targetUrl":"https://example.invalid/a"}""").successText())
        listResult = """{"region":"r2","kind":"V2","status":"ERROR","items":[],"nextPosition":null,"error":"unreadable"}"""
        assertEquals(listResult, call("list_aws_gateways", """{"region":"r2","kind":"V2"}""").successText())
        assertEquals(listOf(listOf("list", "r1", "REST", "opaque+/=", "https://example.invalid/a"), listOf("list", "r2", "V2", "", "")), calls)
    }

    @Test fun `listing defaults to the rotator regions and forwards an explicit scan unchanged`() {
        assertEquals(listing, call("list_rotator_gateways").successText())
        listing = """{"complete":false,"regions":[{"region":"eu-west-1","status":"PARTIAL","uninspected":2},""" +
            """{"region":"us-east-1","status":"ERROR","error":"ACCESS_DENIED"},{"region":"ap-south-1","status":"TIMEOUT"}],"gateways":[]}"""
        assertEquals(listing, call("list_rotator_gateways",
            """{"regions":["eu-west-1","us-east-1","ap-south-1"],"targetUrl":"https://example.invalid/base"}""").successText())
        assertEquals(listOf(listOf("rotatorGateways", ""),
            listOf("rotatorGateways", "eu-west-1", "us-east-1", "ap-south-1", "https://example.invalid/base")), calls)
    }

    @Test fun `malformed or mismatched listings are rejected`() {
        val east = """{"region":"us-east-1","status":"COMPLETE"}"""
        for (bad in listOf("not JSON", "[]", """{"complete":true,"regions":[],"gateways":[]}""",
            """{"complete":true,"regions":[$east],"gateways":[$gateway],"detail":"private"}""",
            """{"complete":true,"regions":[{"region":"us-east-1","status":"PARTIAL","uninspected":1}],"gateways":[]}""",
            """{"complete":false,"regions":[{"region":"us-east-1","status":"PARTIAL"}],"gateways":[]}""",
            """{"complete":false,"regions":[{"region":"us-east-1","status":"ERROR","error":"private: detail"}],"gateways":[]}""",
            """{"complete":true,"regions":[$east,$east],"gateways":[]}""",
            """{"complete":true,"regions":[{"region":"eu-west-1","status":"COMPLETE"}],"gateways":[$gateway]}""",
            """{"complete":true,"regions":[$east],"gateways":[$gateway,$gateway]}""",
            """{"complete":true,"regions":[$east],"gateways":[{"region":"us-east-1","apiId":"ABC","targetUrl":"https://t.invalid"}]}""",
            """{"complete":true,"regions":[$east],"gateways":[{"region":"us-east-1","apiId":"abc","targetUrl":"https://t.invalid","proxyUrl":"https://evil.invalid/"}]}""")) {
            listing = bad
            assertEquals("Error: AWS IP Rotator returned an invalid response for rotatorGateways.", call("list_rotator_gateways").errorText(), bad)
        }
        listing = """{"complete":true,"regions":[$east],"gateways":[]}"""
        assertEquals("Error: AWS IP Rotator returned an invalid response for rotatorGateways.",
            call("list_rotator_gateways", """{"regions":["eu-west-1"]}""").errorText())
    }

    @Test fun `invalid listing requests never reach JMX and refusals stay generic`() {
        for (args in listOf("""{"regions":[]}""", """{"regions":["us-east-1","us-east-1"]}""", """{"regions":["US-EAST-1"]}""",
            """{"regions":"us-east-1"}""", """{"targetUrl":"ftp://example.invalid"}""", """{"targetUrl":"https://user@example.invalid"}""",
            """{"regions":["us-east-1"],"all":true}""")) {
            assertTrue(call("list_rotator_gateways", args).isError == true, args)
        }
        assertTrue(calls.isEmpty())
        for (refusal in listOf("Supply distinct REST API regions of the connected AWS partition.",
            "Supply one literal HTTP(S) base URL without credentials, query or fragment.",
            "Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.")) {
            listingFailure = IllegalArgumentException(refusal)
            assertEquals("Error: $refusal", call("list_rotator_gateways").errorText())
        }
        listingFailure = IllegalStateException("AccessDenied for arn:aws:iam::123456789012:user/private")
        val generic = call("list_rotator_gateways").errorText()
        assertTrue(generic.contains("could not list rotator gateways") && !generic.contains("private"), generic)
    }

    @Test fun `deletion sends the whole batch in one JMX call and reports each gateway`() {
        assertEquals(deleteResult, call("delete_aws_gateways", deleteArgs).successText())
        val failed = """{"region":"us-east-1","apiId":"abc123","status":"FAILED","error":"TooManyRequestsException"}"""
        val mappedOff = """{"region":"us-east-1","apiId":"ghi789","status":"REFUSED","error":"MappingAccessDisabled"}"""
        val unmapped = """{"region":"eu-west-1","apiId":"def456","status":"DELETED","mappingError":"MappingUpdateFailed"}"""
        deleteResult = """{"state":"COMPLETE","completed":3,"total":3,"elapsedSeconds":2,"results":[$failed,$unmapped,$mappedOff]}"""
        assertEquals(deleteResult, call("delete_aws_gateways", deleteArgs).successText())
        val batch = listOf("deleteGateways", "us-east-1", "eu-west-1", "us-east-1", "abc123", "def456", "ghi789")
        assertEquals(listOf(batch, batch), calls)
    }

    @Test fun `a long deletion returns progress and the progress tool follows it`() {
        val deleting = """{"region":"us-east-1","apiId":"ghi789","status":"QUEUED"}"""
        deleteResult = """{"state":"RUNNING","completed":2,"total":3,"elapsedSeconds":25,"results":[$deleted,$refused,$deleting]}"""
        assertEquals(deleteResult, call("delete_aws_gateways", deleteArgs).successText())
        deletionProgress = """{"state":"RUNNING","completed":2,"total":3,"elapsedSeconds":45,"results":[$deleted,$refused,""" +
            """{"region":"us-east-1","apiId":"ghi789","status":"DELETING"}]}"""
        assertEquals(deletionProgress, call("get_aws_gateway_deletion_progress").successText())
        deletionProgress = """{"state":"COMPLETE","completed":3,"total":3,"elapsedSeconds":62,"results":[$deleted,$refused,$notFound]}"""
        assertEquals(deletionProgress, call("get_aws_gateway_deletion_progress", """{"waitSeconds":0}""").successText())
        assertEquals(listOf(listOf("deleteGateways", "us-east-1", "eu-west-1", "us-east-1", "abc123", "def456", "ghi789"),
            listOf("deletionProgress", "20"), listOf("deletionProgress", "0")), calls)
        for (args in listOf("""{"waitSeconds":-1}""", """{"waitSeconds":26}""", """{"waitSeconds":null}""")) {
            assertTrue(call("get_aws_gateway_deletion_progress", args).isError == true, args)
        }
        assertEquals(3, calls.size)
    }

    @Test fun `malformed or mismatched deletion results are rejected`() {
        fun error() = call("delete_aws_gateways", deleteArgs).errorText()
        val done = """"state":"COMPLETE","completed":3,"total":3,"elapsedSeconds":1"""
        for (bad in listOf("not JSON", """{"status":"DELETED","region":"us-east-1","apiId":"abc123"}""",
            "{$done,\"results\":[$deleted,$refused,$notFound],\"detail\":\"private\"}",
            "{$done,\"results\":[$refused,$deleted,$notFound]}",
            """{"state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":1,"results":[$deleted,$refused]}""",
            """{"state":"COMPLETE","completed":2,"total":3,"elapsedSeconds":1,"results":[$deleted,$refused,{"region":"us-east-1","apiId":"ghi789","status":"DELETING"}]}""",
            """{"state":"RUNNING","completed":2,"total":3,"elapsedSeconds":1,"results":[$deleted,$refused,$notFound]}""",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"REFUSED\",\"error\":\"Other\"},$notFound]}",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"FAILED\",\"error\":\"private: detail\"},$notFound]}",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"FAILED\"},$notFound]}",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"FAILED\",\"error\":\"X\",\"mappingError\":\"MappingUpdateFailed\"},$notFound]}",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"DELETED\",\"error\":\"X\"},$notFound]}",
            "{$done,\"results\":[$deleted,{\"region\":\"eu-west-1\",\"apiId\":\"def456\",\"status\":\"GONE\"},$notFound]}")) {
            deleteResult = bad
            assertEquals("Error: AWS IP Rotator returned an invalid response for deleteGateways.", error(), bad)
        }
    }

    @Test fun `invalid deletion requests never reach JMX`() {
        val one = """{"region":"us-east-1","apiId":"abc123"}"""
        val tooMany = (0..500).joinToString(prefix = "[", postfix = "]") { """{"region":"us-east-1","apiId":"id$it"}""" }
        for (args in listOf("{}", """{"gateways":[]}""", """{"gateways":$tooMany}""", """{"gateways":[$one,$one]}""",
            """{"gateways":[{"region":"us-east-1","apiId":"*"}]}""", """{"gateways":[{"region":"us-east-1","apiId":"Abc"}]}""",
            """{"gateways":[{"region":"us-east-1","apiId":"a,b"}]}""", """{"gateways":[{"region":"US-EAST-1","apiId":"abc"}]}""",
            """{"gateways":[{"region":"us-east-1"}]}""", """{"gateways":[{"region":"us-east-1","apiId":"abc","force":true}]}""",
            """{"gateways":[$one],"confirm":true}""", """{"gateways":"all"}""")) {
            assertTrue(call("delete_aws_gateways", args).isError == true, args.take(120))
        }
        assertTrue(calls.isEmpty())
    }

    @Test fun `only recognized deletion refusals reach the caller`() {
        fun deletionError(failure: Exception, tool: String = "delete_aws_gateways", args: String = deleteArgs): String {
            deleteFailure = failure
            return call(tool, args).errorText()
        }
        for (message in listOf("Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.",
            "Supply 1 to 500 distinct gateways, each a REST API region of the connected AWS partition and an API ID.")) {
            assertEquals("Error: $message", deletionError(IllegalArgumentException(message)))
        }
        assertEquals("Error: Another gateway deletion is in progress. Follow it with get_aws_gateway_deletion_progress.",
            deletionError(IllegalStateException("Another gateway deletion is in progress.")))
        val noJob = "No gateway deletion has started since MCP administration was enabled."
        assertEquals("Error: $noJob", deletionError(IllegalStateException(noJob), "get_aws_gateway_deletion_progress", "{}"))
        val generic = "Error: AWS IP Rotator could not delete gateways. Check its version, AWS connection and MCP opt-in in Burp, then list rotator gateways before retrying."
        assertEquals(generic, deletionError(IllegalStateException("upstream exception with a sensitive detail")))
        assertEquals(generic, deletionError(IllegalStateException("$noJob private")))
    }

    @Test fun `creation passes defaults or explicit values to one JMX call and returns per-region results`() {
        val tool = "create_aws_gateways"
        assertEquals(creationResult, call(tool, creationArgs).successText())
        val failed = """{"region":"us-west-1","status":"FAILED","apiId":"half1","error":"TooManyRequestsException"}"""
        creationResult = """{"targetUrl":"http://example.invalid","stageName":"stage-2","state":"COMPLETE","completed":1,"total":1,"elapsedSeconds":3,"results":[$failed],""" +
            """"mapping":{"domain":"example.invalid","added":0,"gatewayCount":3,"enabled":true,"effective":false}}"""
        assertEquals(creationResult, call(tool, """{"targetUrl":"http://example.invalid","stageName":"stage-2","regions":["us-west-1"],"addToDomainMapping":true}""").successText())
        creationResult = """{"targetUrl":"http://example.invalid","stageName":"v1","state":"COMPLETE","completed":1,"total":1,"elapsedSeconds":0,"results":[{"region":"us-west-1","status":"UNVERIFIED"}],"mapping":{"error":"MappingAccessDisabled"}}"""
        assertEquals(creationResult, call(tool, """{"targetUrl":"http://example.invalid","regions":["us-west-1"],"addToDomainMapping":false}""").successText())
        assertEquals(listOf(
            listOf("createGateways", "https://example.invalid/base", "v1", "us-east-1", "eu-west-1", "false"),
            listOf("createGateways", "http://example.invalid", "stage-2", "us-west-1", "true"),
            listOf("createGateways", "http://example.invalid", "v1", "us-west-1", "false")
        ), calls)
    }

    @Test fun `a slow creation returns progress and the progress tool follows it`() {
        val creating = """{"region":"eu-west-1","status":"CREATING"}"""
        creationResult = """{$head,"state":"RUNNING","completed":1,"total":2,"elapsedSeconds":25,"results":[$created,$creating]}"""
        assertEquals(creationResult, call("create_aws_gateways", creationArgs).successText())
        progressResult = """{$head,"state":"RUNNING","completed":0,"total":3,"elapsedSeconds":5,"results":[""" +
            """{"region":"us-east-1","status":"QUEUED"},{"region":"eu-west-1","status":"CHECKING"},{"region":"us-west-2","status":"CREATING"}]}"""
        assertEquals(progressResult, call("get_aws_gateway_creation_progress").successText())
        progressResult = """{$head,"state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":41,"results":[$created,$exists]}"""
        assertEquals(progressResult, call("get_aws_gateway_creation_progress", """{"waitSeconds":0}""").successText())
        assertEquals(progressResult, call("get_aws_gateway_creation_progress", """{"waitSeconds":25}""").successText())
        assertEquals(listOf(listOf("createGateways", "https://example.invalid/base", "v1", "us-east-1", "eu-west-1", "false"),
            listOf("creationProgress", "20"), listOf("creationProgress", "0"), listOf("creationProgress", "25")), calls)
    }

    @Test fun `progress rejects out-of-range waits and inconsistent snapshots`() {
        for (args in listOf("""{"waitSeconds":-1}""", """{"waitSeconds":26}""", """{"waitSeconds":null}""", """{"waitSeconds":5.5}""", """{"wait":5}""")) {
            assertTrue(call("get_aws_gateway_creation_progress", args).isError == true, args)
        }
        assertTrue(calls.isEmpty())
        val pending = """{"region":"eu-west-1","status":"CREATING"}"""
        for (bad in listOf(
            """{$head,"state":"COMPLETE","completed":1,"total":2,"elapsedSeconds":1,"results":[$created,$pending]}""",
            """{$head,"state":"RUNNING","completed":2,"total":2,"elapsedSeconds":1,"results":[$created,$pending]}""",
            """{$head,"state":"RUNNING","completed":1,"total":3,"elapsedSeconds":1,"results":[$created,$pending]}""",
            """{$head,"state":"RUNNING","completed":1,"total":2,"elapsedSeconds":1,"results":[$created,$pending],"mapping":{"added":1}}""",
            """{$head,"state":"RUNNING","completed":1,"total":2,"elapsedSeconds":1,"results":[$created,{"region":"eu-west-1","status":"CREATING","apiId":"abc"}]}""",
            """{$head,"state":"DONE","completed":2,"total":2,"elapsedSeconds":1,"results":[$created,$exists]}""")) {
            progressResult = bad
            assertEquals("Error: AWS IP Rotator returned an invalid response for creationProgress.",
                call("get_aws_gateway_creation_progress").errorText(), bad)
        }
        for (refusal in listOf("No gateway creation has started since MCP administration was enabled.",
            "Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.")) {
            creationFailure = IllegalStateException(refusal)
            assertEquals("Error: $refusal", call("get_aws_gateway_creation_progress").errorText())
        }
    }

    @Test fun `invalid creation inputs never reach JMX`() {
        val url = """"targetUrl":"https://example.invalid""""
        val regions = """"regions":["us-east-1"]"""
        val args = listOf("{}", "{$regions}", "{$url}", "{\"targetUrl\":[\"https://example.invalid\"],$regions}",
            "{$url,$regions,\"approve\":true}", "{$url,$regions,\"stageName\":null}", "{$url,$regions,\"stageName\":7}",
            "{$url,$regions,\"addToDomainMapping\":null}", "{$url,$regions,\"addToDomainMapping\":1}",
            "{$url,$regions,\"stageName\":\"\"}", "{$url,$regions,\"stageName\":\"${"x".repeat(129)}\"}") +
            listOf("[]", "null", "\"us-east-1\"", "[123]", "[\" \"]", "[\"us-east-1\",\"us-east-1\"]",
                (1..17).joinToString(prefix = "[", postfix = "]") { "\"region-$it\"" }).map { "{$url,\"regions\":$it}" } +
            listOf("", "example.invalid", "ftp://example.invalid", "https://user@example.invalid", "https://example.invalid?a", "https://example.invalid#b")
                .map { "{\"targetUrl\":\"$it\",$regions}" }
        for (input in args) assertTrue(call("create_aws_gateways", input).isError == true, input)
        assertTrue(calls.isEmpty())
    }

    @Test fun `a target host with an underscore reaches the rotator`() {
        val target = "https://my_host.example.com/base"
        creationResult = """{"targetUrl":"$target","stageName":"v1","state":"COMPLETE","completed":1,"total":1,"elapsedSeconds":2,"results":[$created]}"""
        assertEquals(creationResult, call("create_aws_gateways", """{"targetUrl":"$target","regions":["us-east-1"]}""").successText())
        assertEquals(listing, call("list_rotator_gateways", """{"targetUrl":"$target"}""").successText())
        assertEquals(listOf(listOf("createGateways", target, "v1", "us-east-1", "false"), listOf("rotatorGateways", target)), calls)
    }

    /** How every gateway tool that takes a targetUrl refuses one the rotator would refuse. */
    private val targetRefused = "Error: Supply one HTTP(S) base targetUrl without credentials, query or fragment."

    /** What each gateway tool that takes a targetUrl does with target: REACHED when it calls the rotator, else its error. */
    private fun targetUrlOutcomes(target: String): Map<String, String> {
        val url = JsonPrimitive(target).toString()
        return mapOf(
            "create_aws_gateways" to """{"targetUrl":$url,"regions":["us-east-1"]}""",
            "list_rotator_gateways" to """{"targetUrl":$url}""",
            "list_aws_gateways" to """{"region":"us-east-1","targetUrl":$url}"""
        ).mapValues { (tool, args) ->
            calls.clear()
            val result = call(tool, args)
            if (calls.isNotEmpty()) "REACHED" else (result.content.single() as TextContent).text
        }
    }

    /** What targetUrlOutcomes returns when every gateway tool that takes a targetUrl has outcome. */
    private fun everyTool(outcome: String) =
        mapOf("create_aws_gateways" to outcome, "list_rotator_gateways" to outcome, "list_aws_gateways" to outcome)

    @Test fun `every gateway tool refuses a targetUrl with credentials, a query, a fragment or another scheme alike`() {
        for (target in listOf("https://user@example.invalid", "https://u:p@my_host.example.com", "https://example.invalid/base?a=1",
            "https://my_host.example.com/base?a=1", "https://example.invalid/base#b", "https://my_host.example.com#b",
            "ftp://example.invalid", "ftp://my_host.example.com", "my_host.example.com")) {
            assertEquals(everyTool(targetRefused), targetUrlOutcomes(target), target)
        }
    }

    /**
     * The targets come from the AWS IP Rotator's TargetTest. Each tool must answer as the rotator's MCP operations do,
     * which read a targetUrl with Target.parseBackend.
     */
    @Test fun `every gateway tool accepts exactly the targetUrl values the rotator reads as a target`() {
        val prefix = "https://x.example/"
        for (target in listOf("https://my_host.example.com/base", "HTTPS://My_Host.example.com:8443/base/", "http://_dmarc.example.com",
            "https://target.example/base", "http://a.b.example:8080", "HTTPS://Target.Example:443/x/", "https://[::1]:8443/x",
            "http://10.0.0.1/a%20b/", prefix + "a".repeat(2048 - prefix.length) + "/")) {  // one terminal slash is dropped first
            assertEquals(everyTool("REACHED"), targetUrlOutcomes(target), target)
        }
        for (target in listOf("https:///base", "https://x.example:0", "https://x.example:65536", "https://my_host.example.com:65536",
            "https://x.example:/", "https://my_host.example.com:", "https://my_host.example.com:port", "https://my host.example.com",
            "https://my_host..example.com", "https://x.example/ü", "https://bücher.example", prefix + "a".repeat(2048 - prefix.length + 1))) {
            assertEquals(everyTool(targetRefused), targetUrlOutcomes(target), target)
        }
    }

    @Test fun `a creation reply's note on a dropped path reaches the client unchanged, and a reply without one does too`() {
        val note = "Dropped the path /base of https://example.invalid: a domain mapping sends every path of its host through each of its gateways, so a gateway serves a whole host. These gateways are for https://example.invalid."
        val done = """"state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":14,"results":[$created,$exists]"""
        creationResult = """{$head,"note":"$note",$done}"""
        assertEquals(creationResult, call("create_aws_gateways", creationArgs).successText())
        progressResult = """{$head,"note":"$note","state":"RUNNING","completed":1,"total":2,"elapsedSeconds":5,"results":[$created,{"region":"eu-west-1","status":"CHECKING"}]}"""
        assertEquals(progressResult, call("get_aws_gateway_creation_progress").successText())
        creationResult = """{"targetUrl":"https://example.invalid","stageName":"v1",$done}"""
        assertEquals(creationResult, call("create_aws_gateways", """{"targetUrl":"https://example.invalid","regions":["us-east-1","eu-west-1"]}""").successText())
        for (bad in listOf(""""note":null""", """"note":5""", """"note":["$note"]""")) {
            creationResult = """{$head,$bad,$done}"""
            assertEquals("Error: AWS IP Rotator returned an invalid response for createGateways.", call("create_aws_gateways", creationArgs).errorText(), bad)
        }
    }

    @Test fun `malformed or mismatched creation results are rejected without leaking details`() {
        fun error() = call("create_aws_gateways", creationArgs).errorText()
        val done = """$head,"state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":1"""
        val eu = """{"region":"eu-west-1","status":"UNVERIFIED"}"""
        for (bad in listOf("not JSON", "[]", """{"status":"CREATED"}""",
            "{$done,\"results\":[$created,$eu],\"detail\":\"private\"}",
            """{$head,"state":"COMPLETE","completed":1,"total":1,"elapsedSeconds":1,"results":[$created]}""",  // missing region
            "{$done,\"results\":[$eu,$created]}",                                                               // wrong order
            """{"targetUrl":"https://other.invalid","stageName":"v1","state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":1,"results":[$created,$eu]}""",
            """{"targetUrl":"https://example.invalid/base","stageName":"v2","state":"COMPLETE","completed":2,"total":2,"elapsedSeconds":1,"results":[$created,$eu]}""",
            """{$head,"results":[$created,$eu]}""",                                                              // no progress fields
            "{$done,\"results\":[{\"region\":\"us-east-1\",\"status\":\"CREATED\"},$eu]}",
            "{$done,\"results\":[{\"region\":\"us-east-1\",\"status\":\"CREATED\",\"apiId\":\"abc123\",\"proxyUrl\":\"http://evil.invalid/\"},$eu]}",
            "{$done,\"results\":[{\"region\":\"us-east-1\",\"status\":\"FAILED\",\"error\":\"private: detail\"},$eu]}",
            "{$done,\"results\":[{\"region\":\"us-east-1\",\"status\":\"EXISTS\",\"apiIds\":[]},$eu]}",
            "{$done,\"results\":[{\"region\":\"us-east-1\",\"status\":\"DONE\"},$eu]}",
            "{$done,\"results\":[$created,$eu],\"mapping\":{\"error\":\"private detail\"}}")) {
            creationResult = bad
            assertEquals("Error: AWS IP Rotator returned an invalid response for createGateways.", error(), bad)
        }
        for (refusal in listOf("Enable mapping access in the rotator Domain Mappings tab.",
            "Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.")) {
            creationFailure = IllegalStateException(refusal)
            assertEquals("Error: $refusal", error())
        }
        creationFailure = IllegalStateException("Another gateway creation is in progress.")
        assertEquals("Error: Another gateway creation is in progress. Follow it with get_aws_gateway_creation_progress.", error())
        creationFailure = Exception("AccessDenied for arn:aws:iam::123456789012:user/private")
        val refusal = error()
        assertTrue(refusal.contains("could not create gateways") && !refusal.contains("private"), refusal)
    }

    @Test fun `creation listing and deletion fail if provider is missing or predates them`() {
        val requests = listOf("create_aws_gateways" to creationArgs, "get_aws_gateway_creation_progress" to "{}",
            "list_rotator_gateways" to "{}", "delete_aws_gateways" to deleteArgs, "get_aws_gateway_deletion_progress" to "{}")
        beans.unregisterMBean(name)
        for ((tool, args) in requests) assertTrue(call(tool, args).errorText().contains("same Burp instance"), tool)
        beans.registerMBean(StandardMBean(bean, OldMBean::class.java), name)
        for ((tool, args) in requests) assertTrue(call(tool, args).errorText().contains("version"), tool)
        assertTrue(calls.isEmpty())
    }

    @Test fun `snapshot reads only local mapping states including the effective value`() {
        assertEquals(snapshot, call("list_domain_mappings").successText())
        assertEquals(listOf(listOf("mappingStates")), calls)
    }

    @Test fun `exact domain and primitive boolean reach JMX and the change applies directly`() = runBlocking {
        val params = Json.decodeFromString<CallToolRequestParams>(
            """{"name":"set_domain_mapping_state","arguments":{"domain":"Example.invalid","enabled":false}}"""
        )
        val result = server.tools.getValue(params.name).handler(CallToolRequest(params))
        assertEquals(mappingResult, result.successText())
        val wire = Json.encodeToJsonElement(result).jsonObject
        assertTrue(wire["isError"]?.jsonPrimitive?.content != "true")
        val block = wire.getValue("content").jsonArray.single().jsonObject
        assertEquals("text", block.getValue("type").jsonPrimitive.content)
        assertEquals(mappingResult, block.getValue("text").jsonPrimitive.content)
        assertEquals(listOf(listOf("setMappingState", "Example.invalid", "false")), calls)
    }

    @Test fun `unchanged and applied report the configured and effective values`() {
        for (status in listOf("UNCHANGED", "APPLIED")) {
            mappingResult = """{"domain":"Example.invalid","enabled":true,"effective":true,"status":"$status"}"""
            assertEquals(mappingResult, call("set_domain_mapping_state", """{"domain":"Example.invalid","enabled":true}""").successText())
        }
        assertEquals(List(2) { listOf("setMappingState", "Example.invalid", "true") }, calls)
    }

    @Test fun `invalid state requests never call the provider`() {
        for (args in listOf("{}", """{"domain":"one"}""", """{"enabled":false}""",
            """{"domain":"","enabled":true}""", """{"domain":"  ","enabled":true}""",
            """{"domain":["one","two"],"enabled":true}""", """{"domain":123,"enabled":true}""",
            """{"domain":"one","enabled":"false"}""", """{"domain":"one","enabled":0}""",
            """{"domain":"one","enabled":null}""", """{"domain":"one","enabled":false,"confirm":true}""")) {
            assertTrue(call("set_domain_mapping_state", args).isError == true, args)
        }
        assertTrue(call("list_domain_mappings", """{"enable":true}""").isError == true)
        assertTrue(calls.isEmpty())
    }

    @Test fun `only exact mapping refusals survive the JMX boundary`() {
        val args = """{"domain":"Example.invalid","enabled":false}"""
        val optIn = "Enable mapping access in the rotator Domain Mappings tab."
        mappingFailure = Exception(optIn) // Checked exception -> MBeanException.
        assertEquals("Error: $optIn", call("list_domain_mappings").errorText())
        for (message in listOf(optIn, "Domain mapping not found. Refresh the mapping list.",
            "No project record exists for this mapping. The change was not applied.")) {
            mappingFailure = IllegalStateException(message) // RuntimeMBeanException.
            assertEquals("Error: $message", call("set_domain_mapping_state", args).errorText())
        }
        mappingFailure = IllegalStateException("$optIn private provider detail")
        assertEquals("Error: AWS IP Rotator could not complete the mapping operation. Check its version and mapping access in Domain Mappings, then refresh the mapping list.",
            call("set_domain_mapping_state", args).errorText())
    }

    @Test fun `malformed provider results and missing mapping provider fail without leaking details`() {
        for (badSnapshot in listOf("""{"error":"private provider detail"}""", """{"masterEnabled":"false","mappings":[]}""")) {
            snapshot = badSnapshot
            assertEquals("Error: AWS IP Rotator returned an invalid response for mappingStates.", call("list_domain_mappings").errorText())
        }
        for (bad in listOf("""{"domain":"Example.invalid","enabled":true,"effective":true,"status":"private provider detail"}""",
            """{"domain":"Example.invalid","enabled":true,"effective":true,"status":"CANCELLED"}""",
            """{"domain":"Example.invalid","enabled":true,"status":"APPLIED"}""")) {
            mappingResult = bad
            assertEquals("Error: AWS IP Rotator returned an invalid response for setMappingState.",
                call("set_domain_mapping_state", """{"domain":"Example.invalid","enabled":true}""").errorText())
        }
        beans.unregisterMBean(name)
        assertTrue(call("list_domain_mappings").errorText().contains("Domain Mappings tab"))
    }

    @Test fun `disconnection invalid response and unload are MCP errors`() {
        assertTrue(call("list_aws_gateways", """{"region":"disconnected"}""").isError == true)
        listResult = "not JSON"
        assertTrue(call("list_aws_gateways", """{"region":"r1"}""").isError == true)
        beans.unregisterMBean(name)
        assertTrue(call("list_aws_gateway_regions").isError == true)
        beans.registerMBean(StandardMBean(bean, FakeMBean::class.java), name)
        assertEquals(regionsResult, call("list_aws_gateway_regions").successText())
    }

    @Test fun `gateway tests forward URLs or a domain with defaults and return the result unchanged`() {
        assertEquals(testResult, call("test_aws_gateways", """{"gatewayUrls":["$east","$west"]}""").successText())
        testResult = """{"domain":"Example.invalid","method":"HEAD","path":"/api/health?x=1","results":[$responded,$silent]}"""
        assertEquals(testResult, call("test_aws_gateways",
            """{"domain":"Example.invalid","method":"HEAD","path":"/api/health?x=1","timeoutSeconds":20}""").successText())
        assertEquals(listOf(listOf("testGateways", "", east, west, "GET", "/", "10"),
            listOf("testGateways", "Example.invalid", "HEAD", "/api/health?x=1", "20")), calls)
    }

    @Test fun `gateway tests forward headers and accept only their names back`() {
        testResult = """{"method":"GET","path":"/","headerNames":["Cookie","X-Trace"],"results":[$responded,$awsError]}"""
        val args = """{"gatewayUrls":["$east","$west"],"headers":["Cookie: a=b; c=d","X-Trace:  1 "]}"""
        assertEquals(testResult, call("test_aws_gateways", args).successText())
        assertEquals(listOf(listOf("testGateways", "", east, west, "GET", "/", "Cookie: a=b; c=d", "X-Trace:  1 ", "10")), calls)

        for (names in listOf("""["Cookie"]""", """["X-Trace","Cookie"]""", """[]""", null)) {
            testResult = """{"method":"GET","path":"/",""" + (names?.let { """"headerNames":$it,""" } ?: "") +
                """"results":[$responded,$awsError]}"""
            assertEquals(invalidTestReply("headerNames"), call("test_aws_gateways", args).errorText(), names.toString())
        }
        testResult = """{"method":"GET","path":"/","headerNames":["Cookie",1],"results":[$responded,$awsError]}"""
        assertEquals(invalidTestReply("headerNames[1]"), call("test_aws_gateways", args).errorText())
        testResult = """{"method":"GET","path":"/","headerNames":["Cookie"],"results":[$responded,$awsError]}"""
        assertEquals(invalidTestReply("headerNames"), call("test_aws_gateways", """{"gatewayUrls":["$east","$west"]}""").errorText())
    }

    @Test fun `gateway tests accept the most headers the tool allows, by domain`() {
        val names = (1..20).map { "X-H$it" }
        testResult = """{"domain":"d","method":"GET","path":"/","headerNames":${names.joinToString(",", "[", "]") { "\"$it\"" }},""" +
            """"results":[$responded]}"""
        val args = """{"domain":"d","headers":${names.joinToString(",", "[", "]") { "\"$it: v\"" }}}"""
        assertEquals(testResult, call("test_aws_gateways", args).successText())
        assertEquals(listOf(listOf("testGateways", "d", "GET", "/") + names.map { "$it: v" } + "10"), calls)
    }

    /**
     * Each sample holds an AWS IP Rotator call and the reply its own GatewayContractTest produces for it, in one folder for
     * each operation. The rotator repo keeps the originals in the same folders; copy them here whenever that test rewrites
     * them. RotatorContractSamplesTest fails while the two sets differ.
     *
     * This map holds the check of each operation's samples, by its folder name. The guard and the test factory below both
     * read it, so an operation the rotator samples fails the tests until it has a check here.
     */
    private val sampleChecks: Map<String, (List<ContractSamples.Sample>) -> Unit> = mapOf(
        "testGateways" to ::testGatewaysRepliesComeBackUnchanged,
        "createGateways" to ::createGatewaysRepliesComeBackUnchanged,
        "creationProgress" to ::creationProgressRepliesComeBackUnchanged,
    )

    @Test fun `every operation the AWS IP Rotator's contract samples cover is checked here`() {
        assertEquals(ContractSamples.operations(), sampleChecks.keys, "Each sampled operation needs a check in sampleChecks.")
    }

    /** One test for each operation. They share one instance of this class, so each check sets the replies it relies on. */
    @TestFactory fun `the replies AWS IP Rotator's contract samples hold come back unchanged`() = sampleChecks.map { (operation, check) ->
        dynamicTest("the $operation replies come back unchanged") { check(ContractSamples.of(operation)) }
    }

    private fun testGatewaysRepliesComeBackUnchanged(samples: List<ContractSamples.Sample>) {
        assertEquals(setOf("gatewayUrls-with-headers.json", "domain-with-headers.json"), samples.map { it.name }.toSet())
        for (sample in samples) {
            val request = sample.request
            val domain = sample.requestText("domain")
            val urls = request.getValue("gatewayUrls").jsonArray
            val args = buildJsonObject {
                if (domain.isNotEmpty()) put("domain", domain)
                if (urls.isNotEmpty()) put("gatewayUrls", urls)
                for (key in listOf("method", "path", "headers", "timeoutSeconds")) put(key, request.getValue(key))
            }
            calls.clear()
            testResult = sample.reply.toString()
            assertEquals(testResult, call("test_aws_gateways", args.toString()).successText(), sample.name)
            val headers = request.getValue("headers").jsonArray.map { it.jsonPrimitive.content }
            val sent = listOf("testGateways", domain) + urls.map { it.jsonPrimitive.content } + sample.requestText("method") +
                sample.requestText("path") + headers + sample.requestText("timeoutSeconds")
            assertEquals(listOf(sent), calls, sample.name)

            // A rotator build that does not echo header names fails on that field alone.
            testResult = JsonObject(sample.reply - "headerNames").toString()
            assertEquals(invalidTestReply("headerNames"), call("test_aws_gateways", args.toString()).errorText(), sample.name)
        }
    }

    /** Both creation tools return the rotator's creation reply, so each must return every sampled one unchanged. */
    private fun createGatewaysRepliesComeBackUnchanged(samples: List<ContractSamples.Sample>) {
        assertEquals(setOf("targetUrl-without-path.json", "targetUrl-with-path.json"), samples.map { it.name }.toSet())
        assertEquals(listOf("targetUrl-with-path.json"), samples.filter { "note" in it.reply }.map { it.name })
        for (sample in samples) {
            // The sample's call is written with create_aws_gateways' argument names, so it is that tool's arguments.
            val request = sample.request
            calls.clear()
            creationResult = sample.reply.toString()
            assertEquals(creationResult, call("create_aws_gateways", request.toString()).successText(), sample.name)
            progressResult = creationResult
            assertEquals(progressResult, call("get_aws_gateway_creation_progress").successText(), sample.name)
            val sent = listOf("createGateways", sample.requestText("targetUrl"), sample.requestText("stageName")) +
                request.getValue("regions").jsonArray.map { it.jsonPrimitive.content } + sample.requestText("addToDomainMapping")
            assertEquals(listOf(sent, listOf("creationProgress", "20")), calls, sample.name)
        }
    }

    /** The progress tool returns a creation still running unchanged, and asks the rotator to wait as long as the call says. */
    private fun creationProgressRepliesComeBackUnchanged(samples: List<ContractSamples.Sample>) {
        assertEquals(setOf("running.json"), samples.map { it.name }.toSet())
        for (sample in samples) {
            // The sample's call is written with get_aws_gateway_creation_progress' argument names, so it is that tool's arguments.
            val waitSeconds = sample.requestText("waitSeconds")
            assertNotEquals("20", waitSeconds, "${sample.name} waits the tool's default, so it cannot show waitSeconds is passed on.")
            calls.clear()
            progressResult = sample.reply.toString()
            assertEquals(progressResult, call("get_aws_gateway_creation_progress", sample.request.toString()).successText(), sample.name)
            assertEquals(listOf(listOf("creationProgress", waitSeconds)), calls, sample.name)
        }
    }

    @Test fun `a target's own API Gateway error is reported apart from the gateway's`() {
        val relayed = responded.replace("\"contentType\"", "\"targetAwsError\":\"MissingAuthenticationTokenException\",\"contentType\"")
        testResult = """{"method":"GET","path":"/","results":[$relayed,$awsError]}"""
        assertEquals(testResult, call("test_aws_gateways", """{"gatewayUrls":["$east","$west"]}""").successText())

        val both = awsError.replace("\"contentType\"", "\"targetAwsError\":\"ForbiddenException\",\"contentType\"")
        val badCode = relayed.replace("MissingAuthenticationTokenException", "<b>")
        val silentWithCode = silent.replace("\"error\"", "\"targetAwsError\":\"ForbiddenException\",\"error\"")
        for ((result, fault) in listOf("[$relayed,$both]" to "results[1].targetAwsError", "[$badCode,$awsError]" to "results[0].targetAwsError",
            "[$relayed,$silentWithCode]" to "results[1].targetAwsError")) {
            testResult = """{"method":"GET","path":"/","results":$result}"""
            assertEquals(invalidTestReply(fault), call("test_aws_gateways", """{"gatewayUrls":["$east","$west"]}""").errorText(), result)
        }
    }

    @Test fun `gateway test inputs are checked before JMX`() {
        val selection = "Supply either one domain or 1 to 32 gatewayUrls."
        val urls = "Supply each gateway URL once, as https://<api-id>.execute-api.<region>.amazonaws.com/<stage>/."
        val path = "Supply a path that starts with / and has no spaces, control characters or fragment (up to 2048 characters)."
        val tooMany = (1..33).joinToString(",") { "\"https://a$it.execute-api.us-east-1.amazonaws.com/v1\"" }
        val checks = listOf(
            """{}""" to selection,
            """{"domain":"Example.invalid","gatewayUrls":["$east"]}""" to selection,
            """{"gatewayUrls":[$tooMany]}""" to selection,
            """{"gatewayUrls":["https://example.com/v1"]}""" to urls,
            """{"gatewayUrls":["$east/extra"]}""" to urls,
            """{"gatewayUrls":["$east","$east"]}""" to urls,
            """{"domain":"d","method":"POST"}""" to "Supply method GET or HEAD.",
            """{"domain":"d","path":"no-slash"}""" to path,
            """{"domain":"d","path":"/a b"}""" to path,
            """{"domain":"d","path":"/a#b"}""" to path,
            """{"domain":"d","timeoutSeconds":0}""" to "Supply timeoutSeconds from 1 to 20.",
            """{"domain":"d","timeoutSeconds":21}""" to "Supply timeoutSeconds from 1 to 20."
        )
        val headers = "Supply up to 20 headers as \"Name: value\", each name once, with printable ASCII values up to 4096 " +
            "characters. Host, Connection, Content-Length, Transfer-Encoding, Upgrade, TE, Trailer, Keep-Alive, " +
            "Proxy-Connection and Expect are not allowed."
        val tooManyHeaders = (1..21).joinToString(",") { "\"X-H$it: v\"" }
        val badHeaders = listOf(
            "[$tooManyHeaders]", """["Host: other.example"]""", """["content-length: 1"]""", """["Transfer-Encoding: chunked"]""",
            """["NoColon"]""", """[": v"]""", """["Bad Name: v"]""", """["X-A: 1\r\nHost: b"]""", """["X-A: café"]""",
            """["X-A: 1","x-a: 2"]""", """["X-A: ${"a".repeat(4097)}"]"""
        )
        for (lines in badHeaders) assertEquals("Error: $headers", call("test_aws_gateways", """{"domain":"d","headers":$lines}""").errorText(), lines)
        for ((args, message) in checks) assertEquals("Error: $message", call("test_aws_gateways", args).errorText(), args)
        assertTrue(calls.isEmpty())
    }

    @Test fun `gateway test results outside the contract are rejected`() {
        val urls = """{"gatewayUrls":["$east","$west"]}"""
        val bad = listOf(
            """{"method":"GET","path":"/","results":[$awsError,$responded]}""" to "results[0].gatewayUrl",
            """{"method":"GET","path":"/","results":[$responded]}""" to "results",
            """{"method":"GET","path":"/","results":[$responded,$responded]}""" to "results[1].gatewayUrl",
            """{"method":"GET","path":"/","results":[]}""" to "results",
            """{"method":"GET","path":"/","results":{}}""" to "results",
            """{"method":"GET","path":"/","results":[$responded,"$west"]}""" to "results[1]",
            """{"method":"GET","path":"/"}""" to "results",
            """{"method":"HEAD","path":"/","results":[$responded,$awsError]}""" to "method",
            """{"method":"GET","path":"/a","results":[$responded,$awsError]}""" to "path",
            """{"domain":"Example.invalid","method":"GET","path":"/","results":[$responded,$awsError]}""" to "domain",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("ForbiddenException", "<b>")}]}""" to "results[1].awsError",
            """{"method":"GET","path":"/","results":[$responded,${silent.replace("\"error\"", "\"httpStatus\":200,\"error\"")}]}""" to "results[1].httpStatus",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace(",\"awsError\":\"ForbiddenException\"", "")}]}""" to "results[1].awsError",
            """{"method":"GET","path":"/","results":[${responded.replace("<html>Not found", "x".repeat(201))},$awsError]}""" to "results[0].bodyPreview",
            """{"method":"GET","path":"/","results":[${responded.replace("text/html", "x".repeat(129))},$awsError]}""" to "results[0].contentType",
            """{"method":"GET","path":"/","results":[$responded,$awsError],"secret":"private"}""" to "an unknown top-level field",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"bodyLength\"", "\"secret\":\"private\",\"bodyLength\"")}]}""" to "an unknown field in results[1]",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("403", "\"403\"")}]}""" to "results[1].httpStatus",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"elapsedMs\":95", "\"elapsedMs\":-1")}]}""" to "results[1].elapsedMs",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"elapsedMs\":95", "\"elapsedMs\":9.5")}]}""" to "results[1].elapsedMs",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"elapsedMs\":95", "\"elapsedMs\":1e2")}]}""" to "results[1].elapsedMs",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"elapsedMs\":95", "\"elapsedMs\":095")}]}""" to "results[1].elapsedMs",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("403", "4.03E2")}]}""" to "results[1].httpStatus",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("\"region\":\"eu-west-1\"", "\"region\":null")}]}""" to "results[1].region",
            """{"method":"GET","path":"/","results":[$responded,${awsError.replace("AWS_ERROR", "SKIPPED")}]}""" to "results[1].status"
        )
        for ((result, fault) in bad) {
            testResult = result
            val error = call("test_aws_gateways", urls).errorText()
            assertEquals(invalidTestReply(fault), error, result)
            assertTrue("private" !in error && "<b>" !in error)
        }
    }

    @Test fun `gateway test refusals are forwarded only when known`() {
        val args = """{"domain":"Example.invalid"}"""
        testFailure = IllegalStateException("This domain mapping has no gateways.")
        assertEquals("Error: This domain mapping has no gateways.", call("test_aws_gateways", args).errorText())
        testFailure = IllegalStateException("Enable mapping access in the rotator Domain Mappings tab.")
        assertEquals("Error: Enable mapping access in the rotator Domain Mappings tab.", call("test_aws_gateways", args).errorText())
        testFailure = IllegalStateException("connect timed out to 10.0.0.5 private")
        assertEquals("Error: AWS IP Rotator could not test the gateways. Check that it supports gateway testing and that the opt-ins in Burp are on.",
            call("test_aws_gateways", args).errorText())
        beans.unregisterMBean(name)
        assertEquals("Error: Load an AWS IP Rotator that supports gateway testing in the same Burp instance.", call("test_aws_gateways", args).errorText())
    }
}
