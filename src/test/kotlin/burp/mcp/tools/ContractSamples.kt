package burp.mcp.tools

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File

/**
 * The AWS IP Rotator's contract samples, one folder for each MBean operation, such as testGateways and createGateways. The
 * rotator's GatewayContractTest writes them to [PATH] in its repo, and this repo keeps copies at the same path, which
 * GatewayToolsTest checks this server returns unchanged.
 */
object ContractSamples {
    /** The samples' folder on the test classpath. */
    const val RESOURCE = "contract"

    /** The samples' folder in this repo and in the rotator's. build.gradle.kts keeps its own copy, as rotatorSamples. */
    const val PATH = "src/test/resources/$RESOURCE"

    /**
     * One sample: an AWS IP Rotator MBean call, written with the argument names of the MCP tool that makes it, and the
     * reply the rotator returned for it.
     */
    class Sample(val name: String, val request: JsonObject, val reply: JsonObject) {
        /** The text of the call's argument [key], such as a JSON string's content or a number's digits. */
        fun requestText(key: String): String = request.getValue(key).jsonPrimitive.content
    }

    /** The operations this repo holds samples of. */
    fun operations(): Set<String> = folder().listFiles()!!.filter { it.isDirectory }.map { it.name }.toSet()

    /** The samples of [operation] this repo holds. */
    fun of(operation: String): List<Sample> = folder(operation).listFiles()!!.filter { it.extension == "json" }.map { file ->
        val sample = Json.parseToJsonElement(file.readText()).jsonObject
        Sample(file.name, sample.getValue("request").jsonObject, sample.getValue("reply").jsonObject)
    }

    private fun folder(operation: String? = null): File {
        val resource = listOfNotNull(RESOURCE, operation).joinToString("/")
        val url = requireNotNull(ContractSamples::class.java.getResource("/$resource")) { "src/test/resources/$resource is missing." }
        return File(url.toURI())
    }

    /**
     * One line for each sample that is not the same in [ourSamples] and [rotatorSamples], named by its path under them, such
     * as createGateways/targetUrl-with-path.json: it differs, or only one side has it. Line endings do not count, because a
     * Windows checkout can turn a sample's LF into CRLF.
     */
    fun outOfStep(ourSamples: File, rotatorSamples: File): List<String> {
        val ours = read(ourSamples)
        val theirs = read(rotatorSamples)
        return (ours.keys + theirs.keys).sorted().mapNotNull { name ->
            when {
                name !in ours -> "$name: only in the AWS IP Rotator"
                name !in theirs -> "$name: only in this repo"
                ours[name] != theirs[name] -> "$name: differs"
                else -> null
            }
        }
    }

    private fun read(folder: File): Map<String, String> =
        folder.walkTopDown().filter { it.isFile }.associate { it.relativeTo(folder).invariantSeparatorsPath to it.readText().replace("\r\n", "\n") }
}
