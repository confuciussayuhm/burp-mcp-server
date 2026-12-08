package burp.mcp.tools

import java.io.File

/**
 * The testGateways contract samples. The AWS IP Rotator's GatewayContractTest writes them to [PATH] in its repo, and this
 * repo keeps copies at the same path, which GatewayToolsTest checks this server accepts.
 */
object ContractSamples {
    /** The samples' folder on the test classpath. */
    const val RESOURCE = "contract/testGateways"

    /** The samples' folder in this repo and in the rotator's. build.gradle.kts keeps its own copy, as rotatorSamples. */
    const val PATH = "src/test/resources/$RESOURCE"

    /**
     * One line for each sample that is not the same in [ours] and [rotators]: it differs, or only one side has it. Line
     * endings do not count, because a Windows checkout can turn a sample's LF into CRLF.
     */
    fun outOfStep(ours: File, rotators: File): List<String> {
        val mine = read(ours)
        val theirs = read(rotators)
        return (mine.keys + theirs.keys).sorted().mapNotNull { name ->
            when {
                name !in mine -> "$name: only in the AWS IP Rotator"
                name !in theirs -> "$name: only in this repo"
                mine[name] != theirs[name] -> "$name: differs"
                else -> null
            }
        }
    }

    private fun read(folder: File): Map<String, String> =
        folder.walkTopDown().filter { it.isFile }.associate { it.relativeTo(folder).invariantSeparatorsPath to it.readText().replace("\r\n", "\n") }
}
