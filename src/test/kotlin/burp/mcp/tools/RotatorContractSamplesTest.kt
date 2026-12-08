package burp.mcp.tools

import org.junit.jupiter.api.Assumptions.abort
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.fail

class RotatorContractSamplesTest {
    /**
     * Compares this repo's samples with those in the first AWS IP Rotator clone that is a folder, of those Gradle passes in
     * the rotatorClones system property (see build.gradle.kts). Without one the check is skipped, unless the clone was
     * named with `-ProtatorClone=<path>`: then it fails.
     */
    @Test fun `this repo's testGateways samples match the AWS IP Rotator's`() {
        val candidates = System.getProperty("rotatorClones").orEmpty().split(File.pathSeparator).filter { it.isNotEmpty() }
            .map { File(it).absoluteFile.normalize() }
        assumeTrue(candidates.isNotEmpty(), "No rotatorClones system property, so the testGateways samples were not " +
            "compared with the AWS IP Rotator's. Run the tests with Gradle.")
        val clone = candidates.firstOrNull { it.isDirectory } ?: run {
            if (System.getProperty("rotatorCloneNamed").toBoolean()) fail("-ProtatorClone names ${candidates[0]}, which is not a folder.")
            abort("No AWS IP Rotator clone at ${candidates.joinToString(" or ")}, so its testGateways samples were not " +
                "compared with this repo's. Clone it there or pass -ProtatorClone=<path>.")
        }
        val rotatorSamples = clone.resolve(ContractSamples.PATH)
        val outOfStep = ContractSamples.outOfStep(File(ContractSamples.PATH), rotatorSamples)
        if (outOfStep.isNotEmpty()) fail(
            "This repo's testGateways contract samples are out of step with the AWS IP Rotator's in $rotatorSamples:\n" +
                outOfStep.joinToString("") { "  $it\n" } +
                "Make ${ContractSamples.PATH}/ here match the rotator's: copy its samples here and delete any it no longer has."
        )
    }

    private fun withSampleFolders(block: (ours: File, rotators: File) -> Unit) {
        val root = createTempDirectory("contract-samples").toFile()
        try {
            block(root.resolve("ours").apply { mkdirs() }, root.resolve("rotator").apply { mkdirs() })
        } finally {
            root.deleteRecursively()
        }
    }

    @Test fun `a sample that differs from the rotator's copy is named`() = withSampleFolders { ours, rotators ->
        ours.resolve("domain.json").writeText("{\"status\":200}\n")
        rotators.resolve("domain.json").writeText("{\"status\":502}\n")
        ours.resolve("urls.json").writeText("{}\n")
        rotators.resolve("urls.json").writeText("{}\n")
        assertEquals(listOf("domain.json: differs"), ContractSamples.outOfStep(ours, rotators))
    }

    @Test fun `a sample only one side has is named with the side that has it`() = withSampleFolders { ours, rotators ->
        ours.resolve("retired.json").writeText("{}\n")
        rotators.resolve("added.json").writeText("{}\n")
        assertEquals(listOf("added.json: only in the AWS IP Rotator", "retired.json: only in this repo"),
            ContractSamples.outOfStep(ours, rotators))
    }

    @Test fun `a Windows checkout's CRLF line endings do not count as a difference`() = withSampleFolders { ours, rotators ->
        ours.resolve("domain.json").writeText("{\r\n  \"status\": 200\r\n}\r\n")
        rotators.resolve("domain.json").writeText("{\n  \"status\": 200\n}\n")
        assertEquals(emptyList(), ContractSamples.outOfStep(ours, rotators))
    }
}
