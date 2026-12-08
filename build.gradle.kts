import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.time.Instant
import javax.inject.Inject

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.shadow)
    java
}

group = providers.gradleProperty("group").get()
version = providers.gradleProperty("version").get()
description = providers.gradleProperty("description").get()

dependencies {
    compileOnly(libs.burp.montoya.api)

    implementation(libs.bundles.ktor.server)
    implementation(libs.kotlin.stdlib)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.mcp.kotlin.sdk)
    implementation(libs.groovy.jsr223)

    testImplementation(kotlin("test"))
    testImplementation(libs.burp.montoya.api)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(providers.gradleProperty("java.toolchain.version").get().toInt()))
    }
}

kotlin {
    jvmToolchain {
        languageVersion.set(JavaLanguageVersion.of(providers.gradleProperty("java.toolchain.version").get().toInt()))
    }

    compilerOptions {
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_21)
        freeCompilerArgs.addAll("-Xjsr305=strict")
    }
}

tasks {
    test {
        useJUnitPlatform()
        testLogging { events("skipped") }

        // RotatorContractSamplesTest compares the testGateways samples with those of the first AWS IP Rotator clone in
        // rotatorClones that is a folder: the one -ProtatorClone=<path> names, or else the sibling clone ../aws-ip-rotator,
        // or else, in a git worktree, the sibling of its main clone. Without git only ../aws-ip-rotator is tried.
        val namedClone = providers.gradleProperty("rotatorClone").orNull
        val mainClone = providers.of(MainClone::class.java) { parameters.projectDir.set(layout.projectDirectory) }.orNull
        val rotatorClones = if (namedClone != null) listOf(file(namedClone))
            else listOfNotNull(file("../aws-ip-rotator"), mainClone?.resolveSibling("aws-ip-rotator")).distinct()
        systemProperty("rotatorClones", rotatorClones.joinToString(File.pathSeparator))
        systemProperty("rotatorCloneNamed", namedClone != null)
        // Those samples are a test input, so a change in the rotator's copies reruns the tests instead of reusing a result.
        // Their path is ContractSamples.PATH, which this script cannot read.
        val rotatorSamples = rotatorClones.map { it.resolve("src/test/resources/contract/testGateways") }
        inputs.files(rotatorSamples)
            .withPropertyName("rotatorContractSamples")
            .withPathSensitivity(PathSensitivity.RELATIVE)
    }

    jar {
        enabled = false
    }

    shadowJar {
        archiveBaseName.set("burp-mcp-server")
        archiveVersion.set(project.version.toString())
        archiveClassifier.set("")
        mergeServiceFiles()

        manifest {
            attributes(
                mapOf(
                    "Implementation-Title" to project.name,
                    "Implementation-Version" to project.version,
                    "Built-By" to System.getProperty("user.name"),
                    "Built-Date" to Instant.now().toString(),
                    "Built-JDK" to "${System.getProperty("java.version")} (${System.getProperty("java.vendor")} ${System.getProperty("java.vm.version")})",
                    "Created-By" to "Gradle ${gradle.gradleVersion}"
                )
            )
        }

        exclude("META-INF/*.SF")
        exclude("META-INF/*.DSA")
        exclude("META-INF/*.RSA")
        exclude("META-INF/INDEX.LIST")
        exclude("META-INF/DEPENDENCIES")
        exclude("META-INF/NOTICE*")
        exclude("META-INF/LICENSE*")
        exclude("module-info.class")

        duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    }

    build {
        dependsOn(shadowJar)
    }

    withType<AbstractArchiveTask>().configureEach {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }
}

tasks.wrapper {
    gradleVersion = "9.2.0"
    distributionType = Wrapper.DistributionType.BIN
}

/**
 * The main clone's folder, found from `git rev-parse --git-common-dir`, also when projectDir is in a worktree of it. Null
 * without git or outside a repository. It is a ValueSource so that a missing git gives null when the configuration cache
 * runs it again, instead of failing the build.
 */
abstract class MainClone : ValueSource<File, MainClone.Parameters> {
    interface Parameters : ValueSourceParameters { val projectDir: DirectoryProperty }

    @get:Inject abstract val execOperations: ExecOperations

    override fun obtain(): File? = runCatching {
        val projectDir = parameters.projectDir.get().asFile
        val gitCommonDir = ByteArrayOutputStream()
        execOperations.exec {
            commandLine("git", "rev-parse", "--git-common-dir")
            workingDir = projectDir
            standardOutput = gitCommonDir
            errorOutput = OutputStream.nullOutputStream()
            isIgnoreExitValue = true
        }
        gitCommonDir.toString().trim().takeIf { it.isNotEmpty() }?.let { projectDir.resolve(it).normalize().parentFile }
    }.getOrNull()
}
