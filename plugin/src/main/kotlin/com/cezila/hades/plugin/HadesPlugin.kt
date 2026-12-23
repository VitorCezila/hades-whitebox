package com.cezila.hades.plugin

import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import org.gradle.api.GradleException
import org.gradle.api.Plugin
import org.gradle.api.Project

/**
 * `com.cezila.hades` (docs/android.md §2). Apply it to an Android application module next to
 * `com.android.application`. For each variant it registers `hadesBuild<Variant>`, which builds the
 * app's own diversified, sealed libhades.so for every ABI and adds it to the variant's jniLibs.
 *
 * Requirements, stated openly: the NDK (`android.ndkVersion`) and the SDK CMake package
 * (`cmake;3.22.1` by default) must be installed, and minSdk must be at least 28.
 */
class HadesPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val ext = project.extensions.create("hades", HadesExtension::class.java)
        var applied = false
        project.plugins.withId("com.android.application") {
            applied = true
            configure(project, ext)
        }
        project.afterEvaluate {
            if (!applied) {
                throw GradleException("Hades: apply com.cezila.hades to an Android application module (com.android.application)")
            }
        }
    }

    private fun configure(project: Project, ext: HadesExtension) {
        val components = project.extensions.getByType(ApplicationAndroidComponentsExtension::class.java)
        val testNoSymbolMap = project.providers.gradleProperty("hades.testOnly.noSymbolMap").map { it.toBoolean() }.orElse(false)
        val testUnstripped = project.providers.gradleProperty("hades.testOnly.unstrippedCopy").map { it.toBoolean() }.orElse(false)
        val testPerturb = project.providers.gradleProperty("hades.testOnly.perturbDecrypt").map { it.toBoolean() }.orElse(false)
        val testNoAi = project.providers.gradleProperty("hades.testOnly.noAntiInstrumentation").map { it.toBoolean() }.orElse(false)
        val nativeSha = project.providers.provider { HadesBuildTask.nativeSourcesSha256() }

        components.onVariants { variant ->
            val minSdk = variant.minSdk.apiLevel
            if (minSdk < HadesBuildTask.MIN_SDK) {
                throw GradleException("Hades: variant ${variant.name} has minSdk $minSdk; libhades.so needs minSdk >= ${HadesBuildTask.MIN_SDK}")
            }
            val release = !variant.debuggable
            val name = variant.name.replaceFirstChar { it.uppercase() }
            val task = project.tasks.register("hadesBuild$name", HadesBuildTask::class.java) { t ->
                t.group = "hades"
                t.description = "Builds and seals the diversified libhades.so of variant ${variant.name}"
                t.rootKeyFile.set(ext.rootKeyFile)
                t.dataSeedFile.set(ext.dataSeedFile)
                t.codeSeedFile.set(ext.codeSeedFile)
                t.exampleSecrets.set(ext.example)
                t.release.set(release)
                t.abis.set(ext.abis.map { if (release) it else (it + "x86_64").distinct() })
                t.minSdk.set(minSdk)
                t.nativeSourcesSha256.set(nativeSha)
                t.testNoSymbolMap.set(testNoSymbolMap)
                t.testUnstrippedCopy.set(testUnstripped)
                t.testPerturbDecrypt.set(testPerturb)
                t.testNoAntiInstrumentation.set(testNoAi)
                t.projectRootDir.set(project.rootProject.layout.projectDirectory)
                t.ndkDir.set(components.sdkComponents.ndkDirectory)
                t.sdkDir.set(components.sdkComponents.sdkDirectory)
                t.cmakeVersion.set(ext.cmakeVersion)
                t.workDir.set(project.layout.buildDirectory.dir("hades/${variant.name}"))
                t.outputDir.set(project.layout.buildDirectory.dir("generated/hades/${variant.name}/jniLibs"))
                t.envDomDir.set(project.layout.buildDirectory.dir("generated/hades/${variant.name}/assets"))
            }
            val jniLibs = variant.sources.jniLibs
                ?: throw GradleException("Hades: variant ${variant.name} has no jniLibs source set")
            jniLibs.addGeneratedSourceDirectory(task, HadesBuildTask::outputDir)
            // env_dom.bin as an app asset (present only under exampleSecrets(); see HadesBuildTask).
            variant.sources.assets
                ?.addGeneratedSourceDirectory(task, HadesBuildTask::envDomDir)
        }
    }
}
