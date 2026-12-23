plugins {
    id("java")
    id("eclipse")
    id("org.sonarqube") version "7.6.0.18749"
    id("com.diffplug.spotless") version "6.25.0"
}

spotless {
    java {
        target("gnm-app/src/**/*.java")
        googleJavaFormat("1.24.0").aosp()
        removeUnusedImports()
    }
}

allprojects {
    apply(plugin = "eclipse")
    repositories {
        mavenCentral()
    }
}

val resolvedSonarToken: String = System.getenv("SONAR_TOKEN")
    ?: System.getenv("SONAR_IO_TOKEN")
    ?: (project.findProperty("sonar.token") as? String)
    ?: run {
        val envFile = rootProject.file(".env")
        if (envFile.exists()) {
            envFile.readLines()
                .firstOrNull { it.trim().startsWith("SONAR_TOKEN=") || it.trim().startsWith("SONAR_IO_TOKEN=") }
                ?.substringAfter("=")
                ?.trim()
        } else null
    }
    ?: ""

val resolvedSonarOrg: String = System.getenv("SONAR_ORGANIZATION")
    ?: run {
        val envFile = rootProject.file(".env")
        if (envFile.exists()) {
            envFile.readLines()
                .firstOrNull { it.trim().startsWith("SONAR_ORGANIZATION=") }
                ?.substringAfter("=")
                ?.trim()
        } else null
    }
    ?: "skoczo-github"

val resolvedGitBranch: String = System.getenv("GITHUB_HEAD_REF")
    ?: System.getenv("GITHUB_REF_NAME")
    ?: (project.findProperty("sonar.branch.name") as? String)
    ?: run {
        try {
            val p = ProcessBuilder("git", "branch", "--show-current").start()
            val branch = p.inputStream.bufferedReader().readText().trim()
            if (p.waitFor() == 0 && branch.isNotBlank()) branch else null
        } catch (_: Exception) {
            null
        }
    }
    ?: ""

val sharedCoverageExclusions = listOf(
    "frontend/**",
    "**/model/**",
    "**/dto/**",
    "**/auth/AccessGrant.java",
    "**/auth/DeviceGroup.java",
    "**/auth/DeviceGroupMember.java",
    "**/audit/AuditEvent.java",
    "**/analytics/DeviceUptimeDaily.java",
    "**/pkgmgmt/**/Device*.java",
    "**/pkgmgmt/**/PatchJob.java",
    "**/pkgmgmt/**/PatchJobLog.java",
    "**/pkgmgmt/**/OsProfile.java",
    "**/pkgmgmt/**/VulnerabilityAdvisory.java",
    "**/pkgmgmt/**/VulnerabilityAffectedPackage.java",
    "**/pkgmgmt/**/VulnerabilitySyncStatus.java",
    "**/discovery/**",
    "**/fingerprint/probes/**",
    "**/resource/TerminalWebSocket.java",
    "**/service/TerminalSessionManager.java",
    "**/ports/MinaSshConnector.java",
    "**/ports/QuarkusApplicationRestarter.java"
).joinToString(",")

sonar {
    properties {
        property("sonar.host.url", System.getenv("SONAR_HOST_URL") ?: "https://sonarcloud.io")
        property("sonar.organization", resolvedSonarOrg)
        property("sonar.projectKey", System.getenv("SONAR_PROJECT_KEY") ?: "skoczo_LanAlmanac")
        property("sonar.projectName", "GreatNetworkManager (LanAlmanac)")
        property("sonar.token", resolvedSonarToken)
        if (resolvedGitBranch.isNotBlank() && resolvedGitBranch != "master" && resolvedGitBranch != "main") {
            property("sonar.branch.name", resolvedGitBranch)
        }
        property("sonar.sources", "frontend/src")
        property("sonar.java.binaries", "${rootProject.projectDir}/gnm-app/build/classes/java/main")
        property("sonar.qualitygate.wait", System.getenv("SONAR_WAIT_QUALITY_GATE") ?: "false")
        property("sonar.coverage.jacoco.xmlReportPaths", "${rootProject.projectDir}/gnm-app/build/jacoco-report/jacoco.xml,${rootProject.projectDir}/gnm-app/build/reports/jacoco/test/jacocoTestReport.xml")
        property("sonar.javascript.lcov.reportPaths", "${rootProject.projectDir}/frontend/coverage/lcov.info")
        property("sonar.exclusions", "**/node_modules/**,**/build/**,**/dist/**,**/test-results/**")
        property("sonar.coverage.exclusions", sharedCoverageExclusions)
    }
}

project(":gnm-app") {
    sonar {
        properties {
            property("sonar.java.binaries", "${project.layout.buildDirectory.asFile.get()}/classes/java/main")
            property(
                "sonar.coverage.jacoco.xmlReportPaths",
                "${project.layout.buildDirectory.asFile.get()}/jacoco-report/jacoco.xml,${project.layout.buildDirectory.asFile.get()}/reports/jacoco/test/jacocoTestReport.xml"
            )
            property("sonar.coverage.exclusions", sharedCoverageExclusions)
        }
    }
}

tasks.named("sonar") {
    dependsOn(":gnm-app:test", ":gnm-app:jacocoTestReport")
}

tasks.register("detectBackendIssues") {
    group = "verification"
    description = "Scans backend Java code using SonarCloud (and Javac compiler warnings)."
    dependsOn(":gnm-app:compileJava")
    if (resolvedSonarToken.isNotBlank()) {
        dependsOn("sonar")
    }
    
    doLast {
        println("\n==================================================")
        println("       BACKEND ISSUE SCANNER (SonarCloud / Javac) ")
        println("==================================================")
        
        if (resolvedSonarToken.isNotBlank()) {
            println("--> SONAR_TOKEN detected. SonarCloud static analysis executed successfully.")
        } else {
            println("NOTE: SONAR_TOKEN is not set. Local Java compilation warnings checked.")
            println("To send report to SonarCloud, export SONAR_TOKEN=<your-token> or run:")
            println("  ./gradlew sonar -Dsonar.token=<your-token>")
        }
        
        println("--------------------------------------------------")
        println("SUCCESS: Backend build and verification completed!")
        println("==================================================\n")
    }
}

tasks.register("detectFrontendIssues", Exec::class) {
    group = "verification"
    description = "Scans frontend (React/TypeScript) code for type errors, linter issues, and unused exports."
    workingDir = file("frontend")
    
    commandLine("bash", "-c", """
        echo ""
        echo "=================================================="
        echo "       FRONTEND ISSUE & DEAD CODE SCANNER         "
        echo "=================================================="
        echo "--> Running TypeScript type check..."
        npx tsc -b || true
        
        echo ""
        echo "--> Running ESLint check..."
        npx eslint . || true
        
        echo ""
        echo "--> Running Unused File / Dead Code Scanner..."
        npx -y unimported || true
        
        echo "=================================================="
        echo "Frontend scan completed!"
        echo "=================================================="
        echo ""
    """.trimIndent())
}

tasks.register("detectAllIssues") {
    group = "verification"
    description = "Runs issue detection scans on both backend and frontend."
    dependsOn("detectBackendIssues", "detectFrontendIssues")
}


