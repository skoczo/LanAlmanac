plugins {
    java
    jacoco
    eclipse
    checkstyle
    pmd
    id("io.quarkus") version "3.38.1"
    id("info.solidsoft.pitest") version "1.19.0"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation(enforcedPlatform("io.quarkus.platform:quarkus-bom:3.38.1"))
    
    // REST API & JSON
    implementation("io.quarkus:quarkus-rest")
    implementation("io.quarkus:quarkus-rest-jackson")
    implementation("io.quarkus:quarkus-hibernate-validator")
    implementation("io.quarkus:quarkus-smallrye-openapi")

    // Health, Metrics & Resilience (Observability & Fault Tolerance)
    implementation("io.quarkus:quarkus-smallrye-health")
    implementation("io.quarkus:quarkus-micrometer-registry-prometheus")
    implementation("io.quarkus:quarkus-smallrye-fault-tolerance")
    implementation("io.quarkus:quarkus-logging-json")
    
    // WebSocket
    implementation("io.quarkus:quarkus-websockets-next")
    
    // Auth & OIDC
    implementation("io.quarkus:quarkus-smallrye-jwt")
    implementation("io.quarkus:quarkus-security-jpa")
    implementation("io.quarkus:quarkus-smallrye-jwt-build")
    implementation("io.quarkus:quarkus-oidc")
    
    // Database & Hibernate
    implementation("io.quarkus:quarkus-hibernate-orm-panache")
    implementation("io.quarkus:quarkus-jdbc-postgresql")
    implementation("io.quarkus:quarkus-flyway")
    
    // Scheduler
    implementation("io.quarkus:quarkus-scheduler")
    
    // Networking (pcap4j)
    implementation("org.pcap4j:pcap4j-core:1.8.2")
    implementation("org.pcap4j:pcap4j-packetfactory-static:1.8.2")
    
    // SNMP support for Network Topology Mapping
    implementation("org.snmp4j:snmp4j:3.13.3")
    
    // Cryptography
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    
    // SSH (Remote Access)
    implementation("org.apache.sshd:sshd-core:2.21.0")
    
    // Testing
    testImplementation("io.quarkus:quarkus-junit5")
    testImplementation("io.quarkus:quarkus-junit5-mockito")
    testImplementation("io.rest-assured:rest-assured")
    testImplementation("io.quarkus:quarkus-test-security")
    testImplementation("io.quarkus:quarkus-jacoco")
    testImplementation("org.testcontainers:testcontainers:1.20.1")
    testImplementation("org.testcontainers:junit-jupiter:1.20.1")
    testImplementation("com.tngtech.archunit:archunit-junit5:1.5.1")
    testImplementation("net.jqwik:jqwik:1.10.2")
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf(
        "-parameters",
        "-Xlint:all",
        "-Xlint:-processing",
        "-Xlint:-options",
        "-Xlint:-serial"
    ))
}

tasks.withType<Test> {
    ignoreFailures = false
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showExceptions = true
        showCauses = true
        showStackTraces = true
    }
    useJUnitPlatform {
        if (!project.hasProperty("includeE2E")) {
            excludeTags("e2e")
        }
        if (!project.hasProperty("includePerf")) {
            excludeTags("perf")
        }
    }
    if (project.hasProperty("perfMaxHeap")) {
        maxHeapSize = project.property("perfMaxHeap").toString()
    }
    if (project.hasProperty("perfMaxCpus")) {
        jvmArgs("-XX:ActiveProcessorCount=" + project.property("perfMaxCpus").toString())
    }
    System.getProperty("gnm.perf.counts")?.let {
        systemProperty("gnm.perf.counts", it)
    }
    finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        csv.required.set(true)
        html.required.set(false)
    }
}

checkstyle {
    toolVersion = "10.21.1"
    configFile = rootProject.file("config/checkstyle/checkstyle.xml")
    isIgnoreFailures = false
    maxWarnings = 0
}

tasks.named<Checkstyle>("checkstyleTest") {
    ignoreFailures = true
}

pmd {
    toolVersion = "7.9.0"
    isConsoleOutput = true
    ruleSetFiles = files(rootProject.file("config/pmd/ruleset.xml"))
    ruleSets = listOf()
    isIgnoreFailures = false
}

tasks.named<Pmd>("pmdTest") {
    ignoreFailures = true
}

pitest {
    junit5PluginVersion.set("1.2.1")
    targetClasses.set(listOf("com.gnm.service.VaultEngine", "com.gnm.auth.PasswordService"))
    targetTests.set(listOf("com.gnm.service.VaultEngineUnitTest", "com.gnm.auth.PasswordServiceUnitTest"))
    threads.set(4)
    outputFormats.set(listOf("HTML", "XML"))
    mutationThreshold.set(60)
    timestampedReports.set(false)
}
