// Authorization decision library (EUD-428). Pure Java: its only runtime dependencies are Jackson YAML and SLF4J.
plugins {
    `java-library`
    `maven-publish`
    jacoco
    checkstyle
}

group = "com.eudistack"
version = "1.0.0"

val jacksonVersion = "2.21.10"
val slf4jVersion = "2.0.17"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
    withSourcesJar()
    withJavadocJar()
}

repositories {
    mavenCentral()
}

dependencies {
    implementation(platform("com.fasterxml.jackson:jackson-bom:$jacksonVersion"))
    implementation("com.fasterxml.jackson.core:jackson-databind")
    implementation("com.fasterxml.jackson.dataformat:jackson-dataformat-yaml")
    implementation("org.slf4j:slf4j-api:$slf4jVersion")

    testImplementation(platform("org.junit:junit-bom:5.12.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core:3.27.7")
    testImplementation("com.tngtech.archunit:archunit-junit5:1.4.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testRuntimeOnly("org.slf4j:slf4j-simple:$slf4jVersion")
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf("-parameters", "-Xlint:all", "-Werror"))
}

tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:all,-missing", true)
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    // The common cases are data of the repository, not test resources: the runner reads them from here.
    systemProperty("conformance.dir", layout.projectDirectory.dir("conformance").asFile.absolutePath)
    finalizedBy(tasks.jacocoTestReport)
}

jacoco {
    toolVersion = "0.8.14"
}

tasks.jacocoTestReport {
    reports {
        xml.required = true
    }
}

tasks.jacocoTestCoverageVerification {
    violationRules {
        rule {
            limit {
                minimum = "0.80".toBigDecimal()
            }
        }
    }
}

tasks.named("check") {
    dependsOn(tasks.jacocoTestCoverageVerification)
}

checkstyle {
    toolVersion = "10.20.1"
    configFile = file("config/checkstyle/checkstyle.xml")
    maxWarnings = 0
}

// The common cases, in a language-neutral format, for engines that do not use this library (the Workspace).
val conformanceZip = tasks.register<Zip>("conformanceZip") {
    archiveClassifier = "conformance"
    from("conformance")
}

// `publishToMavenLocal` leaves the artifacts on this machine; `publish` uploads them to GitHub Packages, which
// only the Publish workflow does, on a release tag.
publishing {
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/in2workspace/eudistack-platform-authorization-pdp")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
    publications {
        create<MavenPublication>("library") {
            from(components["java"])
            artifact(conformanceZip)
            pom {
                name = "EUDIStack authorization PDP"
                description = "Decides what a caller may do from its powers and the platform action matrix."
                url = "https://github.com/in2workspace/eudistack-platform-authorization-pdp"
                licenses {
                    license {
                        name = "The Apache License, Version 2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0.txt"
                    }
                }
                scm {
                    url = "https://github.com/in2workspace/eudistack-platform-authorization-pdp"
                    connection = "scm:git:https://github.com/in2workspace/eudistack-platform-authorization-pdp.git"
                }
            }
        }
    }
}
