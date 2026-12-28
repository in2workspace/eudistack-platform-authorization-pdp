// A project without Spring or Reactor that consumes the published library.
plugins {
    application
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

repositories {
    // Where `./gradlew publishToMavenLocal` leaves the library. GitHub Packages asks for a token even for a
    // public package, so it is only added when there is one.
    mavenLocal()
    mavenCentral()
    if (System.getenv("GITHUB_TOKEN") != null) {
        maven {
            url = uri("https://maven.pkg.github.com/in2workspace/eudistack-platform-authorization-pdp")
            credentials {
                username = System.getenv("GITHUB_ACTOR")
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
}

dependencies {
    implementation("com.eudistack:authorization-pdp:1.0.0")
    runtimeOnly("org.slf4j:slf4j-simple:2.0.17")
    implementation("org.slf4j:slf4j-api:2.0.17")
}

application {
    mainClass = "sample.Main"
}
