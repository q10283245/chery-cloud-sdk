plugins {
    id("com.android.library") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.20"
    id("maven-publish")
}
group = "io.github.q10283245"
version = "0.17.2"
android {
    namespace = "io.github.cheryvehiclesdk"
    compileSdk = 35
    defaultConfig { minSdk = 26 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    sourceSets["main"].assets.srcDir("src/main/assets")
    publishing { singleVariant("release") { withSourcesJar() } }
}
dependencies {
    implementation("androidx.webkit:webkit:1.12.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
afterEvaluate { publishing { publications { create<MavenPublication>("release") { from(components["release"]); artifactId = "chery-vehicle-sdk-android" } } } }
