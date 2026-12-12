// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "CheryVehicleSDK", platforms: [.iOS(.v15), .macOS(.v12), .watchOS(.v8)],
  products: [
    .library(name: "CheryVehicleSDK", targets: ["CheryVehicleSDK"]),
  ],
  targets: [
    .target(
      name: "CheryVehicleSDK", path: "apple/Sources/CheryVehicleSDK",
      resources: [.copy("protocol_defaults.json"), .copy("stsp_defaults.json"), .copy("control_catalog.json")]),
    .testTarget(
      name: "CheryVehicleSDKTests", dependencies: ["CheryVehicleSDK"],
      path: "apple/Tests/CheryVehicleSDKTests", resources: [.copy("control_vectors.json"), .copy("zhiyun_vectors.json"), .copy("energy_vectors.json"), .copy("zhiyun_response_vectors.json"), .copy("vehicle_capability_vectors.json"), .copy("qq_login_vectors.json"), .copy("stsp_vectors.json"), .copy("stsp_common_vectors.json"), .copy("stsp_feature_vectors.json"), .copy("vehicle_health_vectors.json"), .copy("slider_vectors.json"), .copy("slider_lightweight_vectors.json"), .copy("jetour_stsp_vectors.json"), .copy("jetour_ntsp_vectors.json")]),
  ])
