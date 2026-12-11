import Foundation

private final class TestBundleMarker {}

extension Foundation.Bundle {
    /// The test bundle, where SwiftPM's generated `Bundle.module` would point.
    static var module: Bundle { Bundle(for: TestBundleMarker.self) }
}
