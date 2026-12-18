import Foundation
import Testing

struct RunnerTests {
  @Test func appContainsVPNHost() {
    let host = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/betty-host")
    #expect(FileManager.default.isExecutableFile(atPath: host.path))
  }
}
