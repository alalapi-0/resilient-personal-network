import AppKit
import Foundation

// The project passes one URI on a private pipe. Do not send these values to logs or argv.
let input = FileHandle.standardInput.readDataToEndOfFile()
guard input.count > 0, input.count < 8192,
      let text = String(data: input, encoding: .utf8),
      !text.contains("\n"), let url = URL(string: text),
      let scheme = url.scheme, ["vless", "shadowrocket"].contains(scheme),
      let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.liguangming.Shadowrocket"),
      Bundle(url: app)?.bundleIdentifier == "com.liguangming.Shadowrocket" else { exit(1) }
let config = NSWorkspace.OpenConfiguration()
config.activates = false
config.createsNewApplicationInstance = false
NSWorkspace.shared.open([url], withApplicationAt: app, configuration: config) { process, error in
    exit(error == nil && process?.bundleIdentifier == "com.liguangming.Shadowrocket" ? 0 : 2)
}
_ = Timer.scheduledTimer(withTimeInterval: 8, repeats: false) { _ in exit(3) }
RunLoop.main.run()
