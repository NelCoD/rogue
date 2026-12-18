import Cocoa
import FlutterMacOS
import UniformTypeIdentifiers

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    // Keep the view attached so Flutter can render before the window appears.
    // A missing frame notification must never leave the app invisible.
    alphaValue = 0
    DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
      self?.alphaValue = 1
    }
    let controller = FlutterViewController()
    contentViewController = controller
    setContentSize(NSSize(width: 440, height: 660))
    contentMinSize = NSSize(width: 340, height: 510)
    center()
    RegisterGeneratedPlugins(registry: controller)

    let dialogs = FlutterMethodChannel(
      name: "local.rogue.betty/dialogs",
      binaryMessenger: controller.engine.binaryMessenger)
    dialogs.setMethodCallHandler { [weak self] call, result in
      guard let window = self else { result(nil); return }
      switch call.method {
      case "firstFrame":
        window.alphaValue = 1
        result(nil)
      case "openQR":
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.png, .jpeg]
        panel.beginSheetModal(for: window) { answer in
          result(answer == .OK ? panel.url?.path : nil)
        }
      case "saveLogs":
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.zip]
        panel.nameFieldStringValue = "betty-logs.zip"
        panel.beginSheetModal(for: window) { answer in
          result(answer == .OK ? panel.url?.path : nil)
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    super.awakeFromNib()
  }

  // Keep the engine and its VPN child alive when the red window button is used.
  override func performClose(_ sender: Any?) { orderOut(sender) }
}
