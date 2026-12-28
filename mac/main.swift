// Lanscape.app: a thin AppKit/WebKit shell around the Node server in server.mjs.
// It starts the server (or adopts one already running), shows it in a window,
// and keeps a menu bar item with live throughput and a pause/resume control.
import Cocoa
import WebKit

let PORT = 4177
let BASE_URL = "http://127.0.0.1:\(PORT)"

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var window: NSWindow!
    var webView: WKWebView!
    var statusItem: NSStatusItem!
    var serverProcess: Process?
    var weStartedServer = false
    var statusTimer: Timer?
    var capturePaused = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupStatusItem()
        setupWindow()
        checkOrStartServer()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    // Closing the window just hides it; the server and menu bar item keep running.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        if weStartedServer, let p = serverProcess, p.isRunning {
            p.terminate()
        }
    }

    // MARK: Window

    func setupWindow() {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1240, height: 880),
                           styleMask: [.titled, .closable, .miniaturizable, .resizable],
                           backing: .buffered, defer: false)
        window.title = "Lanscape"
        window.minSize = NSSize(width: 860, height: 600)
        window.center()
        window.delegate = self
        window.isReleasedWhenClosed = false

        let config = WKWebViewConfiguration()
        webView = WKWebView(frame: window.contentView!.bounds, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.setValue(false, forKey: "drawsBackground")
        window.contentView!.addSubview(webView)

        showMessage("Starting Lanscape\u{2026}")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func showMessage(_ text: String, isError: Bool = false) {
        let color = isError ? "#e5484d" : "#8b93a1"
        webView.loadHTMLString("""
        <html><body style="margin:0;background:#14181d;color:\(color);\
        font:14px -apple-system,system-ui;display:flex;align-items:center;\
        justify-content:center;height:100vh;text-align:center;padding:40px;\
        box-sizing:border-box;">\(text)</body></html>
        """, baseURL: nil)
    }

    // MARK: Menu bar

    func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            let image = NSImage(systemSymbolName: "network", accessibilityDescription: "Lanscape")
            image?.isTemplate = true
            button.image = image
        }
        let menu = NSMenu()
        menu.addItem(withTitle: "Open Lanscape", action: #selector(openWindow), keyEquivalent: "")
        menu.addItem(NSMenuItem.separator())
        let pause = NSMenuItem(title: "Pause Capture", action: #selector(toggleCapture), keyEquivalent: "")
        pause.tag = 100
        menu.addItem(pause)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Quit Lanscape", action: #selector(quitApp), keyEquivalent: "q")
        for item in menu.items { item.target = self }
        statusItem.menu = menu
    }

    @objc func openWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func toggleCapture() {
        let goingTo = capturePaused ? "start" : "stop"
        postJSON(path: "/api/capture", body: ["action": goingTo]) { [weak self] ok in
            guard let self = self, ok else { return }
            self.capturePaused.toggle()
            DispatchQueue.main.async {
                self.statusItem.menu?.item(withTag: 100)?.title =
                    self.capturePaused ? "Resume Capture" : "Pause Capture"
            }
        }
    }

    @objc func quitApp() {
        NSApp.terminate(nil)
    }

    // MARK: Server lifecycle

    func checkOrStartServer() {
        probe { [weak self] alive in
            guard let self = self else { return }
            if alive { self.onServerReady() } else { self.startServer() }
        }
    }

    func probe(_ completion: @escaping (Bool) -> Void) {
        var req = URLRequest(url: URL(string: BASE_URL + "/api/state")!)
        req.timeoutInterval = 1.5
        URLSession.shared.dataTask(with: req) { _, response, _ in
            let ok = (response as? HTTPURLResponse)?.statusCode == 200
            DispatchQueue.main.async { completion(ok) }
        }.resume()
    }

    func startServer() {
        guard let resourceURL = Bundle.main.resourceURL else {
            showMessage("Couldn't find Lanscape's bundled files.", isError: true)
            return
        }
        let projectDir = resourceURL.appendingPathComponent("lanscape")
        guard FileManager.default.fileExists(atPath: projectDir.appendingPathComponent("server.mjs").path) else {
            showMessage("Lanscape's server.mjs is missing from the app bundle.", isError: true)
            return
        }

        let supportDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Lanscape")
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)

        let process = Process()
        // A login shell so the user's own PATH (nvm/volta/homebrew node) resolves "node",
        // exactly as if they'd run this command in Terminal themselves.
        process.executableURL = URL(fileURLWithPath: "/bin/zsh")
        process.arguments = ["-l", "-c", "exec node server.mjs"]
        process.currentDirectoryURL = projectDir
        var env = ProcessInfo.processInfo.environment
        env["PORT"] = String(PORT)
        env["LANSCAPE_DATA"] = supportDir.path
        process.environment = env
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        process.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                guard let self = self, self.serverProcess === proc else { return }
                self.serverProcess = nil
                if proc.terminationStatus != 0 {
                    self.showMessage("Lanscape's server stopped unexpectedly (exit code \(proc.terminationStatus)).", isError: true)
                }
            }
        }

        do {
            try process.run()
            serverProcess = process
            weStartedServer = true
            waitForServer(attempt: 0)
        } catch {
            showMessage("Couldn't start Lanscape: \(error.localizedDescription)", isError: true)
        }
    }

    func waitForServer(attempt: Int) {
        if attempt > 60 { // ~18s
            showMessage("Lanscape's server didn't start in time. Make sure Node.js 20+ is installed and on your PATH.", isError: true)
            return
        }
        probe { [weak self] alive in
            guard let self = self else { return }
            if alive {
                self.onServerReady()
            } else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { self.waitForServer(attempt: attempt + 1) }
            }
        }
    }

    func onServerReady() {
        webView.load(URLRequest(url: URL(string: BASE_URL)!))
        startStatusPolling()
    }

    // MARK: Menu bar throughput

    func startStatusPolling() {
        statusTimer?.invalidate()
        statusTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in self?.pollStatus() }
        statusTimer?.fire()
    }

    func pollStatus() {
        URLSession.shared.dataTask(with: URL(string: BASE_URL + "/api/state")!) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let rates = json["rates"] as? [[Double]] ?? []
            let down = (rates.last?.count ?? 0) > 1 ? rates.last![1] : 0
            DispatchQueue.main.async { self.statusItem.button?.title = "  " + Self.formatRate(down) }
        }.resume()
    }

    static func formatRate(_ bytesPerSec: Double) -> String {
        let bits = bytesPerSec * 8
        if bits < 1000 { return "\(Int(bits)) b/s" }
        if bits < 1_000_000 { return String(format: "%.0f kb/s", bits / 1000) }
        return String(format: "%.1f Mb/s", bits / 1_000_000)
    }

    func postJSON(path: String, body: [String: Any], completion: @escaping (Bool) -> Void) {
        var req = URLRequest(url: URL(string: BASE_URL + path)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("1", forHTTPHeaderField: "x-lanscape")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        URLSession.shared.dataTask(with: req) { _, response, _ in
            completion((response as? HTTPURLResponse)?.statusCode == 200)
        }.resume()
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
