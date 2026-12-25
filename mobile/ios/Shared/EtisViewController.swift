import UIKit
import WebKit

/// Shows the bundled interface. The web view has no network access; PcClient talks to the paired PC.
class EtisViewController: UIViewController, WKNavigationDelegate, WKScriptMessageHandler, WKURLSchemeHandler {
    private var web: WKWebView!
    private var shared: String?
    private static let files = ["index.html": "text/html", "app.css": "text/css", "app.js": "text/javascript", "strings.js": "text/javascript"]

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 14 / 255, green: 26 / 255, blue: 58 / 255, alpha: 1)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.setURLSchemeHandler(self, forURLScheme: "etis")
        configuration.userContentController.add(WeakHandler(self), name: "etis")
        web = WKWebView(frame: view.bounds, configuration: configuration)
        web.navigationDelegate = self
        web.isOpaque = false
        web.backgroundColor = .clear
        web.scrollView.contentInsetAdjustmentBehavior = .never
        web.allowsLinkPreview = false
        web.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(web)
        NSLayoutConstraint.activate([web.topAnchor.constraint(equalTo: view.topAnchor), web.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: view.trailingAnchor), web.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor)])
        web.load(URLRequest(url: URL(string: "etis://app/index.html")!))
    }

    func share(_ text: String) {
        shared = String(text.prefix(5000))
        web?.evaluateJavaScript("window.etisShared && window.etisShared()")
    }

    // MARK: Bundled files only

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        let name = task.request.url?.lastPathComponent ?? ""
        guard let type = Self.files[name], let file = Bundle.main.url(forResource: name, withExtension: nil, subdirectory: "Web"),
              let data = try? Data(contentsOf: file), let url = task.request.url,
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "\(type); charset=utf-8"]) else {
            task.didFailWithError(URLError(.fileDoesNotExist)); return
        }
        task.didReceive(response); task.didReceive(data); task.didFinish()
    }
    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) { }
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        action.request.url?.absoluteString == "etis://app/index.html" ? .allow : .cancel
    }

    // MARK: Requests from the interface

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let text = message.body as? String, let request = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any],
              let id = request["id"] as? Int, let method = request["method"] as? String else { return }
        let args = request["args"] as? [String: Any] ?? [:]
        Task { @MainActor in
            var answer: [String: Any]
            do { answer = ["ok": true, "value": try await handle(method, args)]
            } catch {
                let code = (error as? Failure)?.code ?? "service_unavailable"
                if code == "not_paired" { SecureStore.forget() }
                answer = ["ok": false, "error": code]
            }
            guard let data = try? JSONSerialization.data(withJSONObject: answer) else { return }
            _ = try? await web.evaluateJavaScript("window.etisReply(\(id), \(String(decoding: data, as: UTF8.self))); true")
        }
    }

    @MainActor private func handle(_ method: String, _ args: [String: Any]) async throws -> Any {
        func text(_ name: String) -> String { args[name] as? String ?? "" }
        switch method {
        case "state":
            let saved = SecureStore.get("language")
            let language = saved.isEmpty ? (Locale.preferredLanguages.first?.hasPrefix("ar") == true ? "ar" : "en") : saved
            return ["paired": !SecureStore.get("token").isEmpty, "address": SecureStore.get("address"), "language": language] as [String: Any]
        case "language": try SecureStore.put("language", text("language") == "en" ? "en" : "ar")
        case "shared": defer { shared = nil }; return shared ?? NSNull()
        case "pair":
            guard let address = PairingCode.address(text("address")) else { throw Failure(code: "bad_address") }
            guard PairingCode.valid(text("code")) else { throw Failure(code: "bad_code") }
            let result = try await PcClient.pair(address: address, code: text("code"))
            try SecureStore.put("address", address); try SecureStore.put("pin", result.pin); try SecureStore.put("token", result.token)
        case "address":
            guard let address = PairingCode.address(text("address")) else { throw Failure(code: "bad_address") }
            _ = try await PcClient.request(address: address, pin: SecureStore.get("pin"), token: SecureStore.get("token"), "GET", "/phone/v1/status")
            try SecureStore.put("address", address)
        case "check":
            return try await PcClient.request(address: SecureStore.get("address"), pin: SecureStore.get("pin"), token: SecureStore.get("token"), "POST", "/phone/v1/analyze", args)
        case "forget": SecureStore.forget()
        default: throw Failure(code: "service_unavailable")
        }
        return NSNull()
    }
}

/// WKUserContentController keeps its handler alive; this breaks the circle.
private final class WeakHandler: NSObject, WKScriptMessageHandler {
    weak var target: EtisViewController?
    init(_ target: EtisViewController) { self.target = target }
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) { target?.userContentController(controller, didReceive: message) }
}
