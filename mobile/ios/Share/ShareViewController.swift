import UIKit
import UniformTypeIdentifiers

/// "Share to ETIS" from Messages, WhatsApp, Mail or Safari. It fills the form; nothing is sent before Check.
@objc(ShareViewController)
final class ShareViewController: EtisViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        let providers = (extensionContext?.inputItems as? [NSExtensionItem] ?? []).flatMap { $0.attachments ?? [] }
        Task { @MainActor in
            var parts: [String] = []
            for provider in providers {
                for type in [UTType.plainText, UTType.url] where provider.hasItemConformingToTypeIdentifier(type.identifier) {
                    let item = try? await provider.loadItem(forTypeIdentifier: type.identifier)
                    if let text = item as? String ?? (item as? URL)?.absoluteString, !parts.contains(text) { parts.append(text) }
                    break
                }
            }
            if !parts.isEmpty { share(parts.joined(separator: "\n")) }
        }
    }
}
