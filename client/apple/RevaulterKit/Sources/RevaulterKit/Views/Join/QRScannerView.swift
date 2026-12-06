#if os(iOS)
import SwiftUI
import VisionKit

/// Scans pairing QR codes with VisionKit's live camera scanner
struct QRScannerView: UIViewControllerRepresentable {
    let onPayload: @MainActor (String) -> Void

    @MainActor
    static var isAvailable: Bool {
        DataScannerViewController.isSupported && DataScannerViewController.isAvailable
    }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        try? scanner.startScanning()
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        context.coordinator.onPayload = onPayload
        if !scanner.isScanning {
            try? scanner.startScanning()
        }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onPayload: onPayload)
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var onPayload: @MainActor (String) -> Void
        private var lastPayload: String?

        init(onPayload: @escaping @MainActor (String) -> Void) {
            self.onPayload = onPayload
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            for item in addedItems {
                guard case .barcode(let barcode) = item, let value = barcode.payloadStringValue else {
                    continue
                }
                let lowered = value.lowercased()
                guard lowered.hasPrefix("revaulter-pair:") || lowered.hasPrefix("revaulter://pair/") else {
                    continue
                }
                // Report each code once, so a code held in view doesn't restart pairing
                guard value != lastPayload else {
                    return
                }
                lastPayload = value
                onPayload(value)
                return
            }
        }
    }
}
#endif
