import CoreLocation
import CoreWLAN
import Foundation

// This executable must run through Launch Services from its .app bundle.
// macOS attributes its location authorization to that bundle, not to Streamlit.
final class LocationDelegate: NSObject, CLLocationManagerDelegate {}

func writeResult(_ result: [String: Any], to path: String) {
    do {
        let data = try JSONSerialization.data(withJSONObject: result)
        try data.write(to: URL(fileURLWithPath: path), options: .atomic)
    } catch {
        fputs("Could not write scan result: \(error)\n", stderr)
    }
}

guard CommandLine.arguments.count == 2 else { exit(2) }
let output = CommandLine.arguments[1]
let delegate = LocationDelegate()
let location = CLLocationManager()
location.delegate = delegate
if location.authorizationStatus == .notDetermined {
    location.requestWhenInUseAuthorization()
    let deadline = Date().addingTimeInterval(30)
    while location.authorizationStatus == .notDetermined && Date() < deadline {
        RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.1))
    }
}
guard location.authorizationStatus == .authorizedAlways else {
    writeResult(["error": "macOS chưa cấp Location Services cho WMS WiFi Scanner."], to: output)
    exit(0)
}
guard let wifi = CWWiFiClient.shared().interface() else {
    writeResult(["error": "Không tìm thấy card WiFi trên máy Mac."], to: output)
    exit(0)
}
guard wifi.powerOn() else {
    writeResult(["error": "Card WiFi đang tắt."], to: output)
    exit(0)
}
do {
    let scanned = try wifi.scanForNetworks(withName: nil)
    let networks: [[String: Any]] = scanned.map { network in
        let security = (0...15).filter { value in
            guard let kind = CWSecurity(rawValue: value) else { return false }
            return network.supportsSecurity(kind)
        }
        return [
            "ssid": network.ssid ?? "",
            "bssid": network.bssid ?? "",
            "rssi": network.rssiValue,
            "channel": network.wlanChannel?.channelNumber ?? 0,
            "band": network.wlanChannel?.channelBand.rawValue ?? 0,
            "security": security,
            "ies": network.informationElementData?.base64EncodedString() ?? "",
        ]
    }
    writeResult(["networks": networks], to: output)
} catch {
    writeResult(["error": "CoreWLAN không quét được: \(error)"], to: output)
}
