import MapKit
import SwiftUI

// MARK: - Dark-Mode Exit Location Map Card (iOS 16+ MapKit)

private struct ExitMapPin: Identifiable {
    let id: String
    let coordinate: CLLocationCoordinate2D
}

@MainActor
enum ExitLocationCoordinateResolver {
    static func resolve(from result: ExitIPResult) -> (coordinate: CLLocationCoordinate2D, label: String)? {
        let city = result.city?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let country = result.country?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        let locationLabel: String = {
            if !city.isEmpty && !country.isEmpty && city.caseInsensitiveCompare(country) != .orderedSame {
                return "\(city), \(country)"
            }
            if !country.isEmpty { return country }
            if !city.isEmpty { return city }
            return result.ip
        }()

        if let lat = result.latitude,
           let lon = result.longitude,
           lat.isFinite,
           lon.isFinite,
           (-90.0...90.0).contains(lat),
           (-180.0...180.0).contains(lon),
           (abs(lat) > 0.001 || abs(lon) > 0.001)
        {
            return (CLLocationCoordinate2D(latitude: lat, longitude: lon), locationLabel)
        }

        if let rawCode = result.countryCode {
            let code = rawCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            if !code.isEmpty, let pair = fallbackByCode[code] {
                return (CLLocationCoordinate2D(latitude: pair.0, longitude: pair.1), locationLabel)
            }
        }

        let normalizedCountry = country.lowercased()
        if !normalizedCountry.isEmpty,
           let pair = fallbackByName.first(where: { normalizedCountry.contains($0.key) })?.value
        {
            return (CLLocationCoordinate2D(latitude: pair.0, longitude: pair.1), locationLabel)
        }

        return nil
    }

    private static let fallbackByCode: [String: (Double, Double)] = [
        "SG": (1.3521, 103.8198),
        "JP": (35.6762, 139.6503),
        "HK": (22.3193, 114.1694),
        "TW": (25.0330, 121.5654),
        "KR": (37.5665, 126.9780),
        "KH": (11.5564, 104.9282),
        "VN": (10.8231, 106.6297),
        "TH": (13.7563, 100.5018),
        "MY": (3.1390, 101.6869),
        "ID": (-6.2088, 106.8456),
        "PH": (14.5995, 120.9842),
        "US": (37.7749, -122.4194),
        "CA": (43.6532, -79.3832),
        "GB": (51.5074, -0.1278),
        "UK": (51.5074, -0.1278),
        "DE": (50.1109, 8.6821),
        "NL": (52.3676, 4.9041),
        "FR": (48.8566, 2.3522),
        "CH": (47.3769, 8.5417),
        "SE": (59.3293, 18.0686),
        "FI": (60.1699, 24.9384),
        "AU": (-33.8688, 151.2093),
        "IN": (19.0760, 72.8777),
        "AE": (25.2048, 55.2708),
        "TR": (41.0082, 28.9784),
        "RU": (55.7558, 37.6173),
        "BR": (-23.5505, -46.6333),
        "PL": (52.2297, 21.0122),
        "IT": (45.4642, 9.1900),
        "ES": (40.4168, -3.7038),
        "IE": (53.3498, -6.2603),
    ]

    private static let fallbackByName: [(key: String, value: (Double, Double))] = [
        ("singapore", (1.3521, 103.8198)),
        ("japan", (35.6762, 139.6503)),
        ("hong kong", (22.3193, 114.1694)),
        ("taiwan", (25.0330, 121.5654)),
        ("korea", (37.5665, 126.9780)),
        ("cambodia", (11.5564, 104.9282)),
        ("vietnam", (10.8231, 106.6297)),
        ("thailand", (13.7563, 100.5018)),
        ("malaysia", (3.1390, 101.6869)),
        ("indonesia", (-6.2088, 106.8456)),
        ("united states", (37.7749, -122.4194)),
        ("canada", (43.6532, -79.3832)),
        ("united kingdom", (51.5074, -0.1278)),
        ("germany", (50.1109, 8.6821)),
        ("netherlands", (52.3676, 4.9041)),
        ("france", (48.8566, 2.3522)),
        ("switzerland", (47.3769, 8.5417)),
        ("australia", (-33.8688, 151.2093)),
        ("india", (19.0760, 72.8777)),
        ("emirates", (25.2048, 55.2708)),
    ]
}

struct ExitLocationMapCard: View {
    let result: ExitIPResult
    let coordinate: CLLocationCoordinate2D
    let placeLabel: String
    let accent: Color
    let isPowerSaving: Bool

    @State private var region: MKCoordinateRegion
    @State private var pulseActive = false

    private var coordinateKey: String {
        String(format: "%.3f,%.3f", coordinate.latitude, coordinate.longitude)
    }

    init(
        result: ExitIPResult,
        coordinate: CLLocationCoordinate2D,
        placeLabel: String,
        accent: Color,
        isPowerSaving: Bool
    ) {
        self.result = result
        self.coordinate = coordinate
        self.placeLabel = placeLabel
        self.accent = accent
        self.isPowerSaving = isPowerSaving
        _region = State(initialValue: MKCoordinateRegion(
            center: coordinate,
            span: MKCoordinateSpan(latitudeDelta: 6.5, longitudeDelta: 6.5)
        ))
    }

    var body: some View {
        let pin = ExitMapPin(id: coordinateKey, coordinate: coordinate)
        let pulseCyan = Color(red: 0.145, green: 0.788, blue: 0.973)

        ZStack(alignment: .bottomLeading) {
            Map(coordinateRegion: $region, interactionModes: [], annotationItems: [pin]) { item in
                MapAnnotation(coordinate: item.coordinate) {
                    ZStack {
                        Circle()
                            .fill(pulseCyan.opacity(pulseActive ? 0.12 : 0.34))
                            .frame(width: pulseActive ? 42 : 20, height: pulseActive ? 42 : 20)
                        Circle()
                            .fill(pulseCyan)
                            .frame(width: 11, height: 11)
                            .overlay(Circle().stroke(Color.white, lineWidth: 2))
                            .shadow(color: pulseCyan, radius: 6)
                    }
                }
            }
            .environment(\.colorScheme, .dark)
            .allowsHitTesting(false)
            .frame(height: 132)

            LinearGradient(
                colors: [Color.black.opacity(0.0), Color.black.opacity(0.72)],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 64)
            .allowsHitTesting(false)

            HStack(spacing: 8) {
                Circle()
                    .fill(pulseCyan)
                    .frame(width: 7, height: 7)
                    .shadow(color: pulseCyan, radius: 4)
                VStack(alignment: .leading, spacing: 1) {
                    Text(placeLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.white)
                        .lineLimit(1)
                    if let isp = result.isp, !isp.isEmpty {
                        Text(isp)
                            .font(.caption2)
                            .foregroundStyle(Color.white.opacity(0.78))
                            .lineLimit(1)
                    }
                }
                Spacer()
                Text("Exit Location")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(pulseCyan)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.black.opacity(0.55), in: Capsule())
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
        }
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(accent.opacity(0.35), lineWidth: 1)
        )
        .onAppear {
            updatePulse()
        }
        .onChange(of: isPowerSaving) { _ in
            updatePulse()
        }
        .onChange(of: coordinateKey) { _ in
            withAnimation(.easeInOut(duration: 0.35)) {
                region = MKCoordinateRegion(
                    center: coordinate,
                    span: MKCoordinateSpan(latitudeDelta: 6.5, longitudeDelta: 6.5)
                )
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(String(localized: "Exit Location"))
        .accessibilityValue("\(placeLabel), \(result.ip)")
    }

    private func updatePulse() {
        if isPowerSaving {
            withAnimation(.easeOut(duration: 0.2)) {
                pulseActive = false
            }
        } else {
            withAnimation(.easeInOut(duration: 1.5).repeatForever(autoreverses: true)) {
                pulseActive = true
            }
        }
    }
}
