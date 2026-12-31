import Foundation

/// Curated offline ad / tracker / telemetry domain suffix list.
public enum AdBlockRules {
    public static let domainSuffixes: [String] = [
        "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
        "google-analytics.com", "googletagmanager.com", "googletagservices.com", "2mdn.net",
        "adnxs.com", "adsrvr.org", "advertising.com", "adcolony.com", "applovin.com",
        "unityads.unity3d.com", "ads.unity3d.com", "supersonicads.com", "ironsrc.com", "vungle.com",
        "chartboost.com", "mopub.com", "inmobi.com", "smaato.net", "startapp.com", "tapjoy.com",
        "admob.com", "amazon-adsystem.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
        "scorecardresearch.com", "quantserve.com", "moatads.com", "pubmatic.com", "rubiconproject.com",
        "openx.net", "casalemedia.com", "yieldmo.com", "bidswitch.net", "mathtag.com",
        "facebook-hardware.com", "an.facebook.com", "branch.io", "adjust.com", "appsflyer.com",
        "kochava.com", "singular.net", "flurry.com", "mixpanel.com", "segment.io", "amplitude.com",
        "hotjar.com", "crashlytics.com", "app-measurement.com", "umeng.com", "bugly.qq.com",
        "ads.yahoo.com", "adtech.com", "analytics.yahoo.com", "ads.twitter.com", "ads.tiktok.com",
        "business-api.tiktok.com", "analytics.tiktok.com", "pangle.io", "pangleglobal.com",
    ]

    /// Exit-IP verification endpoints that must never be blocked by AdBlock or AdGuard DoH.
    public static let exitIPProbeDomains: [String] = [
        "speed.cloudflare.com",
        "ipinfo.io",
        "api.ipapi.is",
        "ipwho.is",
        "api.ip.sb",
        "checkip.amazonaws.com",
        "ifconfig.me",
        "api64.ipify.org",
        "api4.ipify.org",
        "api6.ipify.org",
    ]

    /// Returns AdBlock suffixes excluding any domain covered by `allowlist` or `exitIPProbeDomains`.
    public static func effectiveDomainSuffixes(excluding allowlist: [String]) -> [String] {
        let normalizedAllow = allowlist.compactMap(normalizeDomain) + exitIPProbeDomains
        guard !normalizedAllow.isEmpty else { return domainSuffixes }
        return domainSuffixes.filter { suffix in
            !isDomainAllowlisted(suffix, allowlist: normalizedAllow)
        }
    }

    public static func normalizeDomain(_ raw: String) -> String? {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        for prefix in ["full:", "domain:", "keyword:", "regexp:"] {
            if cleaned.hasPrefix(prefix) {
                cleaned = String(cleaned.dropFirst(prefix.count))
            }
        }
        while cleaned.hasPrefix("*.") {
            cleaned.removeFirst(2)
        }
        cleaned = cleaned.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !cleaned.isEmpty,
              !cleaned.contains(where: { $0.isWhitespace || $0 == ":" || $0 == "/" })
        else {
            return nil
        }
        return cleaned
    }

    public static func isDomainAllowlisted(_ domain: String, allowlist: [String]) -> Bool {
        let lower = domain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !lower.isEmpty else { return false }
        for rawEntry in allowlist {
            guard let entry = normalizeDomain(rawEntry) else { continue }
            if lower == entry || lower.hasSuffix("." + entry) {
                return true
            }
        }
        return false
    }
}
