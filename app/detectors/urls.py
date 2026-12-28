from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import publicsuffix2
import yaml

from app.detectors.extract import ExtractedItem
from app.schemas import Finding

_LONG_URL_THRESHOLD = 75
_MANY_HYPHENS_THRESHOLD = 3
_MANY_SUBDOMAINS_THRESHOLD = 4  # total labels in host >= 4 (e.g. a.b.c.example)


def _edit_distance_le_one(a: str, b: str) -> bool:
    """Return True if Levenshtein distance between a and b is <= 1 (and a != b)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = sum(1 for ca, cb in zip(a, b) if ca != cb)
        return diffs == 1
    # Ensure a is shorter
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = diffs = 0
    while i < la and j < lb:
        if a[i] != b[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


@dataclass
class UrlEvaluationResult:
    findings: list[Finding]
    worst_link_points: int
    all_links_official: bool


class UrlAnalyzer:
    def __init__(self, config_path: Path) -> None:
        if not config_path.exists():
            raise RuntimeError(f"Domains configuration file not found: {config_path}")

        try:
            raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuntimeError(f"Invalid YAML in domains configuration: {exc}") from exc

        if not isinstance(raw, dict):
            raise RuntimeError("Invalid domains.yaml: expected mapping.")

        self.version: str = str(raw.get("version", "1.0"))
        self.custom_suffixes: tuple[str, ...] = tuple(
            str(item["suffix"]).lower().lstrip(".")
            for item in raw.get("custom_public_suffixes", [])
            if isinstance(item, dict) and "suffix" in item
        )
        self.official_domains: set[str] = {
            str(item["domain"]).lower()
            for item in raw.get("official_domains", [])
            if isinstance(item, dict) and "domain" in item
        }
        self.protected_brands: tuple[str, ...] = tuple(
            str(b).lower() for b in raw.get("protected_brands", [])
        )
        self.shorteners: set[str] = {
            str(item["domain"]).lower()
            for item in raw.get("shorteners", [])
            if isinstance(item, dict) and "domain" in item
        }
        self.risky_endings: tuple[str, ...] = tuple(
            str(item["tld"]).lower()
            for item in raw.get("risky_endings", [])
            if isinstance(item, dict) and "tld" in item
        )
        # Bundled public suffix list (no network calls)
        self._psl = publicsuffix2.PublicSuffixList()

    def get_registrable_domain(self, host: str) -> str:
        host = host.lower().strip(".")
        if not host:
            return ""
        # Handle custom suffixes such as bank.in
        for suffix in self.custom_suffixes:
            if host == suffix:
                return host
            if host.endswith("." + suffix):
                prefix = host[: -(len(suffix) + 1)]
                label = prefix.split(".")[-1]
                return f"{label}.{suffix}"
        sld = self._psl.get_sld(host)
        if sld and "." in sld:
            return sld.lower()
        parts = host.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return host

    def _is_ip_host(self, host: str) -> bool:
        cleaned = host.strip("[]")
        try:
            ipaddress.ip_address(cleaned)
            return True
        except ValueError:
            return False

    def _looks_like_brand_spoof(self, sld_label: str) -> str | None:
        # Normalize common visual substitutions (rn -> m, 0 -> o, 1 -> l/i, vv -> w)
        deobfuscated = (
            sld_label.replace("rn", "m")
            .replace("vv", "w")
            .replace("0", "o")
            .replace("1", "i")
        )
        for brand in self.protected_brands:
            if len(brand) < 4:
                continue
            if deobfuscated == brand and sld_label != brand:
                return brand
            if _edit_distance_le_one(sld_label, brand):
                return brand
        return None

    def analyze_urls(self, url_items: list[ExtractedItem]) -> UrlEvaluationResult:
        findings: list[Finding] = []
        worst_points = 0
        all_official = True

        for item in url_items:
            raw_url = item.value
            has_http_scheme = raw_url.lower().startswith("http://")
            parse_target = raw_url if "://" in raw_url else f"http://{raw_url}"
            parsed = urlparse(parse_target)

            netloc = parsed.netloc
            has_at_userinfo = "@" in netloc
            host_part = netloc.split("@")[-1]
            # Strip port if present
            if ":" in host_part and not host_part.startswith("["):
                host_part = host_part.split(":")[0]
            host = host_part.lower().strip(".")
            path = (parsed.path or "").lower()

            reg_domain = self.get_registrable_domain(host)
            is_official = reg_domain in self.official_domains or host in self.official_domains
            if not is_official:
                all_official = False

            link_points = 0

            # U-01: Direct APK download
            if path.endswith(".apk"):
                pts = 40
                link_points += pts
                findings.append(
                    Finding(
                        id="U-01",
                        group="url",
                        points=pts,
                        matched_text=raw_url,
                        start=item.start,
                        end=item.end,
                        reason="Link points directly to an Android app (.apk) download.",
                        advice="Never install APK files from links in messages.",
                        category="Phishing",
                    )
                )

            # U-05: @ hiding the real host
            if has_at_userinfo:
                pts = 30
                link_points += pts
                findings.append(
                    Finding(
                        id="U-05",
                        group="url",
                        points=pts,
                        matched_text=raw_url,
                        start=item.start,
                        end=item.end,
                        reason="Uses an '@' sign in the link to hide the real website address.",
                        advice="Do not open links containing '@' before the domain name.",
                        category="Phishing",
                    )
                )

            # U-06: Raw IP address
            if self._is_ip_host(host):
                pts = 30
                link_points += pts
                findings.append(
                    Finding(
                        id="U-06",
                        group="url",
                        points=pts,
                        matched_text=raw_url,
                        start=item.start,
                        end=item.end,
                        reason="Uses a raw IP address instead of a real website name.",
                        advice="Official banks and services do not send login links using IP addresses.",
                        category="Phishing",
                    )
                )
            else:
                # U-04: Official domain used as a subdomain
                subdomain_part = host[: -(len(reg_domain) + 1)] if host != reg_domain and host.endswith(reg_domain) else ""
                if subdomain_part and any(off in subdomain_part for off in self.official_domains):
                    pts = 35
                    link_points += pts
                    findings.append(
                        Finding(
                            id="U-04",
                            group="url",
                            points=pts,
                            matched_text=raw_url,
                            start=item.start,
                            end=item.end,
                            reason="Places an official domain name inside a subdomain to impersonate a trusted site.",
                            advice="Check the end of the web address before the first '/', not the beginning.",
                            category="Phishing",
                        )
                    )
                # U-02: Brand name on an unofficial domain
                elif not is_official and reg_domain not in self.shorteners:
                    host_tokens = re.split(r"[.-]", host)
                    matched_brand = next(
                        (
                            b
                            for b in self.protected_brands
                            if any(b == tok or (len(b) >= 4 and b in tok) for tok in host_tokens)
                        ),
                        None,
                    )
                    if matched_brand:
                        pts = 35
                        link_points += pts
                        findings.append(
                            Finding(
                                id="U-02",
                                group="url",
                                points=pts,
                                matched_text=raw_url,
                                start=item.start,
                                end=item.end,
                                reason="Uses a bank or brand name on an unofficial domain.",
                                advice="Do not open this link. Visit the official app or website directly.",
                                category="Phishing",
                            )
                        )
                    else:
                        # U-03: Look-alike spelling or punycode
                        sld_first_label = reg_domain.split(".")[0] if reg_domain else ""
                        is_punycode = "xn--" in host
                        spoofed_brand = self._looks_like_brand_spoof(sld_first_label)
                        if is_punycode or spoofed_brand:
                            pts = 35
                            link_points += pts
                            findings.append(
                                Finding(
                                    id="U-03",
                                    group="url",
                                    points=pts,
                                    matched_text=raw_url,
                                    start=item.start,
                                    end=item.end,
                                    reason="Uses look-alike spelling or punycode (xn--) to imitate a known brand.",
                                    advice="Check every letter of the domain carefully; do not trust look-alike links.",
                                    category="Phishing",
                                )
                            )

                # U-07: Link shortener
                if reg_domain in self.shorteners or host in self.shorteners:
                    pts = 15
                    link_points += pts
                    findings.append(
                        Finding(
                            id="U-07",
                            group="url",
                            points=pts,
                            matched_text=raw_url,
                            start=item.start,
                            end=item.end,
                            reason="Uses a link shortener that hides the real destination.",
                            advice="Be careful with shortened links from unknown senders.",
                            category="Other",
                        )
                    )

                # U-08: Risky domain ending
                if any(host.endswith(tld) for tld in self.risky_endings):
                    pts = 10
                    link_points += pts
                    findings.append(
                        Finding(
                            id="U-08",
                            group="url",
                            points=pts,
                            matched_text=raw_url,
                            start=item.start,
                            end=item.end,
                            reason="Uses a domain ending frequently seen in scam links.",
                            advice="Verify the sender before trusting links with unusual domain endings.",
                            category="Other",
                        )
                    )

                # U-09: Many hyphens or subdomains, or very long
                if (
                    host.count("-") >= _MANY_HYPHENS_THRESHOLD
                    or len(host.split(".")) >= _MANY_SUBDOMAINS_THRESHOLD
                    or len(raw_url) >= _LONG_URL_THRESHOLD
                ):
                    pts = 10
                    link_points += pts
                    findings.append(
                        Finding(
                            id="U-09",
                            group="url",
                            points=pts,
                            matched_text=raw_url,
                            start=item.start,
                            end=item.end,
                            reason="Has an unusually long address, many hyphens, or many subdomains.",
                            advice="Scam links often use extra hyphens or subdomains to look official.",
                            category="Other",
                        )
                    )

            # U-10: No HTTPS (only when explicit http:// is present)
            if has_http_scheme:
                pts = 5
                link_points += pts
                findings.append(
                    Finding(
                        id="U-10",
                        group="url",
                        points=pts,
                        matched_text=raw_url,
                        start=item.start,
                        end=item.end,
                        reason="Uses unencrypted http:// instead of https://.",
                        advice="Legitimate banking and payment links use https://.",
                        category="Other",
                    )
                )

            worst_points = max(worst_points, min(100, link_points))

        return UrlEvaluationResult(
            findings=findings,
            worst_link_points=worst_points,
            all_links_official=all_official,
        )
