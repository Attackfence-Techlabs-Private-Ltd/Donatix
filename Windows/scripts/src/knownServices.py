"""Well-known services that threat-intel feeds often flag by mistake.

Feeds flag shared cloud addresses and popular sites that attackers also abuse, so a
flag on one of these is most likely a false positive. Used by the PDF report and the
console. To add a service, map the label in front of its public suffix
(e.g. "chatgpt" for ab.chatgpt.com) to the name shown in the report.
"""

KNOWN_SERVICES = {
    "google": "Google", "gstatic": "Google", "googleapis": "Google", "youtube": "Google",
    "github": "GitHub", "githubusercontent": "GitHub", "discord": "Discord",
    "ubuntu": "Ubuntu", "snapcraft": "Ubuntu", "snapcraftcontent": "Ubuntu", "canonical": "Ubuntu",
    "microsoft": "Microsoft", "windows": "Microsoft", "windowsupdate": "Microsoft", "live": "Microsoft",
    "office": "Microsoft", "msn": "Microsoft", "bing": "Microsoft", "microsoftonline": "Microsoft",
    "azure": "Microsoft", "azureedge": "Microsoft", "skype": "Microsoft", "office365": "Microsoft",
    "xboxlive": "Microsoft",
    "apple": "Apple", "icloud": "Apple", "amazon": "Amazon", "amazonaws": "Amazon",
    "cloudflare": "Cloudflare", "akamaiedge": "Akamai", "facebook": "Meta", "whatsapp": "Meta",
    "spotify": "Spotify", "mozilla": "Mozilla",
    "chatgpt": "OpenAI", "openai": "OpenAI", "oaistatic": "OpenAI", "oaiusercontent": "OpenAI",
    "split": "Split.io",
    "sectigo": "Sectigo", "usertrust": "Sectigo", "digicert": "DigiCert", "letsencrypt": "Let's Encrypt",
}


def known_service(name):
    """The service a domain belongs to, or None. Keyed by the label in front of the public suffix."""
    labels = (name or "").lower().rstrip(".").split(".")
    if len(labels) < 2:
        return None
    # google.co.in style names put a second-level label in front of the country code
    key = labels[-3] if labels[-2] in ("co", "com") and len(labels) > 2 else labels[-2]
    return KNOWN_SERVICES.get(key)


if __name__ == "__main__":
    assert known_service("ab.chatgpt.com") == "OpenAI"
    assert known_service("streaming.split.io") == "Split.io"
    assert known_service("www.google.co.in") == "Google"
    assert known_service("x7f3kq9z.xyz") is None
    assert known_service("") is None
    print("ok")
