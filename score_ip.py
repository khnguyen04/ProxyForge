
import requests
import ipaddress
import json
import sys

TIMEOUT = 10

def get_ipinfo(ip):
    try:
        r = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=TIMEOUT
        )
        data = r.json()

        if not data.get("success"):
            return {}

        connection = data.get("connection", {})

        return {
            "country": data.get("country"),
            "city": data.get("city"),
            "region": data.get("region"),
            "isp": connection.get("isp"),
            "asn": connection.get("asn"),
            "org": connection.get("org"),
            "type": data.get("type")
        }
    except requests.RequestException:
        return {}


def get_abuse_score(ip, api_key):
    if not api_key:
        return None

    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key,
                     "Accept": "application/json"},
            params={"ipAddress": ip,
                    "maxAgeInDays": 90},
            timeout=TIMEOUT
        )

        r.raise_for_status()
        return r.json()["data"].get("abuseConfidenceScore")

    except (requests.RequestException, ValueError, KeyError):
        return None


def reputation_points(score):
    if score is None:
        return None
    if score <= 10:
        return 25
    if score <= 20:
        return 22
    if score <= 40:
        return 17
    if score <= 60:
        return 10
    if score <= 80:
        return 5
    return 0


def classify_ip(info):
    text = " ".join([
        str(info.get("isp") or ""),
        str(info.get("org") or "")
    ]).lower()

    if any(x in text for x in [
        "mobile", "cellular", "wireless"
    ]):
        return "Possible Mobile"

    if any(x in text for x in [
        "hosting", "datacenter", "cloud",
        "amazon", "google cloud", "digitalocean",
        "ovh", "vultr", "microsoft"
    ]):
        return "Possible Datacenter"

    return "Unknown / Requires verification"


def score_ip(ip, api_key=None):
    try:
        parsed = ipaddress.ip_address(ip)
        if not parsed.is_global:
            raise ValueError("IP must be globally routable")
    except ValueError as e:
        return {"error": str(e)}

    info = get_ipinfo(ip)

    if not info:
        return {"error": "Cannot retrieve IP information"}

    abuse = get_abuse_score(ip, api_key)

    # Reputation: 25 points
    reputation = reputation_points(abuse)

    # Geolocation: 10 points
    geo = 10 if info.get("country") else 0

    # ASN / ISP: 15 points
    network = 15 if info.get("asn") and info.get("isp") else 0

    # Blacklist / Abuse: 15 points
    blacklist = (
        15 if abuse is not None and abuse == 0
        else 10 if abuse is not None and abuse <= 10
        else 5 if abuse is not None and abuse <= 40
        else 0 if abuse is not None
        else None
    )

    # These require actual measurements.
    stability = None
    speed = None
    exclusivity = None

    known = {
        "reputation": (reputation, 25),
        "blacklist": (blacklist, 15),
        "network": (network, 15),
        "geolocation": (geo, 10)
    }

    earned = sum(v for v, _ in known.values()
                 if v is not None)
    possible = sum(m for v, m in known.values()
                   if v is not None)

    # Do not assume unmeasured metrics are perfect.
    score = round(earned / possible * 65) if possible else None

    return {
        "ip": ip,
        "information": info,
        "ip_type_estimate": classify_ip(info),
        "abuse_confidence_score": abuse,
        "partial_score": score,
        "measured_weight": possible,
        "maximum_weight": 65,
        "unmeasured": [
            "stability", "speed", "exclusivity",
            "independent blacklist verification"
        ],
        "metrics": known
    }


if __name__ == "__main__":
    ip = input("Enter IP: ").strip()

    # Set your AbuseIPDB API key here.
    API_KEY = ""

    result = score_ip(ip, API_KEY)

    print(json.dumps(
        result,
        indent=4,
        ensure_ascii=False
    ))
