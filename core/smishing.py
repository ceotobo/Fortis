"""
SMS phishing (smishing) triage — Stage 3 enhancement E3.

Fortis had no way to triage a suspicious text message: pasted into chat, an
SMS is treated as a general question and the model's verdict cannot be
explained or reproduced (docs/03-enhancements/E3-smishing-triage.md).

`/triage <message>` runs this module instead of the model:

1. Extract indicators of compromise (IOCs): URLs, domains, phone numbers,
   email addresses and amounts of money. Defanged input (hxxp, [.]) is
   recognised.
2. Score explainable risk signals. Each signal has a fixed weight and records
   the exact text that triggered it, so the verdict can be checked line by
   line.
3. Map the result to MITRE ATT&CK T1566 using Fortis's own framework data
   (same grounding as E1), and give incident-response steps.

Security properties (why this is also a security enhancement):
- No network access. Links are never opened, resolved or looked up.
- Every IOC in the output is defanged (hxxps://example[.]com), so nothing
  rendered by the desktop app is clickable.
- The message never reaches the LLM, so instructions hidden in a malicious
  SMS cannot steer the model (prompt injection).
- Input is capped (MAX_CHARS) and every pattern is linear, so a crafted
  message cannot cause catastrophic regex backtracking.
"""
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core import control_lookup

MAX_CHARS = 2000

# Thresholds were set on the development split only
# (eval/datasets/smishing_v1.json, split "dev").
HIGH_RISK = 5
SUSPICIOUS = 3

# --------------------------------------------------------------------------
# Reference lists
# --------------------------------------------------------------------------

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly", "s.id", "buff.ly",
    "bl.ink", "short.io", "lnkd.in",
}

# TLDs that are cheap and heavily used in smishing campaigns.
RISKY_TLDS = {
    "xyz", "top", "icu", "live", "online", "site", "click", "info", "buzz",
    "cc", "shop", "support", "help", "cyou", "rest", "sbs", "vip", "link",
    "work", "fun", "monster", "quest",
}

# TLDs accepted for bare domains written without http:// or www.
_BARE_TLDS = sorted(RISKY_TLDS | {
    "com", "co.uk", "org.uk", "gov.uk", "nhs.uk", "ac.uk", "uk", "org", "net",
    "io", "me", "app", "ly", "gl", "at", "co", "us", "eu", "de", "fr", "ru",
    "cn", "biz", "page", "gd", "id", "in",
}, key=len, reverse=True)

# brand name in the text -> registered domains that are genuinely the brand's
BRANDS: Dict[str, Tuple[str, ...]] = {
    "royal mail": ("royalmail.com",),
    "evri": ("evri.com",),
    "hermes": ("evri.com", "myhermes.co.uk"),
    "dpd": ("dpd.co.uk", "dpd.com"),
    "dhl": ("dhl.com", "dhl.co.uk"),
    "parcelforce": ("parcelforce.com",),
    "hmrc": ("gov.uk",),
    "dvla": ("gov.uk",),
    "gov.uk": ("gov.uk",),
    "nhs": ("nhs.uk",),
    "amazon": ("amazon.co.uk", "amazon.com"),
    "paypal": ("paypal.com", "paypal.co.uk"),
    "netflix": ("netflix.com",),
    "apple": ("apple.com",),
    "barclays": ("barclays.co.uk", "barclays.com"),
    "hsbc": ("hsbc.co.uk", "hsbc.com"),
    "lloyds": ("lloydsbank.com", "lloydsbank.co.uk"),
    "natwest": ("natwest.com",),
    "santander": ("santander.co.uk",),
    "halifax": ("halifax.co.uk",),
    "monzo": ("monzo.com",),
    "nationwide": ("nationwide.co.uk",),
    "ee": ("ee.co.uk",),
    "vodafone": ("vodafone.co.uk",),
    "o2": ("o2.co.uk",),
    "three": ("three.co.uk",),
    "tv licensing": ("tvlicensing.co.uk",),
}

# How each brand is written in output. Python's str.title() gets several wrong
# ("Paypal", "Gov.Uk", "Hmrc"), so names are listed, not guessed.
_DISPLAY = {
    "royal mail": "Royal Mail", "evri": "Evri", "hermes": "Hermes", "dpd": "DPD",
    "dhl": "DHL", "parcelforce": "Parcelforce", "hmrc": "HMRC", "dvla": "DVLA",
    "gov.uk": "GOV.UK", "nhs": "NHS", "amazon": "Amazon", "paypal": "PayPal",
    "netflix": "Netflix", "apple": "Apple", "barclays": "Barclays", "hsbc": "HSBC",
    "lloyds": "Lloyds", "natwest": "NatWest", "santander": "Santander",
    "halifax": "Halifax", "monzo": "Monzo", "nationwide": "Nationwide", "ee": "EE",
    "vodafone": "Vodafone", "o2": "O2", "three": "Three", "tv licensing": "TV Licensing",
}


def display_name(brand: str) -> str:
    return _DISPLAY.get(brand, brand.title())


# Brand tokens that, inside a domain, suggest a lookalike.
_DOMAIN_BRAND_TOKENS = {
    "royalmail": "royal mail", "evri": "evri", "hermes": "hermes", "dpd": "dpd",
    "dhl": "dhl", "parcelforce": "parcelforce", "hmrc": "hmrc", "dvla": "dvla",
    "gov": "gov.uk", "nhs": "nhs", "amazon": "amazon", "amzn": "amazon",
    "paypal": "paypal", "netflix": "netflix", "apple": "apple", "icloud": "apple",
    "barclays": "barclays", "hsbc": "hsbc", "lloyds": "lloyds", "natwest": "natwest",
    "santander": "santander", "halifax": "halifax", "monzo": "monzo",
    "nationwide": "nationwide", "vodafone": "vodafone", "tvlicens": "tv licensing",
}

# --------------------------------------------------------------------------
# Patterns (all linear: no nested quantifiers)
# --------------------------------------------------------------------------

_URL = re.compile(r"\b(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_BARE_DOMAIN = re.compile(
    r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:"
    + "|".join(re.escape(t) for t in _BARE_TLDS)
    + r"))(/[^\s<>\"']*)?(?![\w-])",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"\b[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+\b", re.IGNORECASE)
# UK numbers: 07xxx xxxxxx, +44 7xxx, 01/02/03/08/09 numbers. Spaces allowed.
_PHONE = re.compile(r"(?<![\d+])(?:\+44\s?\(?0?\)?\s?|0)(?:\d[\s-]?){9,10}(?!\d)")
_MONEY = re.compile(r"£\s?\d{1,6}(?:[.,]\d{2})?")
_IP_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _rx(*phrases: str) -> "re.Pattern":
    return re.compile(r"\b(?:" + "|".join(phrases) + r")\b", re.IGNORECASE)


_URGENCY = _rx(r"within \d{1,2} ?(?:hours?|hrs?|days?)", r"immediately", r"urgent(?:ly)?",
               r"final (?:notice|reminder|attempt|warning)", r"last chance", r"act now",
               r"today only", r"expires? (?:today|soon|tonight)", r"as soon as possible",
               r"asap", r"before midnight", r"right away")
_REQUEST = _rx(r"verify (?:your )?(?:account|details|identity|card|payment)",
               r"confirm (?:your )?(?:details|account|identity|payment|address)",
               r"update (?:your )?(?:details|payment|billing|card|information)",
               r"(?:re)?delivery fee", r"pay (?:a|the|your) (?:small )?(?:fee|charge|fine|balance)",
               r"unpaid", r"outstanding (?:balance|payment|fine|toll)",
               r"card details", r"bank details", r"log ?in", r"sign in", r"password",
               r"\bpin\b", r"tax (?:refund|rebate)", r"refund", r"rebate",
               r"claim (?:your|it|now|here)", r"reschedule (?:your )?delivery",
               r"settle (?:your|the)")
_THREAT = _rx(r"(?:will be|has been|have been) (?:suspended|blocked|closed|locked|returned|cancelled|deactivated|disabled)",
              r"suspend(?:ed)?", r"locked", r"penalty", r"legal action", r"court",
              r"bailiffs?", r"fine of", r"returned to (?:the )?sender", r"disconnected")
_PRIZE = _rx(r"(?:you(?:'ve| have)? )?won", r"winner", r"prize", r"free gift", r"congratulations",
             r"you have been selected", r"reward", r"gift card", r"voucher")
_GENERIC = _rx(r"dear (?:customer|user|client|sir|madam|member)", r"valued customer")
_FAMILY = _rx(r"hi (?:mum|mam|mom|dad)", r"hello (?:mum|mam|mom|dad)", r"hey (?:mum|mam|mom|dad)")
_NEW_NUMBER = _rx(r"new number", r"new phone", r"lost my phone", r"broke my phone",
                  r"phone (?:broke|is broken|got broken|died)", r"dropped my phone")
_MOVE_CHANNEL = _rx(r"whats ?app", r"telegram", r"text me (?:on|at)", r"message me on",
                    r"add me on")
_JOB = _rx(r"earn £\d[\d,]*(?:\s?-\s?£?\d[\d,]*)? (?:a|per) (?:day|hour|week)",
           r"work(?:ing)? from home", r"\d+ hours? (?:a|per) day", r"easy money",
           r"we are hiring", r"job offer", r"recruiter")
_BANKS = {"barclays", "hsbc", "lloyds", "natwest", "santander", "halifax", "monzo",
          "nationwide", "paypal"}
_SAFE_PHRASES = _rx(r"never share (?:this|it|your code)", r"we will never ask",
                    r"do not share this code", r"don'?t share this code")


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------

@dataclass
class Signal:
    name: str
    weight: int
    evidence: str
    why: str


@dataclass
class TriageResult:
    verdict: str          # "smishing" | "suspicious" | "ham"
    label: str            # human-readable verdict
    score: int
    signals: List[Signal] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    emails: List[str] = field(default_factory=list)
    money: List[str] = field(default_factory=list)
    brands: List[str] = field(default_factory=list)
    truncated: bool = False
    elapsed_ms: float = 0.0


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def refang(text: str) -> str:
    """Undo common defanging so defanged reports can be triaged too."""
    t = re.sub(r"\bhxxp(s?)", r"http\1", text, flags=re.IGNORECASE)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]", ".", t, flags=re.IGNORECASE)
    t = re.sub(r"\[\s*:(//)?\s*\]", r":\1", t)
    t = re.sub(r"\[\s*@\s*\]|\[at\]", "@", t, flags=re.IGNORECASE)
    return t


def defang(value: str) -> str:
    """Make a URL, domain or email safe to display: not clickable, not auto-linked."""
    v = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    v = v.replace("://", "[://]") if v.lower().startswith("hxxp") else v
    v = v.replace(".", "[.]")
    return v.replace("@", "[@]")


def host_of(url: str) -> str:
    u = re.sub(r"^[a-z]+://", "", url.strip(), flags=re.IGNORECASE)
    host = re.split(r"[/?#:]", u, maxsplit=1)[0].lower()
    return host.rstrip(".")


def registered_domain(host: str) -> str:
    """example.co.uk from a.b.example.co.uk (no public-suffix list: the
    two-part UK suffixes cover the brands Fortis checks)."""
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in {"co.uk", "org.uk", "gov.uk", "nhs.uk", "ac.uk", "me.uk"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _strip_trailing(url: str) -> str:
    return url.rstrip(".,;:!?)]}'\"")


def _dedupe(items: List[str]) -> List[str]:
    seen, out = set(), []
    for i in items:
        k = i.lower()
        if k not in seen:
            seen.add(k)
            out.append(i)
    return out


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------

def extract_iocs(text: str) -> Dict[str, List[str]]:
    t = refang(text)
    emails = _dedupe([m.group(0) for m in _EMAIL.finditer(t)])
    email_spans = [m.span() for m in _EMAIL.finditer(t)]

    urls: List[str] = []
    spans: List[Tuple[int, int]] = []
    for m in _URL.finditer(t):
        urls.append(_strip_trailing(m.group(0)))
        spans.append(m.span())
    for m in _BARE_DOMAIN.finditer(t):
        s, e = m.span()
        if any(a <= s < b for a, b in spans + email_spans):
            continue
        # A brand written as its domain ("Gov.uk: ...") is a sender name, not
        # a link. Found by test item t06: it was counted as an official link.
        if not m.group(2) and m.group(1).lower() in BRANDS:
            continue
        urls.append(_strip_trailing(m.group(0)))
        spans.append((s, e))
    urls = _dedupe(urls)
    domains = _dedupe([host_of(u) for u in urls if host_of(u)])

    phones = []
    for m in _PHONE.finditer(t):
        digits = re.sub(r"\D", "", m.group(0))
        if digits.startswith("44"):
            digits = "0" + digits[2:].lstrip("0")
        if 10 <= len(digits) <= 11:
            phones.append(digits)
    return {
        "urls": urls,
        "domains": domains,
        "phones": _dedupe(phones),
        "emails": emails,
        "money": _dedupe([m.group(0).replace(" ", "") for m in _MONEY.finditer(t)]),
    }


def _brands_in(text: str) -> List[str]:
    low = text.lower()
    found = []
    for brand in BRANDS:
        if re.search(r"(?<![a-z])" + re.escape(brand) + r"(?![a-z])", low):
            found.append(brand)
    return found


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def triage(text: str) -> TriageResult:
    start = time.perf_counter()
    truncated = len(text) > MAX_CHARS
    raw = text[:MAX_CHARS]
    t = refang(raw)
    iocs = extract_iocs(raw)
    brands = _brands_in(t)
    signals: List[Signal] = []

    def add(name, weight, evidence, why):
        signals.append(Signal(name, weight, evidence, why))

    def first(rx):
        m = rx.search(t)
        return m.group(0) if m else None

    # ---- link-based signals ----
    official_link = False
    for host in iocs["domains"]:
        reg = registered_domain(host)
        if _IP_HOST.match(host):
            add("ip_address_link", 3, host, "Link points to a raw IP address instead of a named site.")
            continue
        if host.startswith("xn--") or ".xn--" in host:
            add("punycode_domain", 3, host, "Internationalised (punycode) domain, often used for lookalikes.")
        if host in SHORTENERS or reg in SHORTENERS:
            add("url_shortener", 2, host, "Shortened link hides the real destination.")
        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            add("risky_tld", 2, host, f".{tld} domains are cheap and common in smishing campaigns.")
        official = {d for b in brands for d in BRANDS[b]}
        if official and reg in official:
            official_link = True
            continue
        label = reg.split(".")[0]
        sub = host[: -len(reg)] if host.endswith(reg) else ""
        for token, brand in _DOMAIN_BRAND_TOKENS.items():
            if token in label or token in sub:
                if reg not in BRANDS.get(brand, ()):
                    add("lookalike_domain", 3, host,
                        f"Domain uses the name '{display_name(brand)}' but is not {display_name(brand)}'s official site.")
                break
        else:
            if brands:
                add("brand_link_mismatch", 3, host,
                    f"Message claims to be from {', '.join(display_name(b) for b in brands)} "
                    f"but links to an unrelated domain.")
    if iocs["urls"] and not official_link:
        add("contains_link", 1, iocs["urls"][0], "Message asks you to open a link.")
    if official_link:
        add("official_brand_link", -2, iocs["domains"][0],
            "Link goes to the named organisation's official domain.")

    # ---- language signals ----
    for name, weight, rx, why in (
        ("urgency", 2, _URGENCY, "Creates time pressure so you act before thinking."),
        ("data_or_payment_request", 2, _REQUEST, "Asks for details, a payment or a login."),
        ("threat", 1, _THREAT, "Threatens a consequence (suspension, return, penalty)."),
        ("prize_or_reward", 2, _PRIZE, "Offers a prize, refund or reward."),
        ("generic_greeting", 1, _GENERIC, "Generic greeting instead of your name."),
    ):
        ev = first(rx)
        if ev:
            add(name, weight, ev, why)

    fam, new = first(_FAMILY), first(_NEW_NUMBER)
    if fam and new:
        add("family_impersonation", 4, f"{fam} … {new}",
            "'Hi Mum/Dad, new number' is a known impersonation scam.")
    elif new:
        add("new_number_claim", 1, new, "Claims to be someone you know on a new number.")
    ch = first(_MOVE_CHANNEL)
    if ch and (fam or new or iocs["urls"] or iocs["phones"]):
        add("move_to_other_channel", 1, ch, "Asks to move the conversation to another app.")
    job = first(_JOB)
    if job:
        add("job_or_income_offer", 2, job, "Unsolicited job or easy-income offer (task / recruitment scam).")
    mobiles = [p for p in iocs["phones"] if p.startswith("07")]
    bank_brands = [b for b in brands if b in _BANKS]
    if mobiles and bank_brands:
        add("bank_mobile_callback", 3, mobiles[0],
            f"Claims to be {display_name(bank_brands[0])} but gives a mobile number; banks do not use 07 numbers.")
    premium = [p for p in iocs["phones"] if p.startswith(("09", "087"))]
    if premium:
        add("premium_rate_number", 2, premium[0], "Premium-rate number (09/087): calling it costs money.")
    if iocs["emails"] and _REQUEST.search(t):
        add("reply_by_email", 1, iocs["emails"][0], "Asks for a reply to an email address.")
    safe = first(_SAFE_PHRASES)
    if safe and not iocs["urls"]:
        add("security_advice", -2, safe, "Contains standard security advice and no link (typical of genuine one-time codes).")

    score = sum(s.weight for s in signals)
    if score >= HIGH_RISK:
        verdict, label = "smishing", "High risk: likely smishing"
    elif score >= SUSPICIOUS:
        verdict, label = "suspicious", "Suspicious: treat as phishing until verified"
    else:
        verdict, label = "ham", "Low risk: no strong phishing signals"

    return TriageResult(
        verdict=verdict, label=label, score=score, signals=signals,
        urls=iocs["urls"], domains=iocs["domains"], phones=iocs["phones"],
        emails=iocs["emails"], money=iocs["money"], brands=brands,
        truncated=truncated, elapsed_ms=(time.perf_counter() - start) * 1000,
    )


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

_ACTIONS_RECIPIENT = [
    "Do not click the link, reply, or call the number in the message.",
    "UK: forward the text to **7726** (free), then delete it.",
    "Check with the organisation using a number or website you already trust, not the one in the message.",
    "If you clicked or entered details: contact your bank straight away, change the password you used "
    "(and anywhere it is reused), turn on MFA, and report it to Action Fraud.",
]
_ACTIONS_ORG = [
    "Block the domains and URLs below at the DNS filter / web proxy, and the numbers on the SMS gateway if you have one.",
    "Search proxy, DNS and mail logs for the indicators to find anyone who already clicked.",
    "Warn staff with a screenshot of this message and the impersonated brand.",
    "Record it as a phishing incident under your incident response plan.",
]


def format_markdown(r: TriageResult) -> str:
    lines = [f"## SMS triage: {r.label}", "",
             f"**Risk score:** {r.score} (≥{HIGH_RISK} high risk, {SUSPICIOUS}–{HIGH_RISK - 1} suspicious)"]
    if r.brands:
        lines.append(f"**Claims to be from:** {', '.join(display_name(b) for b in r.brands)}")
    if r.truncated:
        lines.append(f"_Only the first {MAX_CHARS} characters were analysed._")
    lines += ["", "### Why"]
    if r.signals:
        lines += ["| Signal | Evidence | Weight |", "|---|---|---|"]
        for s in r.signals:
            ev = defang(s.evidence) if s.name in {"contains_link", "url_shortener", "risky_tld",
                                                  "lookalike_domain", "brand_link_mismatch",
                                                  "ip_address_link", "punycode_domain",
                                                  "official_brand_link", "reply_by_email"} else s.evidence
            ev = ev.replace("|", "/")
            lines.append(f"| {s.why} | `{ev}` | {s.weight:+d} |")
    else:
        lines.append("No phishing signals found.")

    ioc_rows = ([("URL", defang(u)) for u in r.urls] + [("Domain", defang(d)) for d in r.domains]
                + [("Phone", p) for p in r.phones] + [("Email", defang(e)) for e in r.emails]
                + [("Amount", m) for m in r.money])
    lines += ["", "### Indicators (defanged)"]
    if ioc_rows:
        lines += ["| Type | Value |", "|---|---|"] + [f"| {k} | `{v}` |" for k, v in ioc_rows]
    else:
        lines.append("None found.")

    if r.verdict != "ham":
        entries = control_lookup.lookup("T1566")
        if entries:
            e = entries[0]
            lines += ["", "### Framework mapping",
                      control_lookup.format_entry("MITRE_ATTACK", e["control_id"], e["title"], e["text"], e["version"]),
                      "Delivery here is by SMS (smishing), a mobile variant of this technique."]
        lines += ["", "### What to do", "**If you received it:**"]
        lines += [f"{i}. {a}" for i, a in enumerate(_ACTIONS_RECIPIENT, 1)]
        lines += ["", "**If you are the security team:**"]
        lines += [f"{i}. {a}" for i, a in enumerate(_ACTIONS_ORG, 1)]
    else:
        lines += ["", "A low score is not proof that a message is safe. If in doubt, contact the sender through a channel you already trust."]

    lines += ["", f"_Rule-based triage in {r.elapsed_ms:.1f} ms. Fortis did not open any link, "
              "and the message was not sent to the language model._"]
    return "\n".join(lines)


USAGE = ("Usage: `/triage <paste the text message>`\n\n"
         "Fortis extracts the links, numbers and other indicators, explains each risk signal, "
         "and maps the result to MITRE ATT&CK. Links are never opened.")


def triage_command(body: str) -> str:
    body = (body or "").strip()
    if not body:
        return USAGE
    return format_markdown(triage(body))
