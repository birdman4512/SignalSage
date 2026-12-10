"""Tests for the four OSINT providers: crt.sh, WHOIS age, CIRCL PDNS, HIBP."""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx

from signalsage.intel.circl_pdns import CIRCLPDNSProvider
from signalsage.intel.crtsh import CRTShProvider
from signalsage.intel.hibp import HIBPProvider
from signalsage.intel.whois_age import WHOISAgeProvider
from signalsage.ioc.models import IOC, IOCType


def _mock_response(status: int, body) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    if isinstance(body, (dict, list)):
        resp.json.return_value = body
        resp.text = json.dumps(body)
    else:
        resp.text = body
        resp.json.side_effect = ValueError("not json")
    resp.raise_for_status = MagicMock()
    return resp


# ---------------------------------------------------------------------------
# crt.sh
# ---------------------------------------------------------------------------


CRTSH = "https://crt.sh/"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
DOMAIN = IOC(value="quirkyit.com.au", type=IOCType.DOMAIN)


@pytest.fixture
def crtsh():
    return CRTShProvider()


@respx.mock
async def test_cert_transparency_no_certs(crtsh):
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[]))
    result = await crtsh.lookup(DOMAIN)
    assert result is not None and result.error is None
    assert result.provider == "Cert Transparency"
    assert "No current certificates" in result.summary


@respx.mock
async def test_cert_spotter_answers_first(crtsh):
    crt = respx.get(CRTSH)
    spotter = respx.get(CERTSPOTTER).mock(
        return_value=httpx.Response(
            200,
            headers={"Link": '<https://api.certspotter.com/v1/issuances?after=9>; rel="next"'},
            json=[
                {
                    "dns_names": ["quirkyit.com.au", "*.quirkyit.com.au"],
                    "not_before": "2026-11-09T00:00:00Z",
                },
                {"dns_names": ["ops.quirkyit.com.au"], "not_before": "2026-10-01T00:00:00Z"},
            ],
        )
    )
    result = await crtsh.lookup(DOMAIN)
    assert result is not None and result.error is None
    assert not crt.called
    assert result.details["source"] == "Cert Spotter"
    assert result.details["subdomains"] == ["ops.quirkyit.com.au"]
    assert result.details["has_wildcard"] is True
    assert result.summary.startswith("2+ current certs")  # more pages follow
    assert "(via Cert Spotter)" in result.summary
    params = spotter.calls[0].request.url.params
    assert params["domain"] == "quirkyit.com.au" and params["include_subdomains"] == "true"
    assert "authorization" not in spotter.calls[0].request.headers


@pytest.mark.parametrize(
    "failure",
    [httpx.Response(429), httpx.Response(503), httpx.TimeoutException("slow")],
)
@respx.mock
async def test_crtsh_answers_when_cert_spotter_cannot(crtsh, failure):
    if isinstance(failure, Exception):
        respx.get(CERTSPOTTER).mock(side_effect=failure)
    else:
        respx.get(CERTSPOTTER).mock(return_value=failure)
    entries = [
        # A pre-certificate and its final certificate: one certificate.
        {
            "serial_number": "aa",
            "name_value": "www.quirkyit.com.au",
            "not_before": "2020-01-01T00:00:00",
        },
        {
            "serial_number": "aa",
            "name_value": "www.quirkyit.com.au",
            "not_before": "2020-01-01T00:00:00",
        },
        {
            "serial_number": "bb",
            "name_value": "*.quirkyit.com.au\nquirkyit.com.au",
            "not_before": "2021-06-01T00:00:00",
        },
    ]
    crt = respx.get(CRTSH).mock(return_value=httpx.Response(200, json=entries))
    result = await crtsh.lookup(DOMAIN)
    assert result is not None and result.error is None
    assert result.details["source"] == "crt.sh"
    assert result.details["total_certs"] == 2
    assert result.details["subdomains"] == ["www.quirkyit.com.au"]
    assert result.details["has_wildcard"] is True
    assert result.details["first_seen"].startswith("2020-01-01")
    assert crt.calls[0].request.url.params["exclude"] == "expired"


@respx.mock
async def test_cert_transparency_reports_both_failures():
    respx.get(CERTSPOTTER).mock(return_value=httpx.Response(429))
    respx.get(CRTSH).mock(side_effect=httpx.TimeoutException("slow"))
    result = await CRTShProvider().lookup(DOMAIN)
    assert result is not None
    assert (
        result.error == "Cert Spotter rate limited (an API key raises the limit); crt.sh timed out"
    )


@respx.mock
async def test_certspotter_key_is_sent_when_configured():
    spotter = respx.get(CERTSPOTTER).mock(return_value=httpx.Response(200, json=[]))
    result = await CRTShProvider(api_key="k123").lookup(DOMAIN)
    assert result is not None and result.error is None
    assert spotter.calls[0].request.headers["authorization"] == "Bearer k123"


# ---------------------------------------------------------------------------
# WHOIS Age
# ---------------------------------------------------------------------------


@pytest.fixture
def whois():
    return WHOISAgeProvider()


_RDAP_RESPONSE = {
    "events": [
        {"eventAction": "registration", "eventDate": "2024-12-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2025-12-01T00:00:00Z"},
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy"]]],
        }
    ],
}


async def test_whois_age_new_domain_flagged(whois):
    from datetime import UTC, datetime, timedelta

    ioc = IOC(value="brandnew.com", type=IOCType.DOMAIN)
    new_date = datetime.now(UTC) - timedelta(days=10)
    with patch.object(
        whois,
        "_lookup_rdap",
        new=AsyncMock(return_value=(new_date, "GoDaddy", "2027-03-20")),
    ):
        result = await whois.lookup(ioc)
    assert result is not None
    assert result.malicious is True
    assert "less than 30 days" in result.summary


async def test_whois_age_old_domain_not_flagged(whois):
    from datetime import UTC, datetime, timedelta

    ioc = IOC(value="old.com", type=IOCType.DOMAIN)
    old_date = datetime.now(UTC) - timedelta(days=3650)
    with patch.object(
        whois, "_lookup_rdap", new=AsyncMock(return_value=(old_date, "Registrar", ""))
    ):
        result = await whois.lookup(ioc)
    assert result is not None
    assert result.malicious is False


async def test_whois_age_unavailable(whois):
    ioc = IOC(value="unknown.com", type=IOCType.DOMAIN)
    with patch.object(whois, "_lookup_rdap", new=AsyncMock(return_value=(None, "", ""))):
        result = await whois.lookup(ioc)
    assert result is not None
    assert result.malicious is None
    assert "unavailable" in result.summary


# ---------------------------------------------------------------------------
# CIRCL PDNS
# ---------------------------------------------------------------------------


@pytest.fixture
def pdns():
    return CIRCLPDNSProvider(api_key="user:pass")


_PDNS_RECORDS = "\n".join(
    [
        json.dumps(
            {
                "rdata": "1.2.3.4",
                "rrtype": "A",
                "time_first": "2023-01-01",
                "time_last": "2024-01-01",
            }
        ),
        json.dumps(
            {
                "rdata": "5.6.7.8",
                "rrtype": "A",
                "time_first": "2022-01-01",
                "time_last": "2023-06-01",
            }
        ),
    ]
)


async def test_pdns_domain_returns_resolutions(pdns):
    ioc = IOC(value="example.com", type=IOCType.DOMAIN)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, _PDNS_RECORDS)
        )
        result = await pdns.lookup(ioc)
    assert result is not None
    assert "1.2.3.4" in result.summary
    assert result.details["total_records"] == 2


async def test_pdns_ip_returns_domains(pdns):
    records = "\n".join(
        [
            json.dumps(
                {
                    "rdata": "evil.com.",
                    "rrtype": "A",
                    "time_first": "2023-01-01",
                    "time_last": "2024-01-01",
                }
            ),
        ]
    )
    ioc = IOC(value="1.2.3.4", type=IOCType.IPV4)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, records)
        )
        result = await pdns.lookup(ioc)
    assert result is not None
    assert "evil.com" in result.summary


async def test_pdns_not_found(pdns):
    ioc = IOC(value="nobody.example", type=IOCType.DOMAIN)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(404, "")
        )
        result = await pdns.lookup(ioc)
    assert result is not None
    assert result.malicious is None
    assert "No passive DNS" in result.summary


async def test_pdns_empty_body(pdns):
    ioc = IOC(value="empty.example", type=IOCType.DOMAIN)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, "")
        )
        result = await pdns.lookup(ioc)
    assert result is not None
    assert "No passive DNS" in result.summary


# ---------------------------------------------------------------------------
# HIBP
# ---------------------------------------------------------------------------


@pytest.fixture
def hibp():
    return HIBPProvider(api_key="test-key")


_BREACHES = [
    {
        "Name": "Adobe",
        "BreachDate": "2013-10-04",
        "DataClasses": ["Email addresses", "Passwords"],
        "IsVerified": True,
        "IsSensitive": False,
    },
    {
        "Name": "LinkedIn",
        "BreachDate": "2012-05-05",
        "DataClasses": ["Email addresses", "Passwords", "Usernames"],
        "IsVerified": True,
        "IsSensitive": False,
    },
]


async def test_hibp_found_breaches(hibp):
    ioc = IOC(value="user@example.com", type=IOCType.EMAIL)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, _BREACHES)
        )
        result = await hibp.lookup(ioc)
    assert result is not None
    assert result.malicious is True
    assert "2 breach" in result.summary
    assert "Adobe" in result.summary
    assert "Email addresses" in result.summary


async def test_hibp_not_found(hibp):
    ioc = IOC(value="clean@example.com", type=IOCType.EMAIL)
    with patch("httpx.AsyncClient") as mock_cls:
        resp = _mock_response(404, "")
        resp.raise_for_status = MagicMock()
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(return_value=resp)
        result = await hibp.lookup(ioc)
    assert result is not None
    assert result.malicious is False
    assert "No breaches" in result.summary


async def test_hibp_rate_limited(hibp):
    ioc = IOC(value="user@example.com", type=IOCType.EMAIL)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(429, "")
        )
        result = await hibp.lookup(ioc)
    assert result is not None
    assert result.error is not None
    assert "Rate limited" in result.error


async def test_hibp_sensitive_breach_flagged(hibp):
    breaches = [{**_BREACHES[0], "IsSensitive": True}]
    ioc = IOC(value="user@example.com", type=IOCType.EMAIL)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, breaches)
        )
        result = await hibp.lookup(ioc)
    assert result is not None
    assert "sensitive" in result.summary.lower()


async def test_hibp_without_key_does_domains_only():
    provider = HIBPProvider(api_key=None)
    assert provider.enabled is True
    assert provider.supports(IOCType.DOMAIN) and not provider.supports(IOCType.EMAIL)


def test_circl_pdns_disabled_without_key():
    provider = CIRCLPDNSProvider(api_key=None)
    assert provider.enabled is False


async def test_hibp_domain_breaches_need_no_key():
    keyless = HIBPProvider()
    assert keyless.enabled
    assert keyless.supports(IOCType.DOMAIN)
    assert not keyless.supports(IOCType.EMAIL)  # email lookups still need the key
    breaches = [
        {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "PwnCount": 152445165},
        {"Name": "Adobe2019", "Title": "Adobe (2019)", "BreachDate": "2019-10-26"},
    ]
    ioc = IOC(value="Adobe.com", type=IOCType.DOMAIN)
    with patch("httpx.AsyncClient") as mock_cls:
        get = AsyncMock(return_value=_mock_response(200, breaches))
        mock_cls.return_value.__aenter__.return_value.get = get
        result = await keyless.lookup(ioc)
    assert get.await_args.kwargs["params"] == {"domain": "adobe.com"}
    assert "hibp-api-key" not in get.await_args.kwargs["headers"]
    assert result is not None
    assert result.malicious is None  # a breached organisation isn't a threat
    assert result.summary.startswith("Domain breached 2 times: Adobe (2019) (2019-10-26)")
    assert "152,445,165 accounts" in result.summary
    assert result.report_url == "https://haveibeenpwned.com/Breach/Adobe2019"


async def test_hibp_domain_without_breaches_adds_nothing():
    ioc = IOC(value="example.com", type=IOCType.DOMAIN)
    with patch("httpx.AsyncClient") as mock_cls:
        mock_cls.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=_mock_response(200, [])
        )
        assert await HIBPProvider().lookup(ioc) is None
