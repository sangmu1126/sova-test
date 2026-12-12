import asyncio
from copy import deepcopy
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
import importlib.util
import json
from pathlib import Path

import httpx
import pytest

from sova.service.direct_cloud_reads import _rates, read_cross_cloud


_SPEC = importlib.util.spec_from_file_location(
    "personal_direct_cloud_pricing",
    Path(__file__).resolve().parents[2] / "infra/personal-journey/direct_cloud_pricing.py",
)
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
AZURE_PROFILE = _MODULE.AZURE_PROFILE
azure_price = _MODULE.azure_price
capture_azure_price = _MODULE.capture_azure_price
main = _MODULE.main


NOW = datetime(2026, 12, 7, tzinfo=UTC)
ROW = AZURE_PROFILE | {
    "effectiveStartDate": "2021-11-01T00:00:00Z",
    "tierMinimumUnits": Decimal("0.0"), "retailPrice": Decimal("0.106"),
    "unitPrice": Decimal("0.106"), "isPrimaryMeterRegion": True,
}


def catalog(*rows):
    return {"Items": list(rows), "Count": len(rows), "NextPageLink": None}


def test_only_the_registered_standard_azure_meter_counts():
    windows = ROW | {"productName": "Virtual Machines Dasv5 Series Windows", "retailPrice": Decimal("0.198")}
    spot = ROW | {"skuName": "Standard_D2as_v5 Spot", "retailPrice": Decimal("0.019")}
    future = ROW | {"effectiveStartDate": "2027-01-01T00:00:00Z", "retailPrice": Decimal("0.12"),
                    "unitPrice": Decimal("0.12")}
    assert azure_price(catalog(windows, spot, future, ROW), NOW) == Decimal("0.106")


@pytest.mark.parametrize("untrusted", [
    catalog(), catalog(ROW, deepcopy(ROW)), catalog(ROW | {"unitOfMeasure": "100 Hours"}),
    catalog(ROW | {"isPrimaryMeterRegion": False}), catalog(ROW | {"reservationTerm": "1 Year"}),
    catalog(ROW | {"tierMinimumUnits": 2}), catalog(ROW | {"unitPrice": Decimal("0.2")}),
    catalog(ROW) | {"NextPageLink": "https://untrusted.example/"}, catalog(ROW) | {"Count": 2},
])
def test_incomplete_ambiguous_or_other_meter_is_never_mapped_to_a_price(untrusted):
    with pytest.raises(ValueError):
        azure_price(untrusted, NOW)


def test_saved_azure_capture_uses_original_time_and_enters_the_existing_read_model(tmp_path, monkeypatch):
    raw, out = tmp_path / "azure.json", tmp_path / "rates.json"
    values = {key: float(value) if isinstance(value, Decimal) else value for key, value in ROW.items()}
    raw.write_text(json.dumps(catalog(values)))
    monkeypatch.setattr("sys.argv", [
        "direct_cloud_pricing", "--azure", str(raw), "--azure-observed-at", "2021-11-02T09:00:00+09:00",
        "--out", str(out),
    ])
    main()
    report = json.loads(out.read_text())
    assert report["version"] == 2
    assert report["observed_at"] == "2021-11-02T00:00:00+00:00"
    assert report["rates"][0]["observed_at"] == report["observed_at"]
    assert report["rates"][0]["source_sha256"] == sha256(raw.read_bytes()).hexdigest()
    view = _rates(report)
    assert view["rates"][0]["compute_730h_usd"] == "77.380"
    assert view["complete_tco"] is False
    assert view["missing_providers"] == ["aws", "gcp"]
    console = read_cross_cloud({"monitoring_file": None, "pricing_file": str(out)}, ("tenant", "chat"), NOW,
                               lambda path: (json.loads(Path(path).read_text()), sha256(out.read_bytes()).hexdigest()))
    assert console["public_compute"]["state"] == "historical"
    assert console["public_compute"]["rates"][0]["freshness"]["state"] == "historical"


@pytest.mark.parametrize("provider", ["aws", "azure"])
@pytest.mark.parametrize("observed_at", [None, "2021-11-02T00:00:00", "2999-01-01T00:00:00Z"])
def test_saved_price_without_original_time_cannot_be_published(tmp_path, monkeypatch, provider, observed_at):
    raw, out = tmp_path / "raw.json", tmp_path / "rates.json"
    raw.write_text("{}")
    arguments = ["direct_cloud_pricing", f"--{provider}", str(raw), "--out", str(out)]
    if observed_at:
        arguments.extend((f"--{provider}-observed-at", observed_at))
    monkeypatch.setattr("sys.argv", arguments)
    with pytest.raises(SystemExit) as refusal:
        main()
    assert refusal.value.code == 2
    assert not out.exists()


class RetailBody(httpx.AsyncByteStream):
    def __init__(self, raw):
        self.raw = raw

    async def __aiter__(self):
        yield self.raw


@pytest.mark.parametrize("bad_response", [None, "redirect", "compressed", "oversize"])
def test_live_capture_is_scoped_bounded_and_never_follows_another_host(bad_response):
    requests = []
    body = b'{"Items":[],"Count":0,"NextPageLink":null}'

    def retail(request):
        requests.append(request)
        assert request.method == "GET"
        assert request.url.host == "prices.azure.com" and request.url.path == "/api/retail/prices"
        assert request.url.params["currencyCode"] == "USD"
        assert "armRegionName eq 'koreacentral'" in request.url.params["$filter"]
        assert "armSkuName eq 'Standard_D2as_v5'" in request.url.params["$filter"]
        assert "authorization" not in request.headers and "cookie" not in request.headers
        if bad_response == "redirect":
            return httpx.Response(302, headers={"Location": "https://different.example/price"})
        headers = {"Content-Type": "application/json"}
        if bad_response == "compressed":
            headers["Content-Encoding"] = "gzip"
        raw = b"x" * ((1 << 20) + 1) if bad_response == "oversize" else body
        return httpx.Response(200, headers=headers, stream=RetailBody(raw))

    def retrieve():
        return asyncio.run(capture_azure_price(transport=httpx.MockTransport(retail)))

    if bad_response:
        with pytest.raises(ValueError):
            retrieve()
    else:
        before = datetime.now(UTC)
        raw, observed = retrieve()
        assert raw == body and before <= observed <= datetime.now(UTC)
    assert len(requests) == 1
