from copy import deepcopy
from datetime import UTC, datetime
from decimal import Decimal
import json

import pytest

from direct_cloud_pricing import AZURE_PROFILE, azure_price, main
from sova.service.direct_cloud_reads import _rates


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


def test_public_azure_capture_enters_the_existing_read_model(tmp_path, monkeypatch):
    raw, out = tmp_path / "azure.json", tmp_path / "rates.json"
    values = {key: float(value) if isinstance(value, Decimal) else value for key, value in ROW.items()}
    raw.write_text(json.dumps(catalog(values)))
    monkeypatch.setattr("sys.argv", ["direct_cloud_pricing", "--azure", str(raw), "--out", str(out)])
    main()
    report = json.loads(out.read_text())
    view = _rates(report)
    assert view["rates"][0]["compute_730h_usd"] == "77.380"
    assert view["complete_tco"] is False
    assert view["missing_providers"] == ["aws", "gcp"]
