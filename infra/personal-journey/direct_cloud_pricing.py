"""Normalize the selected official public VM rates for the direct-cloud console."""

import argparse
import asyncio
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from sova.service.direct_cloud_reads import RATE_PROFILES, _rates

AWS_PROFILE = {
    "regionCode": "ap-northeast-2", "instanceType": "t3.small", "operatingSystem": "Linux",
    "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used", "operation": "RunInstances",
}
AZURE_PROFILE = {
    "armRegionName": "koreacentral", "armSkuName": "Standard_D2as_v5",
    "skuName": "Standard_D2as_v5", "productName": "Virtual Machines Dasv5 Series",
    "meterId": "5e632418-e627-5399-9d74-54bacca85db2", "currencyCode": "USD",
    "serviceName": "Virtual Machines", "unitOfMeasure": "1 Hour", "type": "Consumption",
}
AZURE_RETAIL = "https://prices.azure.com/api/retail/prices"
_MAX_PUBLIC_RESPONSE = 1 << 20


async def capture_azure_price(*, transport=None):
    """Retrieve the one registered Azure SKU profile without cloud credentials."""
    import httpx

    filters = " and ".join(f"{key} eq '{AZURE_PROFILE[key]}'" for key in ("armRegionName", "armSkuName", "serviceName"))
    params = {"api-version": "2023-01-01-preview", "currencyCode": "USD", "meterRegion": "'primary'",
              "$filter": filters + " and priceType eq 'Consumption'"}
    try:
        async with (
            asyncio.timeout(8),
            httpx.AsyncClient(trust_env=False, follow_redirects=False, transport=transport) as client,
            client.stream("GET", AZURE_RETAIL, params=params, headers={
                "Accept": "application/json", "Accept-Encoding": "identity",
            }) as response,
        ):
            if (response.status_code != 200 or response.headers.get("Content-Encoding", "identity") != "identity"
                    or response.headers.get("Content-Type", "").split(";", 1)[0].lower() != "application/json"):
                raise ValueError("The official Azure retail response is unusable")
            body = bytearray()
            async for chunk in response.aiter_raw(8192):
                body.extend(chunk)
                if len(body) > _MAX_PUBLIC_RESPONSE:
                    raise ValueError("Public price source exceeds the bound")
            return bytes(body), datetime.now(UTC)
    except (httpx.HTTPError, TimeoutError):
        raise ValueError("Azure public retail price could not be captured") from None


def aws_price(catalog, now):
    if catalog.get("NextToken") or len(catalog.get("PriceList", [])) != 1:
        raise ValueError("One complete AWS price result required")
    product = json.loads(catalog["PriceList"][0])
    profile = product["product"]
    attributes = profile["attributes"]
    if (profile["productFamily"] != "Compute Instance" or product["serviceCode"] != "AmazonEC2"
            or any(attributes[key] != value for key, value in AWS_PROFILE.items())):
        raise ValueError("AWS Linux shared EC2 Seoul profile differs")
    term, = product["terms"]["OnDemand"].values()
    line, = term["priceDimensions"].values()
    if (term["sku"] != profile["sku"] or term["termAttributes"] or line["appliesTo"]
            or (line["unit"], line["beginRange"], line["endRange"]) != ("Hrs", "0", "Inf")
            or not datetime.fromisoformat(term["effectiveDate"]) <= datetime.fromisoformat(product["publicationDate"]) <= now
            or set(line["pricePerUnit"]) != {"USD"}):
        raise ValueError("Unexpected AWS public hourly price dimensions")
    return line["pricePerUnit"]["USD"]


def gcp_price(snapshot, now):
    observed = datetime.fromisoformat(snapshot["retrieved_at"])
    headings, cells = snapshot["heading"], snapshot["values"]
    if (snapshot["url"] != RATE_PROFILES["gcp"][2].split("#", 1)[0]
            or snapshot["region"] != "Seoul (asia-northeast3)" or not observed <= now
            or len(headings) != len(cells) or len(cells) < 4
            or cells[:3] not in (["e2-small", "2", "2GiB"], ["e2-small", "2", "2 GiB"])):
        raise ValueError("GCP Seoul machine type observation differs")
    if "7754-699E-0EBF" not in headings[3] or "(USD)" not in headings[3]:
        raise ValueError("Expected the GCP default USD consumption model")
    match = re.fullmatch(r"(?:US)?\$(\d+\.\d+)\s*/\s*1 hour", cells[3])
    if not match:
        raise ValueError("Expected a USD hourly VM rate")
    return match[1], observed


def azure_price(catalog, observed):
    items = catalog.get("Items") if type(catalog) is dict else None
    if (type(items) is not list or not 1 <= len(items) <= 1000 or catalog.get("NextPageLink") is not None
            or type(catalog.get("Count")) is not int or catalog["Count"] != len(items)):
        raise ValueError("One complete Azure retail price response required")
    matches = {}
    for row in items:
        if type(row) is not dict or any(row.get(key) != expected for key, expected in AZURE_PROFILE.items()):
            continue
        price, minimum = row.get("retailPrice"), row.get("tierMinimumUnits")
        if (row.get("isPrimaryMeterRegion") is not True or type(minimum) not in (Decimal, int) or minimum != 0
                or type(price) not in (Decimal, int) or type(row.get("unitPrice")) not in (Decimal, int)
                or not Decimal(price).is_finite() or not 0 < price < 1000 or price != row["unitPrice"]
                or row.get("reservationTerm") is not None):
            raise ValueError("Invalid Azure pay-as-you-go meter terms")
        effective = datetime.fromisoformat(row["effectiveStartDate"])
        if effective.tzinfo is None or effective in matches:
            raise ValueError("Azure meter effective time must be unambiguous")
        matches[effective] = price
    eligible = [date for date in matches if date <= observed]
    if not eligible:
        raise ValueError("Registered Azure meter has no current hourly price")
    return matches[max(eligible)]


def observation_timestamp(value):
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Use an ISO 8601 capture time with a UTC offset") from None
    if stamp.tzinfo is None:
        raise argparse.ArgumentTypeError("The capture time must include a UTC offset")
    return stamp.astimezone(UTC)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aws", type=Path)
    parser.add_argument("--aws-observed-at", type=observation_timestamp, help="Original AWS response capture time")
    parser.add_argument("--gcp", type=Path)
    azure_source = parser.add_mutually_exclusive_group()
    azure_source.add_argument("--azure", type=Path)
    azure_source.add_argument("--capture-azure", type=Path, help="Write a new raw quote from the official Azure retail API")
    parser.add_argument("--azure-observed-at", type=observation_timestamp, help="Original Azure response capture time")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not any((args.aws, args.gcp, args.azure, args.capture_azure)):
        parser.error("Supply at least one independently captured provider source")
    supplied = {"aws": args.aws_observed_at, "azure": args.azure_observed_at}
    for provider, file in (("aws", args.aws), ("azure", args.azure)):
        if bool(file) != bool(supplied[provider]):
            parser.error(f"Use --{provider} and --{provider}-observed-at together for a saved response")
    if any(stamp is not None and stamp > datetime.now(UTC) for stamp in supplied.values()):
        parser.error("A saved response capture time must be in the past")
    os.umask(0o077)
    live_azure = asyncio.run(capture_azure_price()) if args.capture_azure else None
    if live_azure is not None:
        raw_bytes, _ = live_azure
        with args.capture_azure.open("xb") as raw_file:
            raw_file.write(raw_bytes)
    now = datetime.now(UTC)
    dates = []
    rows = []
    for provider, path in (("aws", args.aws), ("gcp", args.gcp), ("azure", args.azure or args.capture_azure)):
        if path is None:
            continue
        if provider == "azure" and live_azure is not None:
            source, captured = live_azure
        else:
            with path.open("rb") as file:
                source = file.read(_MAX_PUBLIC_RESPONSE + 1)
            captured = supplied.get(provider)
        if len(source) > _MAX_PUBLIC_RESPONSE:
            raise ValueError("Public price source exceeds the bound")
        decoded = json.loads(source, parse_float=Decimal if provider == "azure" else float)
        if provider == "aws":
            hourly, observed = aws_price(decoded, captured), captured
        elif provider == "azure":
            hourly, observed = azure_price(decoded, captured), captured
        else:
            hourly, observed = gcp_price(decoded, now)
        if not observed <= now:
            raise ValueError("Future price observation")
        dates.append(observed)
        region, machine, url = RATE_PROFILES[provider]
        rows.append({
            "provider": provider, "region": region, "machine": machine,
            "hourly_usd": format(Decimal(hourly).normalize(), "f"),
            "source_url": url, "source_sha256": sha256(source).hexdigest(), "observed_at": observed.isoformat(),
        })
    report = {"version": 2, "observed_at": min(dates).isoformat(), "currency": "USD",
              "kind": "public_vm_hourly_rates", "rates": rows}
    projected = _rates(report)
    with args.out.open("x") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(json.dumps({row["provider"]: row["compute_730h_usd"] for row in projected["rates"]}))


if __name__ == "__main__":
    main()
