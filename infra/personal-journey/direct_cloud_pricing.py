"""Normalize the selected official public VM rates for the direct-cloud console."""

import argparse
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from sova.service.direct_cloud_reads import PROFILES, _rates

AWS_PROFILE = {
    "regionCode": "ap-northeast-2", "instanceType": "t3.small", "operatingSystem": "Linux",
    "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used", "operation": "RunInstances",
}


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
    if (snapshot["url"] != PROFILES["gcp"][2].split("#", 1)[0]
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aws", type=Path)
    parser.add_argument("--gcp", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.aws is None and args.gcp is None:
        parser.error("Supply at least one independently captured provider source")
    os.umask(0o077)
    now = datetime.now(UTC)
    dates = []
    rows = []
    for provider, path in (("aws", args.aws), ("gcp", args.gcp)):
        if path is None:
            continue
        with path.open("rb") as file:
            source = file.read(1_048_577)
        if len(source) > 1_048_576:
            raise ValueError("Public price source exceeds the bound")
        decoded = json.loads(source)
        captured = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        hourly, observed = (aws_price(decoded, captured), captured) if provider == "aws" else gcp_price(decoded, now)
        if not observed <= now:
            raise ValueError("Future price observation")
        dates.append(observed)
        region, machine, url = PROFILES[provider]
        rows.append({
            "provider": provider, "region": region, "machine": machine,
            "hourly_usd": format(Decimal(hourly).normalize(), "f"),
            "source_url": url, "source_sha256": sha256(source).hexdigest(),
        })
    report = {"version": 1, "observed_at": min(dates).isoformat(), "currency": "USD",
              "kind": "public_vm_hourly_rates", "rates": rows}
    projected = _rates(report)
    with args.out.open("x") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(json.dumps({row["provider"]: row["compute_730h_usd"] for row in projected["rates"]}))


if __name__ == "__main__":
    main()
