"""Read scoped, operator-pinned FOCUS cost extracts without a billing API call."""

import argparse
import csv
from collections import defaultdict
from contextlib import closing
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal, localcontext
from gzip import GzipFile
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from zlib import error as CompressionError

from sova.adapters.kubernetes.https import private_file, private_text
from sova.domain.contracts import ContractError, canonical_json, digest, identifier, utc
from sova.domain.json_documents import json_document


_COLUMNS = {
    "ProviderName", "BillingAccountId", "SubAccountId", "BillingCurrency",
    "BillingPeriodStart", "BillingPeriodEnd", "BilledCost", "EffectiveCost", "Tags",
}
_PROVIDERS = ("aws", "gcp", "azure")
_CURRENCY = re.compile(r"[A-Z]{3}")
_AMOUNT = re.compile(r"-?(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?")
_TOTAL = re.compile(r"-?(?:0|[1-9][0-9]{0,23})(?:\.[0-9]{1,18})?")
_LIMIT = 1048576
_EXPORT_BYTES = 64 * 1048576
_EXPORT_ROWS = 250_000
_CSV_FORMAT = "focus-csv-v1"
_PROJECTION_FORMAT = "focus-projection-v1"
_GZIP_FORMAT = "focus-csv-gzip-v1"
_BUNDLE_FORMAT = "focus-csv-bundle-v1"


def _day(value):
    if type(value) is not str:
        raise ContractError("Billing period requires a date or UTC timestamp")
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError as error:
            raise ContractError("Invalid billing period date") from error
    moment = _timestamp(value)
    if any((moment.hour, moment.minute, moment.second, moment.microsecond)):
        raise ContractError("Billing periods must begin at UTC midnight")
    return moment.date()


def _timestamp(value):
    try:
        return utc(datetime.fromisoformat(value))
    except (ValueError, TypeError) as error:
        raise ContractError("Aware billing timestamp required") from error


def _charge_window(spec):
    window = spec.get("charge_window")
    if window is None and "charge_window" not in spec:
        return None
    if type(window) is not dict or set(window) != {"start", "end"}:
        raise ContractError("Exact charge window required")
    return _timestamp(window["start"]), _timestamp(window["end"])


def check_focus_billing_registration(rows):
    if type(rows) is not list or not 1 <= len(rows) <= 3:
        raise ContractError("At most three registered cloud billing extracts are allowed")
    environments, sources = set(), set()
    billing_scopes = defaultdict(list)
    for row in rows:
        if type(row) is not dict or set(row) - {"format", "charge_window", "environment_tag"} != {
            "provider", "provider_name", "environment_id", "file", "file_sha256", "billing_account_id",
            "sub_account_id", "currency", "period_start", "period_end", "collected_at", "valid_until",
            "tenant_tag", "application_tag",
        }:
            raise ContractError("Exact operator-selected FOCUS binding required")
        if row.get("format", _CSV_FORMAT) not in (_CSV_FORMAT, _PROJECTION_FORMAT):
            raise ContractError("Registered FOCUS file format required")
        for key in ("provider_name", "environment_id", "billing_account_id", "sub_account_id", "tenant_tag", "application_tag"):
            identifier(row[key], key)
        pin = digest(row["file_sha256"])
        start, end = _day(row["period_start"]), _day(row["period_end"])
        collected, expires = _timestamp(row["collected_at"]), _timestamp(row["valid_until"])
        if "environment_tag" in row:
            environment_tag = identifier(row["environment_tag"], "environment tag")
            if environment_tag in (row["tenant_tag"], row["application_tag"]):
                raise ContractError("Separate environment tag required")
        beginning, ending = datetime.combine(start, time.min, UTC), datetime.combine(end, time.min, UTC)
        if (window := _charge_window(row)) is not None:
            first, last = window
            if "environment_tag" not in row:
                raise ContractError("Charge windows require an explicit environment tag")
            if not beginning <= first < last <= min(ending, collected):
                raise ContractError("Charge window must end within the observed billing period")
        if (row["provider"] not in _PROVIDERS or type(row["currency"]) is not str or not _CURRENCY.fullmatch(row["currency"])
                or type(row["file"]) is not str or not Path(row["file"]).is_absolute()
                or row["tenant_tag"] == row["application_tag"] or row["environment_id"] in environments
                or pin in sources or not 1 <= (end - start).days <= 35 or collected.date() < start
                or not timedelta(0) < expires - collected <= timedelta(days=31)):
            raise ContractError("Invalid or duplicate FOCUS export scope")
        environments.add(row["environment_id"])
        sources.add(pin)
        first, last = window or (beginning, ending)
        account = row["provider"], row["billing_account_id"], row["sub_account_id"]
        tag = row.get("environment_tag")
        for other_first, other_last, other_tag in billing_scopes[account]:
            if first < other_last and other_first < last and (tag is None or tag != other_tag):
                raise ContractError("Overlapping FOCUS registrations need one shared environment tag")
        billing_scopes[account].append((first, last, tag))


def _sum_rows(reader, spec, scope, *, max_rows, require_charge_ids=False):
    header = next(reader, ())
    window = _charge_window(spec)
    required = _COLUMNS | {"ChargePeriodStart", "ChargePeriodEnd"} if window else _COLUMNS
    if require_charge_ids:
        required = required | {"x_ChargeId"}
    if not required.issubset(header) or len(set(header)) != len(header) or len(header) > 128:
        raise ContractError("Required FOCUS columns missing or ambiguous")
    account = spec["billing_account_id"], spec["sub_account_id"], spec["provider_name"]
    period = _day(spec["period_start"]), _day(spec["period_end"])
    billed, effective, matched = Decimal(0), Decimal(0), 0
    charge_ids = set()
    with localcontext() as context:
        context.prec = 48
        for index, values in enumerate(reader, start=1):
            if index > max_rows or len(values) != len(header):
                raise ContractError("FOCUS export has too many rows or an invalid row shape")
            row = dict(zip(header, values, strict=True))
            if (row["BillingAccountId"], row["SubAccountId"], row["ProviderName"]) != account:
                continue
            if (_day(row["BillingPeriodStart"]), _day(row["BillingPeriodEnd"])) != period:
                continue
            encoded_tags = row["Tags"].strip()
            tags = json_document(encoded_tags, 8192) if encoded_tags not in {"", "null"} else {}
            if type(tags) is not dict:
                raise ContractError("FOCUS row tags must be an object")
            if (tags.get(spec["tenant_tag"]), tags.get(spec["application_tag"])) != scope:
                continue
            if "environment_tag" in spec and tags.get(spec["environment_tag"]) != spec["environment_id"]:
                continue
            if window is not None:
                first, last = _timestamp(row["ChargePeriodStart"]), _timestamp(row["ChargePeriodEnd"])
                if last <= first:
                    raise ContractError("Invalid scoped charge interval")
                start, end = window
                if last <= start or end <= first:
                    continue
                if first < start or end < last:
                    raise ContractError("A scoped charge overlaps the window boundary")
            charge_id = row.get("x_ChargeId")
            if require_charge_ids and not charge_id:
                raise ContractError("Scoped multipart FOCUS row lacks a charge ID")
            if charge_id:
                if identifier(charge_id, "charge row ID", limit=512) in charge_ids:
                    raise ContractError("Scoped export repeats a provider charge row")
                charge_ids.add(charge_id)
            cash, amortized = row["BilledCost"], row["EffectiveCost"]
            if row["BillingCurrency"] != spec["currency"] or not _AMOUNT.fullmatch(cash) or not _AMOUNT.fullmatch(amortized):
                raise ContractError("Scoped billing row lacks valid same-currency amounts")
            billed += Decimal(cash)
            effective += Decimal(amortized)
            matched += 1
    return matched, format(billed, "f"), format(effective, "f")


def _sum_file(spec, scope):
    raw = private_text(spec["file"], limit=_LIMIT)
    if sha256(raw.encode()).hexdigest() != spec["file_sha256"]:
        raise ContractError("FOCUS export no longer matches the registered file")
    return _sum_rows(csv.reader(StringIO(raw.removeprefix("\ufeff"), newline=""), strict=True),
                     spec, scope, max_rows=4096)


def _binding(spec):
    return {key: item for key, item in spec.items() if key not in {"file", "file_sha256", "format"}}


class _ByteBudget:
    def __init__(self):
        self.remaining = _EXPORT_BYTES

    def take(self, size):
        self.remaining -= size
        if self.remaining < 0:
            raise ContractError("FOCUS source exceeds the offline byte limit")


def _checked_lines(source, expected, budget):
    checksum, first = sha256(), True
    while line := source.readline(min(65536, budget.remaining) + 1):
        if len(line) > 65536:
            raise ContractError("FOCUS source exceeds the line byte limit")
        budget.take(len(line))
        if expected is not None:
            checksum.update(line)
        text = line.decode("utf-8")
        yield text.removeprefix("\ufeff") if first else text
        first = False
    if expected is not None and checksum.hexdigest() != expected:
        raise ContractError("FOCUS source checksum changed during projection")


class _BoundedArchive:
    def __init__(self, source, budget):
        self.source = source
        self.budget = budget
        self.checksum = sha256()

    def read(self, size=-1):
        if size < 0:
            size = self.budget.remaining + 1
        block = self.source.read(min(size, self.budget.remaining + 1))
        self.budget.take(len(block))
        self.checksum.update(block)
        return block


def _csv_rows(spec, compressed_budget, decoded_budget):
    expected = spec["file_sha256"]
    with private_file(spec["file"]) as source:
        if spec.get("format", _CSV_FORMAT) == _GZIP_FORMAT:
            archive = _BoundedArchive(source, compressed_budget)
            with GzipFile(fileobj=archive, mode="rb") as decompressed:
                yield from csv.reader(_checked_lines(decompressed, None, decoded_budget), strict=True)
            if archive.checksum.hexdigest() != expected:
                raise ContractError("Compressed FOCUS source checksum changed during projection")
        else:
            yield from csv.reader(_checked_lines(source, expected, decoded_budget), strict=True)


def _bundle_rows(spec, compressed_budget, decoded_budget):
    raw = private_text(spec["file"], limit=32768)
    if sha256(raw.encode()).hexdigest() != spec["file_sha256"]:
        raise ContractError("FOCUS bundle checksum changed during projection")
    manifest = json_document(raw, 32768)
    if (type(manifest) is not dict or set(manifest) != {"version", "parts"}
            or type(manifest["version"]) is not int or manifest["version"] != 1
            or type(manifest["parts"]) is not list or not 2 <= len(manifest["parts"]) <= 32):
        raise ContractError("Expected a versioned bounded FOCUS bundle")
    parts = manifest["parts"]
    files, pins = set(), set()
    for part in parts:
        if (type(part) is not dict or set(part) != {"file", "file_sha256", "format"}
                or part["format"] not in (_CSV_FORMAT, _GZIP_FORMAT)
                or type(part["file"]) is not str or not Path(part["file"]).is_absolute()):
            raise ContractError("Expected one registered FOCUS CSV part")
        pin = digest(part["file_sha256"])
        if pin in pins or part["file"] in files:
            raise ContractError("FOCUS bundle repeats a registered part")
        pins.add(pin)
        files.add(part["file"])
    header = None
    for part in parts:
        with closing(_csv_rows(part, compressed_budget, decoded_budget)) as rows:
            columns = next(rows, None)
            if not columns or (header is not None and columns != header):
                raise ContractError("FOCUS bundle requires identical CSV headers")
            if header is None:
                header = columns
                yield header
            yield from rows


def compile_focus_projection(spec, scope):
    archive = type(spec) is dict and spec.get("format") in (_GZIP_FORMAT, _BUNDLE_FORMAT)
    check_focus_billing_registration([spec | {"format": _CSV_FORMAT} if archive else spec])
    if spec.get("format", _CSV_FORMAT) == _PROJECTION_FORMAT:
        raise ContractError("FOCUS projection requires an original CSV source")
    if type(scope) is not tuple or len(scope) != 2:
        raise ContractError("Exact tenant and application required")
    tenant, application = (identifier(part) for part in scope)
    multipart = spec.get("format") == _BUNDLE_FORMAT
    read = _bundle_rows if multipart else _csv_rows
    try:
        with closing(read(spec, _ByteBudget(), _ByteBudget())) as rows:
            count, billed, effective = _sum_rows(
                rows, spec, scope, max_rows=_EXPORT_ROWS, require_charge_ids=multipart,
            )
    except (UnicodeError, csv.Error, EOFError, CompressionError) as error:
        raise ContractError("Invalid FOCUS source rows") from error
    return {
        "format": _PROJECTION_FORMAT, "binding": _binding(spec), "scope": [tenant, application],
        "export_sha256": spec["file_sha256"], "matched_rows": count,
        "billed_cost": billed, "effective_cost": effective,
    }


def _projection(spec, scope):
    raw = private_text(spec["file"], limit=16384)
    if sha256(raw.encode()).hexdigest() != spec["file_sha256"]:
        raise ContractError("FOCUS projection no longer matches the registered file")
    report = json_document(raw, 16384)
    if (type(report) is not dict
            or set(report) != {"format", "binding", "scope", "export_sha256", "matched_rows", "billed_cost", "effective_cost"}
            or report["format"] != _PROJECTION_FORMAT or report["binding"] != _binding(spec)
            or report["scope"] != list(scope)):
        raise ContractError("FOCUS projection scope, period or registration mismatch")
    digest(report["export_sha256"])
    count, billed, effective = (report[key] for key in ("matched_rows", "billed_cost", "effective_cost"))
    if (type(count) is not int or not 0 <= count <= _EXPORT_ROWS
            or any(type(value) is not str or not _TOTAL.fullmatch(value) for value in (billed, effective))):
        raise ContractError("Invalid FOCUS projection amounts")
    return count, billed, effective


def read_focus_billing(specs, scope, now):
    sources = []
    for spec in specs:
        frame = {"provider": spec["provider"], "environment_id": spec["environment_id"],
                 "period_start": _day(spec["period_start"]).isoformat(),
                 "period_end_exclusive": _day(spec["period_end"]).isoformat(),
                 "valid_until": spec["valid_until"], "state": "unavailable"}
        if (window := _charge_window(spec)) is not None:
            frame["charge_window"] = {"start": window[0].isoformat(), "end": window[1].isoformat()}
        collected = _timestamp(spec["collected_at"])
        expires = _timestamp(spec["valid_until"])
        if now >= expires:
            frame.update(state="expired")
        elif collected <= now:
            try:
                read = _projection if spec.get("format") == _PROJECTION_FORMAT else _sum_file
                count, billed, effective = read(spec, scope)
                if count:
                    frame.update(state="observed", currency=spec["currency"], matched_rows=count,
                                 billed_cost=billed, effective_cost=effective, file_sha256=spec["file_sha256"])
                else:
                    frame["reason"] = "no_matching_charge_rows"
            except (ContractError, ValueError, csv.Error):
                frame["reason"] = "unverified_billing_extract"
        sources.append(frame)
    return {"source": "operator_pinned_focus_export", "sources": sources,
            "complete_invoice": False, "comparison_authorized": False, "authorizes_execution": False}


def publish_projection(output, raw):
    # Link a fully written file in the same directory. The link either creates
    # the final name atomically or leaves an existing registration untouched.
    with NamedTemporaryFile(dir=output.parent, prefix=".sova-focus-") as staged:
        staged.write(raw)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, output, follow_symlinks=False)
    directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description="Project a private FOCUS CSV into bounded, app-scoped totals")
    parser.add_argument("--registration", required=True, type=Path)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--application", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    spec = json_document(private_text(args.registration))
    report = compile_focus_projection(spec, (args.tenant, args.application))
    raw = (canonical_json(report, limit=16384) + "\n").encode()
    publish_projection(args.output, raw)
    print(sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
