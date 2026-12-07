"""Read scoped, operator-pinned FOCUS cost extracts without a billing API call."""

import csv
from datetime import date, datetime, timedelta
from decimal import Decimal, localcontext
from hashlib import sha256
from io import StringIO
from pathlib import Path
import re

from sova.adapters.kubernetes.https import private_text
from sova.domain.contracts import ContractError, digest, identifier, utc
from sova.domain.json_documents import json_document


_COLUMNS = {
    "ProviderName", "BillingAccountId", "SubAccountId", "BillingCurrency",
    "BillingPeriodStart", "BillingPeriodEnd", "BilledCost", "EffectiveCost", "Tags",
}
_PROVIDERS = ("aws", "gcp", "azure")
_CURRENCY = re.compile(r"[A-Z]{3}")
_AMOUNT = re.compile(r"-?(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,18})?")
_LIMIT = 1048576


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


def check_focus_billing_registration(rows):
    if type(rows) is not list or not 1 <= len(rows) <= 3:
        raise ContractError("At most three registered cloud billing extracts are allowed")
    environments, sources = set(), set()
    for row in rows:
        if type(row) is not dict or set(row) != {
            "provider", "provider_name", "environment_id", "file", "file_sha256", "billing_account_id",
            "sub_account_id", "currency", "period_start", "period_end", "collected_at", "valid_until",
            "tenant_tag", "application_tag",
        }:
            raise ContractError("Exact operator-selected FOCUS binding required")
        for key in ("provider_name", "environment_id", "billing_account_id", "sub_account_id", "tenant_tag", "application_tag"):
            identifier(row[key], key)
        pin = digest(row["file_sha256"])
        start, end = _day(row["period_start"]), _day(row["period_end"])
        collected, expires = _timestamp(row["collected_at"]), _timestamp(row["valid_until"])
        if (row["provider"] not in _PROVIDERS or type(row["currency"]) is not str or not _CURRENCY.fullmatch(row["currency"])
                or type(row["file"]) is not str or not Path(row["file"]).is_absolute()
                or row["tenant_tag"] == row["application_tag"] or row["environment_id"] in environments
                or pin in sources or not 1 <= (end - start).days <= 35 or collected.date() < start
                or not timedelta(0) < expires - collected <= timedelta(days=31)):
            raise ContractError("Invalid or duplicate FOCUS export scope")
        environments.add(row["environment_id"])
        sources.add(pin)


def _sum_file(spec, scope):
    raw = private_text(spec["file"], limit=_LIMIT)
    if sha256(raw.encode()).hexdigest() != spec["file_sha256"]:
        raise ContractError("FOCUS export no longer matches the registered file")
    reader = csv.reader(StringIO(raw.removeprefix("\ufeff"), newline=""), strict=True)
    header = next(reader, ())
    if not _COLUMNS.issubset(header) or len(set(header)) != len(header) or len(header) > 128:
        raise ContractError("Required FOCUS columns missing or ambiguous")
    account = spec["billing_account_id"], spec["sub_account_id"], spec["provider_name"]
    period = _day(spec["period_start"]), _day(spec["period_end"])
    billed, effective, matched = Decimal(0), Decimal(0), 0
    charge_ids = set()
    with localcontext() as context:
        context.prec = 48
        for index, values in enumerate(reader, start=1):
            if index > 4096 or len(values) != len(header):
                raise ContractError("FOCUS export has too many rows or an invalid row shape")
            row = dict(zip(header, values, strict=True))
            if (row["BillingAccountId"], row["SubAccountId"], row["ProviderName"]) != account:
                continue
            if (_day(row["BillingPeriodStart"]), _day(row["BillingPeriodEnd"])) != period:
                continue
            encoded_tags = row["Tags"].strip()
            tags = json_document(encoded_tags, 8192) if encoded_tags not in {"", "null"} else {}
            if (tags.get(spec["tenant_tag"]), tags.get(spec["application_tag"])) != scope:
                continue
            charge_id = row.get("x_ChargeId")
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


def read_focus_billing(specs, scope, now):
    sources = []
    for spec in specs:
        frame = {"provider": spec["provider"], "environment_id": spec["environment_id"],
                 "period_start": _day(spec["period_start"]).isoformat(),
                 "period_end_exclusive": _day(spec["period_end"]).isoformat(),
                 "valid_until": spec["valid_until"], "state": "unavailable"}
        collected = _timestamp(spec["collected_at"])
        expires = _timestamp(spec["valid_until"])
        if now >= expires:
            frame.update(state="expired")
        elif collected <= now:
            try:
                count, billed, effective = _sum_file(spec, scope)
                if count:
                    frame.update(state="observed", currency=spec["currency"], matched_rows=count,
                                 billed_cost=billed, effective_cost=effective, file_sha256=spec["file_sha256"])
            except (ContractError, ValueError, csv.Error):
                pass
        sources.append(frame)
    return {"source": "operator_pinned_focus_export", "sources": sources,
            "complete_invoice": False, "comparison_authorized": False, "authorizes_execution": False}
