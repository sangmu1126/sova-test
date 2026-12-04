"""Read-only observation of the existing PostgreSQL order business schema."""


def observe_orders(journal, connect):
    """Read final results independently in one read-only, repeatable snapshot.

    The caller must stop traffic and finish the handoff before this read.
    A complete SELECT does not prove remote writer fencing or quiescence.
    """
    return observe_order_snapshot(journal.snapshot(), connect)


def observe_order_snapshot(snapshot, connect):
    """Use a frozen client snapshot when the observer runs in another process.

    The observer has a registered connection and reads only the journal's keys.
    An unavailable database is an error, never an empty successful observation.
    """
    keys = sorted({(row["customer"], row["idempotency_key"]) for row in snapshot["requests"]})
    customers = [customer for customer, _ in keys]
    idempotency_keys = [key for _, key in keys]
    with connect() as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        results = conn.execute(
            """SELECT o.id, k.customer, k.idempotency_key, o.amount, r.result,
                      effect.total, effect.done
               FROM unnest(%s::text[], %s::text[]) AS k(customer, idempotency_key)
               LEFT JOIN orders o USING (customer, idempotency_key)
               LEFT JOIN idempotency_results r USING (customer, idempotency_key)
               CROSS JOIN LATERAL (
                   SELECT count(*) AS total, count(*) FILTER (WHERE state = 'done') AS done
                   FROM work_items WHERE order_id = o.id
               ) AS effect
               WHERE o.id IS NOT NULL OR r.customer IS NOT NULL
               ORDER BY k.customer, k.idempotency_key, o.id""",
            (customers, idempotency_keys),
        ).fetchall()

    rows = [
        {"order_id": oid, "customer": customer, "idempotency_key": key,
         "amount": "0" if oid is None else str(amount), "result": result,
         "work_items": total, "done_items": done}
        for oid, customer, key, amount, result, total, done in results
    ]
    return {"scope": snapshot["scope"], "complete": True, "orders": rows}
