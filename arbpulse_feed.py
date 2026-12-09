"""ArbPulse read-only spread feed formatters (CSV & Discord/Telegram/Webhook alerts).

Strictly informational / read-only data formatting — zero trade execution, zero custody.
"""
from __future__ import annotations

import csv
import io
from typing import Any, Iterable

DISCLAIMER = (
    "Informational software / paper-simulation tool only — "
    "not investment, trading, legal, or tax advice; no guaranteed profits."
)

CSV_COLUMNS = [
    "event",
    "pm_yes",
    "kl_yes",
    "gross_spread_pct",
    "net_spread_pct",
    "two_leg_cost",
    "strategy",
]


def _field(item: Any, key: str, default: Any = "") -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def format_opportunities_csv(opportunities: Iterable[Any]) -> str:
    """Serialize read-only spread opportunities to RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for opp in opportunities:
        writer.writerow(
            {
                "event": _field(opp, "event", _field(opp, "title", "")),
                "pm_yes": _field(opp, "pm_yes", _field(opp, "polymarket_yes", "")),
                "kl_yes": _field(opp, "kl_yes", _field(opp, "kalshi_yes", "")),
                "gross_spread_pct": _field(opp, "gross_spread_pct", _field(opp, "spread_pct", "")),
                "net_spread_pct": _field(opp, "net_spread_pct", _field(opp, "profit_pct", "")),
                "two_leg_cost": _field(opp, "two_leg_cost", _field(opp, "cost", "")),
                "strategy": _field(opp, "strategy", "read-only-snapshot"),
            }
        )
    return buf.getvalue()


def format_webhook_payload(
    opportunities: Iterable[Any],
    *,
    min_net_spread_pct: float = 0.0,
    max_items: int = 10,
) -> dict[str, Any]:
    """Build a strictly read-only JSON payload suitable for Discord/Telegram/Slack webhooks."""
    filtered: list[dict[str, Any]] = []
    for opp in opportunities:
        net = float(_field(opp, "net_spread_pct", _field(opp, "profit_pct", 0.0)) or 0.0)
        if net < min_net_spread_pct:
            continue
        filtered.append(
            {
                "event": str(_field(opp, "event", _field(opp, "title", "Unknown")))[:120],
                "pm_yes": _field(opp, "pm_yes", _field(opp, "polymarket_yes", None)),
                "kl_yes": _field(opp, "kl_yes", _field(opp, "kalshi_yes", None)),
                "net_spread_pct": round(net, 4),
                "two_leg_cost": _field(opp, "two_leg_cost", _field(opp, "cost", None)),
            }
        )
        if len(filtered) >= max_items:
            break

    return {
        "service": "arbpulse",
        "mode": "read-only-informational",
        "disclaimer": DISCLAIMER,
        "count": len(filtered),
        "opportunities": filtered,
    }
