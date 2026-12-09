from arbpulse_feed import DISCLAIMER, format_opportunities_csv, format_webhook_payload


def test_csv_export_header_and_rows():
    opps = [
        {
            "event": "BTC above 100k",
            "pm_yes": 0.43,
            "kl_yes": 0.55,
            "gross_spread_pct": 12.0,
            "net_spread_pct": 5.2,
            "two_leg_cost": 0.90,
            "strategy": "read-only-snapshot",
        }
    ]
    out = format_opportunities_csv(opps)
    lines = out.strip().splitlines()
    assert lines[0] == "event,pm_yes,kl_yes,gross_spread_pct,net_spread_pct,two_leg_cost,strategy"
    assert "BTC above 100k,0.43,0.55,12.0,5.2,0.9,read-only-snapshot" in lines[1]


def test_webhook_payload_filters_and_includes_disclaimer():
    opps = [
        {"event": "Low spread", "pm_yes": 0.5, "kl_yes": 0.51, "net_spread_pct": 0.5, "two_leg_cost": 0.99},
        {"event": "High spread", "pm_yes": 0.4, "kl_yes": 0.54, "net_spread_pct": 6.1, "two_leg_cost": 0.89},
    ]
    payload = format_webhook_payload(opps, min_net_spread_pct=2.0)
    assert payload["mode"] == "read-only-informational"
    assert payload["disclaimer"] == DISCLAIMER
    assert payload["count"] == 1
    assert payload["opportunities"][0]["event"] == "High spread"
