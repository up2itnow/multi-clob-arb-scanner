#!/usr/bin/env python3
"""
Red-Team Security & Reliability Regression Suite for multi-clob-arb-scanner
---------------------------------------------------------------------------
Tests all 8 findings discovered during the 2026-12-04 adversarial audit:
  1. ReadOnlySession blocks POST/PUT/DELETE/PATCH and non-HTTPS schemes
  2. Secret-redaction sink strips API keys, Bearer tokens, and PEM keys
  3. ZeroDivisionError & NaN/Inf/out-of-bounds price corruption rejected cleanly
  4. Real two-leg YES+NO cost math (rejects fantasy 1-YES fake arbs!)
  5. load_config deep-copies DEFAULT_CONFIG (no cross-call credential leak)
  6. ANSI escape / control-char injection sanitized on untrusted titles
  7. Pure JSON stdout in --output json mode (no banner pollution)
  8. Punctuation-normalized matching + cross-keyword deduplication + Kalshi v2 client
"""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import arb_scanner as scanner  # noqa: E402


class TestMultiClobRedTeam(unittest.TestCase):
    def test_01_readonly_session_blocks_write_methods_and_http(self) -> None:
        sess = scanner.ReadOnlySession()
        for bad_method in ("POST", "PUT", "DELETE", "PATCH"):
            with self.assertRaises(PermissionError):
                sess.request(bad_method, "https://api.elections.kalshi.com/trade-api/v2/orders")
        with self.assertRaises(PermissionError):
            sess.request("GET", "http://insecure.example.com/markets")

    def test_02_secret_redaction_strips_keys_headers_and_pem(self) -> None:
        raw = (
            "Failed KALSHI-ACCESS-KEY=my_super_secret_12345 Bearer eyJhbGciOi.secret.token "
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        )
        red = scanner.redact_secrets(raw, extra_secrets=["my_super_secret_12345"])
        self.assertNotIn("my_super_secret_12345", red)
        self.assertNotIn("eyJhbGciOi.secret.token", red)
        self.assertNotIn("MIIEowIBAAKCAQEA", red)
        self.assertIn("<REDACTED>", red)

    def test_03_nan_inf_zero_division_and_bounds_rejected(self) -> None:
        bad_poly = [
            scanner.MarketPrice("polymarket", "s1", "Will Bitcoin reach 150k December?", 0.0, 1.0, 1000.0),
            scanner.MarketPrice("polymarket", "s2", "Will Bitcoin reach 150k December?", float("nan"), 0.5, 1000.0),
            scanner.MarketPrice("polymarket", "s3", "Will Bitcoin reach 150k December?", float("inf"), 0.5, 1000.0),
            scanner.MarketPrice("polymarket", "s4", "Will Bitcoin reach 150k December?", -0.2, 1.2, 1000.0),
        ]
        kalshi = [
            scanner.MarketPrice("kalshi", "K1", "Will Bitcoin reach 150k December", 0.5, 0.5, 1000.0),
        ]
        # Must NOT raise ZeroDivisionError and must return 0 bogus opportunities
        opps = scanner.find_arb_opportunities(bad_poly, kalshi, min_spread_pct=1.0, min_word_overlap=3)
        self.assertEqual(opps, [])

    def test_04_honest_two_leg_cost_rejects_fake_spread_arb(self) -> None:
        # Old code assumed NO = 1 - YES -> thought 0.40 + (1 - 0.55) = 0.85 was an arb!
        # Real wide-spread orderbook: PM YES=0.40, PM NO=0.65; KL YES=0.55, KL NO=0.62
        # Leg A: 0.40 + 0.62 = 1.02 (>= 1.0, NO arb!); Leg B: 0.55 + 0.65 = 1.20 (NO arb!)
        pm = [scanner.MarketPrice("polymarket", "p1", "Bitcoin above 100k end December", 0.40, 0.65, 5000.0)]
        kl = [scanner.MarketPrice("kalshi", "K1", "Bitcoin above 100k end December", 0.55, 0.62, 5000.0)]
        self.assertEqual(scanner.find_arb_opportunities(pm, kl, min_spread_pct=3.0), [])

        # Real arb: PM YES=0.40, PM NO=0.62; KL YES=0.55, KL NO=0.48 -> Leg A = 0.88 (< 1.0!)
        kl_real = [scanner.MarketPrice("kalshi", "K2", "Bitcoin above 100k end December?", 0.55, 0.48, 5000.0)]
        opps = scanner.find_arb_opportunities(pm, kl_real, min_spread_pct=3.0)
        self.assertEqual(len(opps), 1)
        self.assertAlmostEqual(opps[0].cost_per_unit, 0.88, places=4)
        self.assertEqual(opps[0].strategy, "BUY PM YES + KL NO")
        self.assertGreater(opps[0].net_profit_pct, 10.0)
        self.assertLess(opps[0].net_profit_pct, opps[0].implied_profit_pct)  # fees applied

    def test_05_load_config_does_not_mutate_global_defaults(self) -> None:
        with patch.dict(os.environ, {"KALSHI_API_KEY_ID": "temp_secret_id", "KALSHI_PRIVATE_KEY_PATH": "/tmp/k.pem"}):
            c1 = scanner.load_config(None)
            self.assertEqual(c1["kalshi"]["api_key_id"], "temp_secret_id")
        # Global DEFAULT_CONFIG must remain completely unmutated!
        self.assertIsNone(scanner.DEFAULT_CONFIG["kalshi"]["api_key_id"])
        self.assertIsNone(scanner.DEFAULT_CONFIG["kalshi"]["private_key_path"])

    def test_06_ansi_escape_injection_sanitized(self) -> None:
        dirty = "\x1b[31mFAKE ALERT\x1b[0m\n\rBitcoin above 100k"
        clean = scanner.sanitize_text(dirty)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\n", clean)
        self.assertIn("Bitcoin above 100k", clean)

    def test_07_kalshi_v2_public_fetch_and_pure_json_stdout(self) -> None:
        mock_poly_resp = MagicMock()
        mock_poly_resp.json.return_value = [
            {"slug": "btc-100k", "question": "Will Bitcoin exceed 100k in December?", "outcomePrices": '["0.40", "0.62"]', "volume": "50000"}
        ]
        mock_kalshi_resp = MagicMock()
        mock_kalshi_resp.json.return_value = {
            "markets": [
                {"ticker": "KXBTC-100K", "title": "Will Bitcoin exceed 100k in December", "yes_ask": 55, "no_ask": 48, "volume": 12000}
            ]
        }

        cfg = scanner.load_config(None)
        cfg["keywords"] = ["bitcoin", "december"]  # overlapping keywords must dedupe!
        cfg["output_format"] = "json"

        with patch.object(scanner.ReadOnlySession, "get", side_effect=[mock_poly_resp, mock_kalshi_resp, mock_poly_resp, mock_kalshi_resp]):
            buf = io.StringIO()
            with redirect_stdout(buf):
                opps = scanner.run_scan(cfg, quiet=True)
                scanner.print_json(opps)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(len(parsed), 1)  # deduplicated across both keywords!
            self.assertEqual(parsed[0]["kalshi_ticker"], "KXBTC-100K")


if __name__ == "__main__":
    unittest.main(verbosity=2)
