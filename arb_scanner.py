"""
Multi-CLOB Arbitrage Scanner (Hardened v1.1.0)
==============================================
Strictly read-only pricing divergence scanner between Polymarket and Kalshi
prediction markets.

Security & Reliability Guarantees (Red-Team Hardened 2026-12-04):
- Strictly READ-ONLY HTTP guard: refuses any non-GET/HEAD request so the
  scanner can NEVER place orders, transfer funds, or mutate exchange state.
- Secret-redaction sink on all stderr logs & exceptions.
- Strict numeric bounds validation: rejects NaN, Inf, <=0.0, >=1.0 prices
  and guards against ZeroDivisionError.
- Honest two-leg cost model using actual yes_price + no_price (never fantasy
  1 - yes_price) plus configurable taker-fee adjustment.
- ANSI/control-character sanitization on all untrusted market titles.
- Pure JSON stdout in `--output json` mode (diagnostics go to stderr).
- Deep-copied config defaults (no global credential mutation).
- Working Kalshi Trade API v2 public market discovery + optional RSA-PSS signing.
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import json
import math
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import requests
import yaml

# ---------------------------------------------------------------------------
# Security Helpers (Redaction, Sanitization, Read-Only HTTP Guard)
# ---------------------------------------------------------------------------

_ANSI_CTRL_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x1f\x7f]")
_SECRET_PATTERNS = [
    re.compile(r"(KALSHI-ACCESS-(?:KEY|SIGNATURE)\s*[:=]\s*)([^\s,'\"]+)", re.I),
    re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]{8,})", re.I),
    re.compile(r"((?:api[_-]?key|token|secret|password|private[_-]?key)\s*[:=]\s*)([^\s,'\"]+)", re.I),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]
_TOKEN_WORD_RE = re.compile(r"[a-z0-9]+")


def redact_secrets(text: str, extra_secrets: Optional[list[str]] = None) -> str:
    """Strip credentials, PEM keys, and auth headers before any stderr output."""
    out = str(text)
    if extra_secrets:
        for sec in extra_secrets:
            if sec and len(sec) >= 4:
                out = out.replace(sec, "<REDACTED>")
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(r"\1<REDACTED>", out)
        else:
            out = pat.sub("<REDACTED_PRIVATE_KEY>", out)
    return out


def sanitize_text(text: Any, max_len: int = 120) -> str:
    """Remove ANSI escape sequences & control chars from untrusted API titles."""
    cleaned = _ANSI_CTRL_RE.sub(" ", str(text or "Unknown"))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return (cleaned or "Unknown")[:max_len]


def parse_valid_probability(val: Any) -> Optional[float]:
    """Return finite probability strictly inside (0.0, 1.0), else None."""
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f <= 0.0 or f >= 1.0:
        return None
    return f


def parse_non_negative_float(val: Any, default: float = 0.0) -> float:
    try:
        f = float(val)
        return f if (math.isfinite(f) and f >= 0.0) else default
    except (TypeError, ValueError):
        return default


class ReadOnlySession(requests.Session):
    """Fail-closed requests.Session subclass allowing ONLY GET and HEAD."""

    ALLOWED_METHODS = frozenset({"GET", "HEAD"})

    def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> requests.Response:
        m = (method or "").upper().strip()
        if m not in self.ALLOWED_METHODS:
            raise PermissionError(
                f"ReadOnlySession blocked disallowed HTTP method '{m}' to {urlparse(url).netloc}"
            )
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise PermissionError(f"ReadOnlySession requires HTTPS; rejected scheme '{parsed.scheme}'")
        return super().request(m, url, *args, **kwargs)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class MarketPrice:
    """Normalised price snapshot for a single binary market on one platform."""
    platform: str
    event_slug: str
    event_title: str
    yes_price: float   # strictly (0.0, 1.0)
    no_price: float    # strictly (0.0, 1.0)
    volume: float      # total traded volume in USD


@dataclass
class ArbOpportunity:
    """
    A detected pricing divergence between Polymarket and Kalshi using real
    two-leg YES+NO prices and fee-adjusted net profit.
    """
    event_title: str
    poly_slug: str
    kalshi_ticker: str
    strategy: str              # e.g. "BUY PM YES + KL NO" or "BUY KL YES + PM NO"
    poly_yes: float
    kalshi_yes: float
    spread_pct: float
    cost_per_unit: float       # Actual combined YES + NO cost (pre-fee)
    implied_profit_pct: float  # Gross (1 - cost) / cost * 100
    net_profit_pct: float      # Fee-adjusted net profit %


# ---------------------------------------------------------------------------
# Polymarket Client (Read-Only)
# ---------------------------------------------------------------------------

class PolymarketClient:
    """Fetches active binary markets from Polymarket's public Gamma API (read-only)."""

    GAMMA_URL = "https://gamma-api.polymarket.com/markets"

    def __init__(self, timeout: int = 10, gamma_url: Optional[str] = None):
        self.timeout = max(1, int(timeout))
        self.gamma_url = gamma_url or self.GAMMA_URL
        self.session = ReadOnlySession()
        self.session.headers.update({"User-Agent": "multi-clob-arb-scanner/1.1"})

    def fetch_markets(self, keyword: str, limit: int = 50) -> list[MarketPrice]:
        try:
            params = {
                "active": "true",
                "closed": "false",
                "limit": max(1, min(int(limit), 100)),
                "q": str(keyword)[:100],
            }
            r = self.session.get(self.gamma_url, params=params, timeout=self.timeout)
            r.raise_for_status()
            markets = r.json()
            if not isinstance(markets, list):
                return []

            results: list[MarketPrice] = []
            for m in markets:
                if not isinstance(m, dict) or not m.get("outcomePrices"):
                    continue
                try:
                    prices = (
                        json.loads(m["outcomePrices"])
                        if isinstance(m["outcomePrices"], str)
                        else m["outcomePrices"]
                    )
                    if not isinstance(prices, list) or len(prices) < 2:
                        continue
                    yes_price = parse_valid_probability(prices[0])
                    no_price = parse_valid_probability(prices[1])
                    if yes_price is None or no_price is None:
                        continue

                    results.append(MarketPrice(
                        platform="polymarket",
                        event_slug=sanitize_text(m.get("slug", ""), max_len=120),
                        event_title=sanitize_text(m.get("question", "Unknown"), max_len=120),
                        yes_price=yes_price,
                        no_price=no_price,
                        volume=parse_non_negative_float(m.get("volume", 0)),
                    ))
                except (KeyError, ValueError, TypeError, json.JSONDecodeError):
                    continue

            return results

        except requests.RequestException as e:
            print(f"[Polymarket] Request error: {redact_secrets(str(e))}", file=sys.stderr)
            return []
        except Exception as e:
            print(f"[Polymarket] Unexpected error: {redact_secrets(str(e))}", file=sys.stderr)
            return []


# ---------------------------------------------------------------------------
# Kalshi Client (Read-Only Trade API v2 + Optional RSA-PSS Auth)
# ---------------------------------------------------------------------------

class KalshiClient:
    """
    Fetches open markets from Kalshi's Trade API v2 (strictly read-only).
    Public market discovery works without credentials; optional RSA-PSS
    credentials are supported for authenticated read endpoints.
    """

    PROD_URL = "https://api.elections.kalshi.com/trade-api/v2"
    DEMO_URL = "https://demo-api.kalshi.co/trade-api/v2"

    def __init__(
        self,
        api_key_id: Optional[str] = None,
        private_key_path: Optional[str] = None,
        use_demo: bool = False,
        timeout: int = 10,
        base_url: Optional[str] = None,
    ):
        self.base_url = (base_url or (self.DEMO_URL if use_demo else self.PROD_URL)).rstrip("/")
        self.api_key_id = api_key_id or os.environ.get("KALSHI_API_KEY_ID")
        self.private_key_path = private_key_path or os.environ.get("KALSHI_PRIVATE_KEY_PATH")
        self.timeout = max(1, int(timeout))
        self.session = ReadOnlySession()
        self.session.headers.update({"User-Agent": "multi-clob-arb-scanner/1.1"})
        self._private_key = None
        self._authenticated = False

        if self.api_key_id and self.private_key_path:
            self._setup_auth()

    def _setup_auth(self) -> None:
        """Load RSA private key safely for RSA-PSS request signing (read-only)."""
        try:
            key_path = Path(self.private_key_path).expanduser().resolve()
            if not key_path.is_file():
                print("[Kalshi] Private key file not found; falling back to public read-only markets API.", file=sys.stderr)
                return
            from cryptography.hazmat.primitives import serialization  # type: ignore

            pem_bytes = key_path.read_bytes()
            self._private_key = serialization.load_pem_private_key(pem_bytes, password=None)
            self._authenticated = True
        except Exception as e:
            print(
                f"[Kalshi] RSA auth setup failed ({redact_secrets(str(e), [self.api_key_id or ''])}); "
                "using public read-only markets API.",
                file=sys.stderr,
            )
            self._private_key = None
            self._authenticated = False

    def _sign_headers(self, method: str, path: str) -> dict[str, str]:
        """Build Kalshi RSA-PSS auth headers for GET requests only."""
        if not self._authenticated or self._private_key is None or not self.api_key_id:
            return {}
        if method.upper() != "GET":
            raise PermissionError("KalshiClient refuses to sign non-GET requests.")

        from cryptography.hazmat.primitives import hashes  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import padding  # type: ignore

        ts_ms = str(int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000))
        msg = f"{ts_ms}GET{path}".encode("utf-8")
        sig = self._private_key.sign(
            msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH),
            hashes.SHA256(),
        )
        return {
            "KALSHI-ACCESS-KEY": self.api_key_id,
            "KALSHI-ACCESS-TIMESTAMP": ts_ms,
            "KALSHI-ACCESS-SIGNATURE": base64.b64encode(sig).decode("ascii"),
        }

    def fetch_markets(self, keyword: str, limit: int = 50) -> list[MarketPrice]:
        """Query Kalshi Trade API v2 for open markets and filter by keyword."""
        try:
            path = "/trade-api/v2/markets"
            params = {
                "status": "open",
                "limit": max(1, min(int(limit) * 2, 200)),
            }
            headers = self._sign_headers("GET", path)
            r = self.session.get(
                f"{self.base_url}/markets",
                params=params,
                headers=headers,
                timeout=self.timeout,
            )
            r.raise_for_status()
            data = r.json()
            markets = data.get("markets", []) if isinstance(data, dict) else []

            kw_tokens = set(_TOKEN_WORD_RE.findall(str(keyword).lower()))
            results: list[MarketPrice] = []
            for m in markets:
                if not isinstance(m, dict):
                    continue
                title = sanitize_text(m.get("title") or m.get("subtitle") or "Unknown", max_len=120)
                if kw_tokens:
                    t_tokens = set(_TOKEN_WORD_RE.findall(title.lower()))
                    if not (kw_tokens & t_tokens):
                        continue

                # Prefer executable ask prices when present; fall back to bid/last in cents (0-100)
                raw_yes = m.get("yes_ask") if m.get("yes_ask") not in (None, 0) else m.get("yes_bid")
                raw_no = m.get("no_ask") if m.get("no_ask") not in (None, 0) else m.get("no_bid")
                if raw_yes is None or raw_no is None:
                    continue

                yes_val = float(raw_yes) / 100.0 if float(raw_yes) > 1.0 else float(raw_yes)
                no_val = float(raw_no) / 100.0 if float(raw_no) > 1.0 else float(raw_no)
                yes_price = parse_valid_probability(yes_val)
                no_price = parse_valid_probability(no_val)
                if yes_price is None or no_price is None:
                    continue

                results.append(MarketPrice(
                    platform="kalshi",
                    event_slug=sanitize_text(m.get("ticker", ""), max_len=80),
                    event_title=title,
                    yes_price=yes_price,
                    no_price=no_price,
                    volume=parse_non_negative_float(m.get("volume", 0)),
                ))
                if len(results) >= limit:
                    break

            return results

        except requests.RequestException as e:
            print(f"[Kalshi] Request error: {redact_secrets(str(e), [self.api_key_id or ''])}", file=sys.stderr)
            return []
        except Exception as e:
            print(f"[Kalshi] Unexpected error: {redact_secrets(str(e), [self.api_key_id or ''])}", file=sys.stderr)
            return []


# ---------------------------------------------------------------------------
# Arb Detector (Honest Two-Leg Cost + Fee-Adjusted Net Profit)
# ---------------------------------------------------------------------------

_STOP_WORDS = frozenset({
    "will", "the", "a", "an", "by", "in", "on", "to", "be", "of",
    "at", "or", "and", "is", "for", "that", "this", "from", "with",
    "are", "was", "has", "have", "had", "end", "before", "after",
})


def _title_tokens(title: str) -> set[str]:
    return {w for w in _TOKEN_WORD_RE.findall(title.lower()) if w not in _STOP_WORDS and len(w) >= 2}


def find_arb_opportunities(
    poly_markets: list[MarketPrice],
    kalshi_markets: list[MarketPrice],
    min_spread_pct: float = 3.0,
    min_word_overlap: int = 3,
    poly_fee_pct: float = 2.0,
    kalshi_fee_pct: float = 2.0,
) -> list[ArbOpportunity]:
    """
    Cross-match markets between platforms using punctuation-normalized tokens
    and compute real two-leg YES+NO cost (never assuming NO == 1 - YES).
    """
    opportunities: list[ArbOpportunity] = []
    seen_pairs: set[tuple[str, str]] = set()

    for pm in poly_markets:
        if parse_valid_probability(pm.yes_price) is None or parse_valid_probability(pm.no_price) is None:
            continue
        pm_words = _title_tokens(pm.event_title)

        for km in kalshi_markets:
            if parse_valid_probability(km.yes_price) is None or parse_valid_probability(km.no_price) is None:
                continue
            pair_key = (pm.event_slug or pm.event_title, km.event_slug or km.event_title)
            if pair_key in seen_pairs:
                continue

            km_words = _title_tokens(km.event_title)
            if len(pm_words & km_words) < min_word_overlap:
                continue

            spread = abs(pm.yes_price - km.yes_price) * 100.0
            if not math.isfinite(spread) or spread < min_spread_pct:
                continue

            # Honest two-leg cost calculation using actual YES & NO quotes
            leg_pm_yes_kl_no = pm.yes_price + km.no_price
            leg_kl_yes_pm_no = km.yes_price + pm.no_price
            if leg_pm_yes_kl_no <= leg_kl_yes_pm_no:
                total_cost = leg_pm_yes_kl_no
                strategy = "BUY PM YES + KL NO"
            else:
                total_cost = leg_kl_yes_pm_no
                strategy = "BUY KL YES + PM NO"

            if not math.isfinite(total_cost) or total_cost <= 0.0 or total_cost >= 1.0:
                continue

            gross_profit = 1.0 - total_cost
            gross_profit_pct = (gross_profit / total_cost) * 100.0
            # Conservative fee estimate on winning payout/edge
            est_fee = (max(0.0, poly_fee_pct) + max(0.0, kalshi_fee_pct)) / 200.0 * gross_profit
            net_profit_pct = ((gross_profit - est_fee) / total_cost) * 100.0

            seen_pairs.add(pair_key)
            opportunities.append(ArbOpportunity(
                event_title=sanitize_text(pm.event_title, max_len=120),
                poly_slug=sanitize_text(pm.event_slug, max_len=120),
                kalshi_ticker=sanitize_text(km.event_slug, max_len=80),
                strategy=strategy,
                poly_yes=round(pm.yes_price, 4),
                kalshi_yes=round(km.yes_price, 4),
                spread_pct=round(spread, 2),
                cost_per_unit=round(total_cost, 4),
                implied_profit_pct=round(gross_profit_pct, 2),
                net_profit_pct=round(net_profit_pct, 2),
            ))

    return sorted(opportunities, key=lambda x: x.net_profit_pct, reverse=True)


# ---------------------------------------------------------------------------
# Config Loader (Deep Copy — Zero Global Mutation)
# ---------------------------------------------------------------------------

DEFAULT_CONFIG: dict[str, Any] = {
    "keywords": ["bitcoin", "trump", "federal reserve", "election", "inflation"],
    "min_spread_pct": 3.0,
    "min_word_overlap": 3,
    "market_limit": 50,
    "output_format": "table",   # "table" | "json"
    "poly_fee_pct": 2.0,
    "kalshi_fee_pct": 2.0,
    "polymarket": {
        "enabled": True,
        "timeout": 10,
    },
    "kalshi": {
        "enabled": True,
        "use_demo": False,
        "timeout": 10,
        "api_key_id": None,
        "private_key_path": None,
    },
}


def load_config(path: Optional[str] = None) -> dict[str, Any]:
    """Load configuration from YAML overlaying onto a deep copy of DEFAULT_CONFIG."""
    config = copy.deepcopy(DEFAULT_CONFIG)

    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            user_cfg = yaml.safe_load(f) or {}
        if isinstance(user_cfg, dict):
            for k, v in user_cfg.items():
                if isinstance(v, dict) and isinstance(config.get(k), dict):
                    config[k] = {**config[k], **v}
                else:
                    config[k] = v

    if os.environ.get("KALSHI_API_KEY_ID"):
        config["kalshi"]["api_key_id"] = os.environ["KALSHI_API_KEY_ID"]
    if os.environ.get("KALSHI_PRIVATE_KEY_PATH"):
        config["kalshi"]["private_key_path"] = os.environ["KALSHI_PRIVATE_KEY_PATH"]

    return config


# ---------------------------------------------------------------------------
# Output Formatters
# ---------------------------------------------------------------------------

def print_table(opportunities: list[ArbOpportunity]) -> None:
    if not opportunities:
        print("\nNo arb opportunities found above threshold.")
        return

    print(f"\n{len(opportunities)} Opportunit{'y' if len(opportunities) == 1 else 'ies'} Found\n")
    col = f"{'Event':<46} {'PM YES':>7} {'KL YES':>7} {'Spread':>7} {'Net%':>7} {'Cost':>7} {'Leg'}"
    print(col)
    print("-" * len(col))

    for opp in opportunities[:20]:
        print(
            f"{opp.event_title[:46]:<46} "
            f"{opp.poly_yes:>7.3f} "
            f"{opp.kalshi_yes:>7.3f} "
            f"{opp.spread_pct:>6.1f}% "
            f"{opp.net_profit_pct:>6.1f}% "
            f"{opp.cost_per_unit:>7.3f} "
            f"{opp.strategy}"
        )


def print_json(opportunities: list[ArbOpportunity]) -> None:
    print(json.dumps([asdict(o) for o in opportunities], indent=2))


# ---------------------------------------------------------------------------
# Main Scanner (Progress logs strictly to stderr -> pure JSON stdout!)
# ---------------------------------------------------------------------------

def run_scan(config: dict[str, Any], quiet: bool = False) -> list[ArbOpportunity]:
    poly_cfg = config["polymarket"]
    kalshi_cfg = config["kalshi"]

    poly_client = PolymarketClient(
        timeout=poly_cfg.get("timeout", 10),
        gamma_url=poly_cfg.get("gamma_url"),
    )
    kalshi_client = KalshiClient(
        api_key_id=kalshi_cfg.get("api_key_id"),
        private_key_path=kalshi_cfg.get("private_key_path"),
        use_demo=kalshi_cfg.get("use_demo", False),
        timeout=kalshi_cfg.get("timeout", 10),
        base_url=kalshi_cfg.get("prod_url") if not kalshi_cfg.get("use_demo") else kalshi_cfg.get("demo_url"),
    )

    log = (lambda msg: None) if quiet else (lambda msg: print(msg, file=sys.stderr))

    log("=" * 72)
    log("  MULTI-CLOB ARB SCANNER  |  Polymarket + Kalshi  |  v1.1.0 (Read-Only)")
    log("  github.com/up2itnow0822/multi-clob-arb-scanner")
    log("=" * 72)

    all_opps: list[ArbOpportunity] = []
    seen_global: set[tuple[str, str]] = set()

    for keyword in config["keywords"]:
        log(f"\nScanning: '{sanitize_text(keyword, 60)}'")

        poly_markets = (
            poly_client.fetch_markets(keyword, limit=config["market_limit"])
            if poly_cfg.get("enabled", True)
            else []
        )
        kalshi_markets = (
            kalshi_client.fetch_markets(keyword, limit=config["market_limit"])
            if kalshi_cfg.get("enabled", True)
            else []
        )
        log(f"  Polymarket: {len(poly_markets):3} markets  |  Kalshi: {len(kalshi_markets):3} markets")

        opps = find_arb_opportunities(
            poly_markets,
            kalshi_markets,
            min_spread_pct=config["min_spread_pct"],
            min_word_overlap=config["min_word_overlap"],
            poly_fee_pct=config.get("poly_fee_pct", 2.0),
            kalshi_fee_pct=config.get("kalshi_fee_pct", 2.0),
        )
        for o in opps:
            key = (o.poly_slug or o.event_title, o.kalshi_ticker or o.event_title)
            if key not in seen_global:
                seen_global.add(key)
                all_opps.append(o)

    all_opps.sort(key=lambda x: x.net_profit_pct, reverse=True)
    return all_opps


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-CLOB Arb Scanner — strictly read-only prediction-market spread scanner.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", "-c", default="config.yml", help="Path to YAML config file")
    parser.add_argument("--keywords", "-k", nargs="+", help="Keywords to scan (overrides config)")
    parser.add_argument("--threshold", "-t", type=float, help="Minimum spread %% to report")
    parser.add_argument("--output", "-o", choices=["table", "json"], help="Output format")
    parser.add_argument("--demo", action="store_true", help="Use Kalshi demo environment")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress stderr progress logs")
    args = parser.parse_args()

    config = load_config(args.config)
    if args.keywords:
        config["keywords"] = args.keywords
    if args.threshold is not None:
        config["min_spread_pct"] = args.threshold
    if args.output:
        config["output_format"] = args.output
    if args.demo:
        config["kalshi"]["use_demo"] = True

    fmt = config.get("output_format", "table")
    opportunities = run_scan(config, quiet=args.quiet or (fmt == "json"))

    if fmt == "json":
        print_json(opportunities)
    else:
        print_table(opportunities)
        print("\n" + "-" * 72)
        print("Disclaimer: Read-only market data. Verify fees, liquidity & resolution rules.")
        print("-" * 72)


if __name__ == "__main__":
    main()
