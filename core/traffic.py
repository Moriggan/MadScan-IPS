"""Shared, offline capture analysis. All time buckets are aligned to UTC."""
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from math import inf, isfinite, nextafter

DEFAULTS = {"conn_per_sec": 20, "conn_per_min": 100, "large_packet_bytes": 100 * 1024**2}
PAGE_SIZE = 100
MAX_DETAILS = 30


def thresholds(values):
    result = DEFAULTS.copy()
    for key in DEFAULTS:
        try:
            n = int(values.get(key, 0))
        except (TypeError, ValueError, OverflowError):
            continue
        if n > 0:
            result[key] = n
    return result


def fields(pkt):
    """Prefer IP endpoints over the enclosing Ethernet frame, even with Raw data."""
    layer = next((pkt.getlayer(k) for k in ("IP", "IPv6", "ARP") if pkt.haslayer(k)), pkt)
    src = getattr(layer, "psrc", None) or getattr(layer, "src", "")
    dst = getattr(layer, "pdst", None) or getattr(layer, "dst", "")
    proto = next((k for k in ("DNS", "HTTP", "ARP", "ICMP", "TCP", "UDP", "IPv6", "IP")
                  if pkt.haslayer(k)), "Other")
    try:
        raw_time = pkt.time
        timestamp = float(raw_time)
        # Scapy's decimal nanoseconds can round up into the next UTC second.
        # Keep the closest float in the original second for both rates and exports.
        if timestamp.is_integer() and isinstance(raw_time, Decimal) and raw_time < int(timestamp):
            timestamp = nextafter(timestamp, -inf)
        if not isfinite(timestamp) or not 0 <= timestamp < 253402300800:
            timestamp = None
    except (TypeError, ValueError, AttributeError, OverflowError):
        timestamp = None
    return dict(time=timestamp, src=str(src or ""), dst=str(dst or ""), proto=proto, len=len(pkt))


def packet_to_row(pkt):
    return dict(fields(pkt), summary=pkt.summary())


def stamp(second):
    return datetime.fromtimestamp(second, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def timeline(seconds):
    if not seconds:
        return []
    first, last = min(seconds), max(seconds)
    # Preserve individual seconds for short scans and minutes for typical scans.
    width = next((w for w in (1, 5, 10, 30, 60, 300, 600, 1800, 3600)
                  if last // w - first // w < 60), (last - first) // 59 + 1)
    bins = Counter()
    for second, n in seconds.items():
        bins[second // width] += n
    return [{"start": stamp(k * width), "count": bins[k], "seconds": width}
            for k in range(first // width, last // width + 1)]


def analyze(packets, settings, protocol="", page=1, include_rows=False):
    limits = thresholds(settings)
    sources, protocols, seconds = Counter(), Counter(), Counter()
    rates = {1: Counter(), 60: Counter()}
    rows, alerts = [], []
    count = total_bytes = untimed = matching = large = 0
    offset = (max(1, page) - 1) * PAGE_SIZE
    for index, pkt in enumerate(packets):
        row = fields(pkt)
        count += 1
        total_bytes += row["len"]
        protocols[row["proto"]] += 1
        src = row["src"]
        if src:
            sources[src] += 1
        second = int(row["time"]) if row["time"] is not None else None
        if second is None:
            untimed += 1
        else:
            seconds[second] += 1
            if src:
                for width, buckets in rates.items():
                    buckets[src, second // width] += 1
        if row["len"] >= limits["large_packet_bytes"]:
            large += 1
            if len(alerts) < MAX_DETAILS:
                alerts.append(dict(source=src, metric="bytes", observed=row["len"],
                                   limit=limits["large_packet_bytes"],
                                   time=stamp(second) if second is not None else "Unknown"))
        if protocol and protocol != row["proto"]:
            continue
        if include_rows and offset <= matching < offset + PAGE_SIZE:
            rows.append(dict(row, idx=index + 1, summary=pkt.summary(),
                             clock=stamp(second) if second is not None else "Unknown"))
        matching += 1

    rule_count = large
    for width, key, unit in ((1, "conn_per_sec", "packets/s"), (60, "conn_per_min", "packets/min")):
        for (src, bucket), n in rates[width].items():
            if n >= limits[key]:
                rule_count += 1
                if len(alerts) < MAX_DETAILS:
                    alerts.append(dict(source=src, metric=unit, observed=n,
                                       limit=limits[key], time=stamp(bucket * width)))
    for row in rows:
        t, src = row["time"], row["src"]
        row["suspicious"] = row["len"] >= limits["large_packet_bytes"] or (
            t is not None and (rates[1][src, int(t)] >= limits["conn_per_sec"]
                               or rates[60][src, int(t) // 60] >= limits["conn_per_min"]))
    report = dict(packets=count, bytes=total_bytes, untimed=untimed, limits=limits,
                  source_count=len(sources), protocols=dict(protocols.most_common()),
                  series=timeline(seconds), rule_count=rule_count, alerts=alerts)
    return report, sources, rows, matching
