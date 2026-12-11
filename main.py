#!/usr/bin/env python3

import copy
import hashlib, json, logging, math, os, re, secrets, sys, urllib.parse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone

from downloads import download_opener
from environment import config
from geoip import GeoIP, GeoIPError
from logging_setup import configure_logging
from remnawave_api import ProfileConflictError, RemnawaveAPI
from vless import fetch_subscription, link_to_outbound
from xray_probe import XrayProbeError, check_outbound, check_speed, configure_xray_concurrency, require_xray

logger = logging.getLogger("remnawave.main")

TAG_PREFIX = "out-auto-"
DRY_RUN = "--dry-run" in sys.argv

def outbound_hash(outbound):
    content = copy.deepcopy(outbound)
    content.pop("tag", None)
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                         allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def subscription_hash(url):
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def probe_with_retries(outbound):
    for attempt in range(1, config.probe_attempts + 1):
        result = check_outbound(outbound, config.probe_urls, config.probe_timeout, config.xray_binary)
        if result and (not isinstance(result.latency_ms, (int, float))
                       or not math.isfinite(result.latency_ms) or result.latency_ms < 0):
            logger.warning("Outbound %s returned an invalid latency", outbound["tag"])
            result = None
        if result:
            if attempt > 1:
                logger.info("Outbound %s recovered on attempt %d/%d", outbound["tag"], attempt, config.probe_attempts)
            return result
        if attempt < config.probe_attempts:
            logger.warning("Retrying outbound %s (%d/%d)", outbound["tag"], attempt + 1, config.probe_attempts)
    return None


def get_outbound_address(outbound):
    """Extract the address from any outbound type (VLESS or Shadowsocks)."""
    settings = outbound.get("settings", {})
    if "vnext" in settings:
        return settings["vnext"][0]["address"]
    if "servers" in settings:
        return settings["servers"][0]["address"]
    raise ValueError("outbound has no address")


def probe_candidates(candidates, geoip):
    """Return passing candidates, checking a bounded number concurrently."""
    pending, results = {}, []
    with ThreadPoolExecutor(max_workers=config.probe_concurrency) as pool:
        try:
            for order, (outbound, sources) in enumerate(candidates):
                address = get_outbound_address(outbound)
                if geoip is not None and not geoip.is_european(address):
                    continue
                future = pool.submit(probe_with_retries, outbound)
                pending[future] = (outbound, sources, order)
                if len(pending) >= config.probe_concurrency:
                    done, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for future in done:
                        item, source_ids, position = pending.pop(future)
                        result = future.result()
                        if result:
                            results.append((item, source_ids, result, position))
            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    item, source_ids, position = pending.pop(future)
                    result = future.result()
                    if result:
                        results.append((item, source_ids, result, position))
        finally:
            for future in pending:
                future.cancel()
    results.sort(key=lambda item: (item[2].latency_ms, item[3]))
    return [(outbound, sources, result) for outbound, sources, result, _ in results]


def refresh_subscriptions(opener):
    """Fetch every source before accepting removals; deduplicate by config hash."""
    discovered = {}
    incomplete_sources = set()
    total = len(config.urls)
    for index, url in enumerate(config.urls, 1):
        try:
            links = fetch_subscription(url, opener)
        except (OSError, ValueError):
            logger.info("Reading subscription %d/%d [skipped %d invalid]", index, total, 0)
            incomplete_sources.add(subscription_hash(url))
            continue
        if not links:
            logger.info("Reading subscription %d/%d [skipped %d invalid]", index, total, 0)
            continue
        source = subscription_hash(url)
        valid_count = 0
        invalid_count = 0
        for link in links:
            try:
                name = urllib.parse.unquote(urllib.parse.urlsplit(link).fragment) or "node"
                slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")[:20] or "node"
                outbound = link_to_outbound(link, "")
                address = get_outbound_address(outbound)
                if not address:
                    raise ValueError("missing server address")
                digest = outbound_hash(outbound)
                outbound["tag"] = f"{TAG_PREFIX}{digest[:16]}-{slug}"
            except (ValueError, TypeError, KeyError, IndexError, UnicodeError):
                invalid_count += 1
                continue
            valid_count += 1
            if digest in discovered:
                if source not in discovered[digest][1]:
                    discovered[digest][1].append(source)
            else:
                discovered[digest] = (outbound, [source])
        if invalid_count:
            incomplete_sources.add(source)
        logger.info("Reading subscription %d/%d [skipped %d invalid]", index, total, invalid_count)
    return discovered, incomplete_sources


def rank_candidates(state):
    items = [item for item in state["outbounds"].values() if item.get("latency_ms") is not None]
    return sorted(items, key=lambda item: (-(item.get("download_mbps") or 0), item["latency_ms"],
                                           outbound_hash(item["outbound"])))


def _routing_tag_references(value):
    """Collect explicit outbound-tag references from a profile's routing rules."""
    if isinstance(value, dict):
        references = set()
        for key, child in value.items():
            if key in ("outboundTag", "fallbackTag") and isinstance(child, str):
                references.add(child)
            else:
                references.update(_routing_tag_references(child))
        return references
    if isinstance(value, list):
        return set().union(*(_routing_tag_references(item) for item in value)) if value else set()
    return set()


def publish_candidates(state, api, profile, run_id):
    original = profile.get("config", profile)
    if isinstance(original, str):
        original = json.loads(original)
    ranked = rank_candidates(state)
    selected = ranked[:config.max_outbounds]
    panel_references = _routing_tag_references(original.get("routing", {}))
    duplicate_tags = {}
    for outbound in original.get("outbounds", []):
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag.startswith(TAG_PREFIX):
            duplicate_tags.setdefault(outbound_hash(outbound), []).append(outbound)
    for item in selected:
        matches = duplicate_tags.get(outbound_hash(item["outbound"]), [])
        referenced = [candidate for candidate in matches if candidate.get("tag") in panel_references]
        if referenced:
            item["outbound"] = copy.deepcopy(referenced[0])
    if not selected:
        logger.error("No healthy replacement available; profile not changed")
        raise SystemExit(1)
    existing = original.get("outbounds", [])
    missing_fixed = {"direct", "block"} - {item.get("tag") for item in existing}
    if missing_fixed:
        logger.warning("Profile has no outbound(s): %s", ", ".join(sorted(missing_fixed)))
    base = [outbound for outbound in existing if not str(outbound.get("tag", "")).startswith(TAG_PREFIX)]
    proposed = base + [item["outbound"] for item in selected]
    removed_tags = {item.get("tag") for item in existing if isinstance(item.get("tag"), str)} - {
        item.get("tag") for item in proposed if isinstance(item.get("tag"), str)
    }
    referenced = removed_tags & panel_references
    if referenced:
        logger.error("Cannot remove %d managed outbound(s) referenced by routing rules; profile not changed", len(referenced))
        raise SystemExit(1)
    previous_managed = [item for item in existing if str(item.get("tag", "")).startswith(TAG_PREFIX)]
    proposed_managed = [item for item in proposed if str(item.get("tag", "")).startswith(TAG_PREFIX)]
    old_by_tag = {}
    for item in previous_managed:
        old_by_tag.setdefault(item.get("tag"), set()).add(outbound_hash(item))
    stable_tag_change = any(item.get("tag") in old_by_tag
                            and outbound_hash(item) not in old_by_tag[item.get("tag")]
                            for item in proposed_managed)
    if stable_tag_change:
        logger.error("A managed tag would be reused for a different configuration; profile not changed")
        raise SystemExit(1)
    if DRY_RUN:
        logger.info("Dry run: would publish %d healthy outbounds", len(selected))
        return selected, existing
    try:
        os.makedirs(config.backup_dir, exist_ok=True)
        backup = os.path.join(config.backup_dir, f"{config.profile}-{datetime.now():%Y%m%d-%H%M%S}-{run_id}.json")
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(profile, output, indent=2)
    except OSError:
        logger.error("Could not save profile backup; profile not changed")
        raise SystemExit(1) from None
    try:
        api.update_outbounds(config.profile, existing, proposed)
    except ProfileConflictError:
        logger.error("Panel outbounds changed externally; stopping without overwriting; backup: %s", backup)
        raise SystemExit(1) from None
    except SystemExit:
        logger.error("Panel update outcome is uncertain; inspect the panel before rerunning; backup: %s", backup)
        raise
    logger.info("Published %d healthy outbounds; backup: %s", len(selected), backup)
    return selected, proposed


def update_pool(state, passing):
    now = datetime.now(timezone.utc).isoformat()
    for outbound, sources, latency in passing:
        digest = outbound_hash(outbound)
        previous = state["outbounds"].get(digest, {})
        state["outbounds"][digest] = {
            "outbound": outbound,
            "sources": list(sources),
            "latency_ms": latency.latency_ms,
            "last_latency_ms": latency.latency_ms,
            "download_mbps": previous.get("download_mbps"),
            "checked_at": now,
        }


def refresh_speed(state, digests):
    # Speed tests are optional for retention; connectivity determines health.
    pending = {}
    with ThreadPoolExecutor(max_workers=config.probe_concurrency) as pool:
        try:
            for digest in digests:
                item = state["outbounds"].get(digest)
                if item is None:
                    continue
                future = pool.submit(check_speed, item["outbound"], config.speed_test_url,
                                     config.speed_test_bytes, config.probe_timeout, config.xray_binary)
                pending[future] = item
                if len(pending) >= config.probe_concurrency:
                    done, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for completed in done:
                        target = pending.pop(completed)
                        speed = completed.result()
                        if (speed and isinstance(speed.download_mbps, (int, float))
                                and math.isfinite(speed.download_mbps) and speed.download_mbps > 0):
                            target["download_mbps"] = speed.download_mbps
            while pending:
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for completed in done:
                    target = pending.pop(completed)
                    speed = completed.result()
                    if (speed and isinstance(speed.download_mbps, (int, float))
                            and math.isfinite(speed.download_mbps) and speed.download_mbps > 0):
                        target["download_mbps"] = speed.download_mbps
        finally:
            for future in pending:
                future.cancel()


def log_results(state, selected_items):
    logger.info("Best healthy outbounds:")
    source_numbers = {subscription_hash(url): index for index, url in enumerate(config.urls, 1)}
    for index, item in enumerate(selected_items, 1):
        sources = ",".join(str(source_numbers[s]) for s in item["sources"] if s in source_numbers) or "unknown"
        speed = item.get("download_mbps")
        logger.info("#%d subscription %s | %s | latency %.1f ms | download %s", index, sources,
                    item["outbound"]["tag"], item["latency_ms"],
                    f"{speed:.2f} Mbps" if speed is not None else "not measured")


def run_routines():
    logger.info("Starting %s", "dry run" if DRY_RUN else "profile maintenance")
    try:
        require_xray(config.xray_binary)
        configure_xray_concurrency(config.xray_concurrency)
        api = RemnawaveAPI(config.url, config.token, config.ssl_ctx)
        profile = api.get_profile(config.profile)
        opener = download_opener(config.proxy)
        geoip = None
        if config.geoip_country_codes:
            logger.info("Loading GeoIP databases")
            geoip = GeoIP(config.geoip_ipv4_url, config.geoip_ipv6_url, config.geoip_cache_dir, opener,
                          country_codes=config.geoip_country_codes)
        logger.info("Refreshing subscriptions")
        discovered, _ = refresh_subscriptions(opener)
        logger.info("Checking %d configurations", len(discovered))
        passing = probe_candidates(list(discovered.values()), geoip)
        candidates = {"outbounds": {}}
        update_pool(candidates, passing)
        if not rank_candidates(candidates):
            logger.error("No healthy replacement available; profile not changed")
            raise SystemExit(1)
        refresh_speed(candidates, list(candidates["outbounds"]))
        selected_items, _ = publish_candidates(candidates, api, profile, secrets.token_hex(4))
        log_results(candidates, selected_items)
        if DRY_RUN:
            logger.info("Dry run complete; profile not updated")
            print(json.dumps([item["outbound"] for item in selected_items[:2]], indent=2))
    except (GeoIPError, XrayProbeError) as e:
        logger.error("%s; stopping without further panel updates", e)
        raise SystemExit(1) from None


def main():
    try:
        run_routines()
    except KeyboardInterrupt:
        logger.warning("Interrupted by user; exiting gracefully")
        raise SystemExit(130) from None


if __name__ == "__main__":
    try:
        configure_logging(config.log_file)
    except OSError as e:
        sys.exit(f"cannot initialize log file: {e.strerror or 'filesystem error'}")
    try:
        main()
    except KeyboardInterrupt:
        logger.warning("Interrupted by user; exiting gracefully")
        sys.exit(130)
