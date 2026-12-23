"""Identity evidence is for presentation only. Never feed it to AP control."""
from __future__ import annotations

import re
import unicodedata

from .database import TYPES

BRAND_ICONS = frozenset("apple huawei xiaomi samsung lenovo tp-link synology qnap aqara tuya".split())
FIELDS = ("name", "brand", "model", "type", "os")
EDITABLE = FIELDS[:-1]
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
RANKS = ("unknown", "low", "medium", "high")


def valid_mac(mac):
    return bool(isinstance(mac, str) and MAC.fullmatch(mac) and not int(mac[:2], 16) & 1
                and mac != "00:00:00:00:00:00")


def clean(value, limit=96):
    if not isinstance(value, str):
        return ""
    text = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    return " ".join(text.split())[:limit]


def validate_edit(patch):
    if not isinstance(patch, dict) or not patch or set(patch) - set(EDITABLE):
        raise ValueError("Invalid identity fields")
    result = {}
    for key, value in patch.items():
        if value is None or value == "":
            result[key] = None
        elif (isinstance(value, str) and clean(value) and clean(value) == value.strip()
              and len(value) <= 96 and (key != "type" or value in TYPES)):
            result[key] = value.strip()
        else:
            raise ValueError("Invalid identity value")
    return result


def classify(db, mac, signals, manual, settings):
    """One vote per source and candidate. Independent corroboration raises confidence."""
    evidence = {key: [] for key in FIELDS}
    private = bool(int(mac[:2], 16) & 2)
    vendor = db.vendor(mac) if settings["oui"] and not private else None

    def vote(key, source, value, reason, score):
        value = clean(value)
        bucket = evidence[key]
        if not value or len(bucket) >= 12 or any(
            e["source"] == source and e["value"].casefold() == value.casefold() for e in bucket
        ):
            return
        bucket.append(dict(source=source, value=value, reason=clean(reason), score=score))

    reported_model = any(settings[k] and clean((signals.get(k) or {}).get("model"))
                         for k in ("hostname", "option60", "mdns", "ssdp"))
    for source in ("hostname", "option60", "mdns", "ssdp", "option55"):
        if not settings[source]:
            continue
        info = signals.get(source) or {}
        if source == "option55":
            pattern = info.get("pattern", "")
            os_name = db.meta["fingerprints"].get(pattern)
            if os_name:
                vote("os", source, os_name, pattern, 1)
            continue
        if info.get("name"):
            vote("name", source, info["name"], "reported_name", 3 if source == "hostname" else 2)
        # A short hostname like "Mac" is only a hint. Never interpret
        # substrings such as "machine" or "mac-address" as a platform.
        if source in ("hostname", "mdns", "ssdp"):
            name = clean(info.get("name")).casefold()
            for field, value in db.meta.get("exact_names", {}).get(name, {}).items():
                vote(field, source, value, name, 2)
        for field in ("model", "brand"):
            if info.get(field):
                vote(field, source, info[field], "reported_" + field, 2)
        samples = [clean(info.get(k), 160).casefold() for k in ("name", "brand", "model", "service", "vendor")]
        if not any(samples):
            continue
        for token, values in db.meta["rules"]:
            # A model token must end at a boundary (TS-2640 is not TS-264).
            model_rule = "model" in values
            if not any(token in text for text in samples):
                continue
            pattern = r"(?<![a-z0-9])" + re.escape(token)
            if model_rule:
                pattern += r"(?![a-z0-9+]|[- ._](?:pro|max|plus|ultra|lite|mini|se|fe)(?:$|[^a-z]))"
            if not any(token in text and re.search(pattern, text) for text in samples if text):
                continue
            for key, value in values.items():
                if key == "model" and reported_model:
                    continue
                vote(key, source, value, token, 2)
    values, confidence, conflicts = {}, {}, []
    sources = set()
    if vendor:
        sources.add("oui")
        evidence["nic_vendor"] = [dict(source="oui", reason=mac[:8].upper(), value=vendor)]
    for key in FIELDS:
        groups = {}
        for item in evidence[key]:
            sources.add(item["source"])
            folded = item["value"].casefold()
            group = groups.setdefault(folded, [0, item["value"]])
            group[0] += item.pop("score")
        score, value = max(groups.values(), default=(0, None), key=lambda row: row[0])
        score = min(3, score)
        if len(groups) > 1:
            conflicts.append(key)
            score = max(1, score - 1)
            if sum(min(3, g[0]) for g in groups.values() if g[1] != value) >= score + 1:
                score = 1
        if key in manual:
            sources.add("manual")
            value, score = manual[key], 3
            evidence[key].insert(0, dict(source="manual", value=value, reason="manual"))
        confidence[key] = RANKS[score]
        values[key] = value if score >= 2 else None
    brand = (values["brand"] or "").casefold()
    icon = values["type"] or "other"
    if confidence["brand"] == "high" and brand in BRAND_ICONS and ("brand" in manual or "brand" not in conflicts):
        icon = "brand-" + brand
    return dict(**values, nic_vendor=vendor, private_mac=private, confidence=confidence,
                sources=sorted(sources), conflicts=conflicts, manual=bool(manual), manual_name="name" in manual, overrides=dict(manual),
                icon=icon, evidence=evidence, rules_version=db.version)


def summary(detail):
    return {k: v for k, v in detail.items() if k not in ("evidence", "overrides", "rules_version")}


def common(rows):
    """Keep only fields shared by all revisions, including explicit False and zero."""
    if not rows or not all(isinstance(r, dict) for r in rows):
        return {}
    out = {}
    for k, v in rows[0].items():
        if isinstance(v, dict):
            shared = common([r.get(k) for r in rows])
            if shared:
                out[k] = shared
        elif all(r.get(k) == v for r in rows):
            out[k] = v
    return out


def capabilities(db, device):
    """Match exact JOIN fields. Document the scope of previous tests, never grant writes."""
    join = {k: device[k] for k in ("max_radios", "radios_in_use", "channels") if device.get(k)}
    key = tuple(device.get(k) for k in ("model", "hardware", "firmware"))
    profile = next((p for p in db.meta["profiles"] if (p["model"], p["hardware"], p["firmware"]) == key), None)
    known = any(p["model"] == key[0] and p["hardware"] == key[1] for p in db.meta["profiles"])
    cap = dict(matched=False, reason="firmware_changed" if known else "unknown_profile",
               join=join, version=db.version, radios=[], features={}, writable=False)
    specs = db.catalog.get(str(key[0]).strip().upper())
    # Hardware specifications are advisory. Firmware verification is separate.
    model = str(key[0]).strip().upper()
    catalog = db.meta.get("hardware_limits", {})
    exact = model + "@" + str(key[1])
    matches = [exact] if exact in catalog else [k for k in catalog if k.rpartition("@")[0] == model]
    if matches:
        cap["hardware_match"] = "exact" if exact in catalog else "model"
        cap["hardware_versions"] = [k.rpartition("@")[2] for k in matches]
        cap["hardware_limits"] = common([catalog[k] for k in matches])
        cap["ap_details"] = common([db.meta.get("ap_details", {}).get(k, {}) for k in matches])
    if specs:
        cap["specifications"] = specs
    cap["reported"] = {k: {"source": "join", "state": "declared", "value": v} for k, v in join.items()}
    # Keep the original data for audit and resolve authority per field.
    resolved, sources = {}, {}
    for band in ("2.4", "5", "6"):
        info, origin = {}, {}
        for source, values in (("join", {"channels": [c for c in join.get("channels", []) if
                                     (band == "2.4" and c <= 14) or (band == "5" and 32 <= c <= 177)]}),
                               ("apdb", cap.get("hardware_limits", {}).get(band, {})),
                               ("apdb", cap.get("ap_details", {}).get(band, {}))):
            for field, value in values.items():
                name = "channels" if field == "mutex_channel" else field
                if name not in info and value != []:
                    info[name], origin[name] = value, source
        for field in ("clients", "ssids", "width_mhz", "mbps"):
            for scope in ("FIT", "FAT"):
                candidates = [r[field][band] for r in specs or [] if r.get("scope", "FAT") == scope
                              and band in r.get(field, {})]
                if field not in info and candidates:
                    if all(v == candidates[0] for v in candidates):
                        info[field], origin[field] = candidates[0], scope
                    break
        if info:
            resolved[band], sources[band] = info, origin
    cap.update(resolved=resolved, sources=sources)
    if not profile:
        return cap
    # JOIN gives a count. A station report can also supply a concrete radio
    # number. A missing/idle radio is not evidence of a mismatch.
    radios = {radio["id"] for radio in profile["radios"]}
    observed = {sta["radio"] for sta in device.get("stations") or ()
                if type(sta.get("radio")) is int and sta["radio"] > 0}
    try:
        consistent = (int(join.get("max_radios", len(radios))) == len(radios)
                      and 0 <= int(join.get("radios_in_use", 0)) <= len(radios))
    except (TypeError, ValueError, OverflowError):
        consistent = False
    if not consistent or not observed <= radios:
        cap["reason"] = "conflict"
        return cap
    cap.update(matched=True, reason="exact", verified_on=profile["verified_on"], conditions=profile["conditions"])
    for radio in profile["radios"]:
        # These are legacy controller defaults, not a supported range or live RF telemetry.
        entry = dict(**radio, source="profile", state="experimental")
        limits = profile.get("radio_limits", {}).get(str(radio["id"]))
        if limits:
            entry["limits"] = limits
        cap["radios"].append(entry)
    for name, (state, value) in profile["features"].items():
        cap["features"][name] = dict(state=state, value=value,
                                     source="test" if state == "verified" else "profile")
    return cap
