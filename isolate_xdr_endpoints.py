#!/usr/bin/env python3
"""Isolate Cortex XDR endpoints whose IP is in both anomalous_ips.txt and watch_ip.txt."""

import argparse
import configparser
import hashlib
import ipaddress
import json
import secrets
import ssl
import string
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SKIP_ISOLATION = {"AGENT_ISOLATED", "AGENT_PENDING_ISOLATION", "ISOLATED", "PENDING_ISOLATION"}
PAGE = 100


def load_config(path):
    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(path, encoding="utf-8"):
        raise SystemExit("config not found: {0}".format(path))
    if "xdr" not in parser:
        raise SystemExit("config missing [xdr] section")
    return parser["xdr"]


def beside(config_path, value):
    path = Path(value)
    if not path.is_absolute():
        path = Path(config_path).resolve().parent / path
    return path


def require_settings(cfg):
    url = cfg.get("url", "").strip().rstrip("/")
    api_key_id = cfg.get("api_key_id", "").strip()
    api_key = cfg.get("api_key", "").strip()
    auth = cfg.get("auth", "standard").strip().lower() or "standard"
    if not url.startswith("https://"):
        raise SystemExit("url must start with https://")
    if not api_key_id or not api_key or api_key_id == "CHANGE_ME" or api_key == "CHANGE_ME":
        raise SystemExit("isi api_key_id dan api_key di xdr_config.ini")
    if auth not in ("standard", "advanced"):
        raise SystemExit("auth harus standard atau advanced")
    return url, api_key_id, api_key, auth


def ssl_context(cfg):
    if cfg.getboolean("insecure", fallback=False):
        return ssl._create_unverified_context()
    ca_bundle = cfg.get("ca_bundle", "").strip()
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def parse_ips(text):
    found = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            found.add(str(ipaddress.ip_address(line.split()[0])))
        except ValueError:
            continue
    return found


def read_ips(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise SystemExit("file not found: {0}".format(path))
    return parse_ips(text)


def endpoint_ips(endpoint):
    raw = endpoint.get("ip") or []
    if isinstance(raw, str):
        raw = [raw]
    found = []
    for item in raw:
        try:
            found.append(str(ipaddress.ip_address(str(item).strip())))
        except ValueError:
            continue
    return found


def endpoints_to_isolate(endpoints, wanted):
    chosen = []
    seen = set()
    covered = set()
    for endpoint in endpoints:
        matched = [ip for ip in endpoint_ips(endpoint) if ip in wanted]
        if not matched:
            continue
        covered.update(matched)
        state = str(endpoint.get("is_isolated") or "").strip().upper()
        endpoint_id = str(endpoint.get("endpoint_id") or "").strip()
        if state in SKIP_ISOLATION or not endpoint_id or endpoint_id in seen:
            continue
        seen.add(endpoint_id)
        chosen.append(
            {
                "endpoint_id": endpoint_id,
                "ips": matched,
                "name": endpoint.get("endpoint_name") or endpoint.get("host_name") or "",
            }
        )
    return chosen, covered


def isolate_body(endpoint_ids):
    if len(endpoint_ids) == 1:
        return {"request_data": {"endpoint_id": endpoint_ids[0]}}
    return {
        "request_data": {
            "filters": [
                {"field": "endpoint_id_list", "operator": "in", "value": list(endpoint_ids)}
            ]
        }
    }


def auth_headers(api_key_id, api_key, auth):
    headers = {"Content-Type": "application/json", "x-xdr-auth-id": str(api_key_id)}
    if auth == "standard":
        headers["Authorization"] = api_key
        return headers
    alphabet = string.ascii_letters + string.digits
    nonce = "".join(secrets.choice(alphabet) for _ in range(64))
    timestamp = str(int(time.time() * 1000))
    raw = "{0}{1}{2}".format(api_key, nonce, timestamp)
    headers["Authorization"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    headers["x-xdr-nonce"] = nonce
    headers["x-xdr-timestamp"] = timestamp
    return headers


def post_json(url, body, headers, context):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, context=context, timeout=120) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise SystemExit("HTTP {0} {1}: {2}".format(exc.code, exc.reason, detail)) from exc
    except urllib.error.URLError as exc:
        raise SystemExit("request failed: {0}".format(exc.reason)) from exc
    except json.JSONDecodeError as exc:
        raise SystemExit("response was not JSON: {0}".format(exc)) from exc


def chunks(items, size):
    items = list(items)
    for start in range(0, len(items), size):
        yield items[start : start + size]


def fetch_endpoints(base_url, ips, headers, context):
    found = []
    endpoint = base_url + "/public_api/v1/endpoints/get_endpoint"
    for group in chunks(sorted(ips), 50):
        start = 0
        while True:
            payload = post_json(
                endpoint,
                {
                    "request_data": {
                        "filters": [{"field": "ip_list", "operator": "in", "value": group}],
                        "search_from": start,
                        "search_to": start + PAGE,
                    }
                },
                headers,
                context,
            )
            reply = payload.get("reply") or {}
            page = reply.get("endpoints") or []
            found.extend(page)
            total = reply.get("total_count")
            start += len(page)
            if not page or (total is not None and start >= int(total)):
                break
    return found


def watched_items(items, watch_ips):
    kept = []
    for item in items:
        ips = [ip for ip in item["ips"] if ip in watch_ips]
        if not ips:
            continue
        kept.append(dict(item, ips=ips))
    return kept


def log_lines(items, reply, stamp, action="isolate"):
    action_id = reply.get("action_id") or ""
    lines = []
    for item in items:
        name = str(item["name"] or "").replace("\t", " ").replace("\n", " ")
        lines.append(
            "{0}\t{1}\tendpoint={2}\tname={3}\taction_id={4}\taction={5}".format(
                stamp, ",".join(item["ips"]), item["endpoint_id"], name, action_id, action
            )
        )
    return lines


def append_log(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(line + "\n")
            print(line, flush=True)


def isolate_endpoints(base_url, chosen, headers, context, log_path, watch_path):
    url = base_url + "/public_api/v1/endpoints/isolate"
    watch_ips = read_ips(watch_path)
    chosen = watched_items(chosen, watch_ips)
    by_id = {item["endpoint_id"]: item for item in chosen}
    replies = []
    for group in chunks(list(by_id), 1000):
        watch_ips = read_ips(watch_path)
        group_items = watched_items([by_id[endpoint_id] for endpoint_id in group], watch_ips)
        if not group_items:
            continue
        payload = post_json(
            url,
            isolate_body([item["endpoint_id"] for item in group_items]),
            headers,
            context,
        )
        reply = payload.get("reply") or {}
        watch_ips = read_ips(watch_path)
        logged = watched_items(group_items, watch_ips)
        if not logged:
            continue
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        append_log(log_path, log_lines(logged, reply, stamp))
        replies.append(reply)
    return replies


def self_check():
    anomalous = "\n".join(
        [
            "# vectra active hosts severity=High,Critical generated=t count=2",
            "10.1.2.3\tthreat=82\tcertainty=71\tseverity=High\tname=pc-01",
            "10.1.2.9\tthreat=64\tcertainty=40\tseverity=Critical\tname=pc-09",
        ]
    )
    watch = "# comment\n10.1.2.9\n10.9.9.9\n"
    wanted = parse_ips(anomalous) & parse_ips(watch)
    assert wanted == {"10.1.2.9"}, wanted
    endpoints = [
        {"endpoint_id": "a", "ip": ["10.1.2.9"], "is_isolated": "AGENT_UNISOLATED", "endpoint_name": "pc-09"},
        {"endpoint_id": "b", "ip": ["10.1.2.3"], "is_isolated": "AGENT_UNISOLATED", "endpoint_name": "pc-01"},
        {"endpoint_id": "c", "ip": ["10.1.2.9"], "is_isolated": "AGENT_ISOLATED", "endpoint_name": "old"},
        {"endpoint_id": "a", "ip": ["10.1.2.9"], "is_isolated": "AGENT_UNISOLATED", "endpoint_name": "dup"},
    ]
    chosen, covered = endpoints_to_isolate(endpoints, wanted)
    assert [item["endpoint_id"] for item in chosen] == ["a"], chosen
    assert covered == {"10.1.2.9"}, covered
    only_isolated, covered_isolated = endpoints_to_isolate(endpoints[2:3], wanted)
    assert only_isolated == [] and covered_isolated == {"10.1.2.9"}
    watched = watched_items(
        [{"ips": ["10.1.2.9", "10.1.2.3"], "endpoint_id": "a", "name": "pc-09"}],
        {"10.1.2.9"},
    )
    assert watched[0]["ips"] == ["10.1.2.9"]
    assert watched_items(watched, set()) == []
    assert log_lines(
        [{"ips": ["10.1.2.9"], "endpoint_id": "a", "name": "pc-09"}],
        {"action_id": "42"},
        "t",
    ) == ["t\t10.1.2.9\tendpoint=a\tname=pc-09\taction_id=42\taction=isolate"]
    assert isolate_body(["a"]) == {"request_data": {"endpoint_id": "a"}}
    body = isolate_body(["a", "b"])
    assert body["request_data"]["filters"][0]["value"] == ["a", "b"]
    print("self-check ok")


def main():
    parser = argparse.ArgumentParser(
        description="Isolate Cortex XDR endpoints listed in both anomalous_ips.txt and watch_ip.txt."
    )
    parser.add_argument(
        "--config",
        default=str(Path(__file__).with_name("xdr_config.ini")),
        help="path to xdr_config.ini (default: beside this script)",
    )
    parser.add_argument("--self-check", action="store_true", help="run the local check and exit")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return

    cfg = load_config(args.config)
    anomalous_path = beside(args.config, cfg.get("anomalous_ips", "anomalous_ips.txt").strip())
    watch_path = beside(args.config, cfg.get("watch_ips", "watch_ip.txt").strip())
    log_path = beside(args.config, cfg.get("isolate_list", "isolate_list.txt").strip())
    wanted = read_ips(anomalous_path) & read_ips(watch_path)
    if not wanted:
        print("no ip in both lists")
        return

    url, api_key_id, api_key, auth = require_settings(cfg)
    headers = auth_headers(api_key_id, api_key, auth)
    context = ssl_context(cfg)
    chosen, covered = endpoints_to_isolate(fetch_endpoints(url, wanted, headers, context), wanted)
    missing = sorted(wanted - covered)
    if not chosen and not missing:
        print("already isolated")
        return
    for item in chosen:
        print(
            "isolate {0} endpoint={1} name={2}".format(
                ",".join(item["ips"]), item["endpoint_id"], item["name"]
            )
        )
    if chosen:
        replies = isolate_endpoints(url, chosen, headers, context, log_path, watch_path)
        if not replies:
            print("no ip in watch_ip.txt")
        else:
            for reply in replies:
                print(
                    "action_id={0} endpoints_count={1}".format(
                        reply.get("action_id"), reply.get("endpoints_count")
                    )
                )
            print("logged {0}".format(log_path))
    for ip in missing:
        print("no endpoint for {0}".format(ip))
    if missing:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
