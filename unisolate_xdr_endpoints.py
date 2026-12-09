#!/usr/bin/env python3.10
"""Unisolate Cortex XDR endpoints recorded in isolate_list.txt but absent from anomalous_ips.txt."""

import argparse
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

from isolate_xdr_endpoints import (
    append_log,
    auth_headers,
    beside,
    chunks,
    isolate_body,
    load_config,
    log_lines,
    parse_ips,
    post_json,
    read_ips,
    require_settings,
    ssl_context,
)


def parse_isolate_list(text):
    latest = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        fields = {}
        for part in parts[2:]:
            if "=" in part:
                key, value = part.split("=", 1)
                fields[key] = value
        endpoint_id = fields.get("endpoint", "").strip()
        ips = []
        for token in parts[1].split(","):
            try:
                ips.append(str(ipaddress.ip_address(token.strip())))
            except ValueError:
                continue
        if not endpoint_id or not ips:
            continue
        latest[endpoint_id] = {
            "endpoint_id": endpoint_id,
            "ips": ips,
            "name": fields.get("name", ""),
            "action": fields.get("action", "isolate").strip().lower() or "isolate",
        }
    return latest


def to_unisolate(latest, anomalous_ips):
    chosen = []
    for item in latest.values():
        if item["action"] != "isolate":
            continue
        if any(ip in anomalous_ips for ip in item["ips"]):
            continue
        chosen.append(item)
    return chosen


def read_isolate_list(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        raise SystemExit("file not found: {0}".format(path))
    return parse_isolate_list(text)


def unisolate_endpoints(base_url, chosen, headers, context, log_path):
    url = base_url + "/public_api/v1/endpoints/unisolate"
    by_id = {item["endpoint_id"]: item for item in chosen}
    replies = []
    for group in chunks(list(by_id), 1000):
        payload = post_json(url, isolate_body(group), headers, context)
        reply = payload.get("reply") or {}
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        append_log(
            log_path,
            log_lines([by_id[endpoint_id] for endpoint_id in group], reply, stamp, action="unisolate"),
        )
        replies.append(reply)
    return replies


def self_check():
    anomalous = "10.1.2.3\tthreat=82\tseverity=High\tname=pc-01\n"
    isolate_log = "\n".join(
        [
            "t1\t10.1.2.9\tendpoint=a\tname=pc-09\taction_id=1\taction=isolate",
            "t2\t10.1.2.3\tendpoint=b\tname=pc-01\taction_id=2",
            "t3\t10.9.9.9\tendpoint=c\tname=old\taction_id=3\taction=isolate",
            "t4\t10.9.9.9\tendpoint=c\tname=old\taction_id=4\taction=unisolate",
        ]
    )
    chosen = to_unisolate(parse_isolate_list(isolate_log), parse_ips(anomalous))
    assert [item["endpoint_id"] for item in chosen] == ["a"], chosen
    print("self-check ok")


def main():
    parser = argparse.ArgumentParser(
        description="Unisolate endpoints that are in isolate_list.txt but not in anomalous_ips.txt."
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
    log_path = beside(args.config, cfg.get("isolate_list", "isolate_list.txt").strip())
    chosen = to_unisolate(read_isolate_list(log_path), read_ips(anomalous_path))
    if not chosen:
        print("nothing to unisolate")
        return

    url, api_key_id, api_key, auth = require_settings(cfg)
    headers = auth_headers(api_key_id, api_key, auth)
    context = ssl_context(cfg)
    for item in chosen:
        print(
            "unisolate {0} endpoint={1} name={2}".format(
                ",".join(item["ips"]), item["endpoint_id"], item["name"]
            )
        )
    for reply in unisolate_endpoints(url, chosen, headers, context, log_path):
        print(
            "action_id={0} endpoints_count={1}".format(
                reply.get("action_id"), reply.get("endpoints_count")
            )
        )
    print("logged {0}".format(log_path))


if __name__ == "__main__":
    main()
