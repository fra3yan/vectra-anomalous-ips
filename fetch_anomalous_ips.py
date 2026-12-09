#!/usr/bin/env python3
"""Write Vectra host IPs that match the configured severity and watch_ip.txt."""

import argparse
import base64
import configparser
import ipaddress
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from isolate_xdr_endpoints import beside, read_ips

LEVELS = {1: "low", 2: "medium", 3: "high", 4: "critical"}
HOST_FIELDS = "name,last_source,t_score,c_score,state"


def load_config(path):
    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(path, encoding="utf-8"):
        raise SystemExit("config not found: {0}".format(path))
    if "vectra" not in parser:
        raise SystemExit("config missing [vectra] section")
    return parser["vectra"]


def require_settings(cfg):
    url = cfg.get("url", "").strip().rstrip("/")
    client_id = cfg.get("client_id", "").strip()
    client_secret = cfg.get("client_secret", "").strip()
    api_version = cfg.get("api_version", "v2.5").strip() or "v2.5"
    output = cfg.get("output", "anomalous_ips.txt").strip() or "anomalous_ips.txt"
    levels = parse_levels(cfg.get("severity_levels", "3,4"))
    if not url.startswith("https://"):
        raise SystemExit("url must start with https://")
    if not client_id or not client_secret or client_id == "CHANGE_ME" or client_secret == "CHANGE_ME":
        raise SystemExit("isi client_id dan client_secret di config.ini")
    if not api_version.startswith("v"):
        raise SystemExit("api_version harus seperti v2.5")
    return url, client_id, client_secret, api_version, output, levels


def parse_levels(raw):
    chosen = set()
    for part in str(raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        if part not in ("1", "2", "3", "4"):
            raise SystemExit("severity_levels harus 1, 2, 3, atau 4")
        chosen.add(LEVELS[int(part)])
    if not chosen:
        raise SystemExit("isi severity_levels, contoh: 3,4")
    return chosen


def level_label(levels):
    return ",".join(name.capitalize() for name in ("low", "medium", "high", "critical") if name in levels)


def ssl_context(cfg):
    if cfg.getboolean("insecure", fallback=False):
        return ssl._create_unverified_context()
    ca_bundle = cfg.get("ca_bundle", "").strip()
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def request_json(url, context, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method)
    for key, value in (headers or {}).items():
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


def get_token(base_url, api_version, client_id, client_secret, context):
    basic = base64.b64encode("{0}:{1}".format(client_id, client_secret).encode()).decode()
    body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode()
    payload = request_json(
        "{0}/api/{1}/oauth2/token".format(base_url, api_version),
        context,
        method="POST",
        data=body,
        headers={
            "Authorization": "Basic {0}".format(basic),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    token = payload.get("access_token")
    if not token:
        raise SystemExit("oauth response missing access_token")
    return token


def fetch_hosts(base_url, api_version, token, context):
    query = urllib.parse.urlencode(
        {
            "state": "active",
            "fields": HOST_FIELDS,
            "page_size": "500",
        }
    )
    url = "{0}/api/{1}/hosts?{2}".format(base_url, api_version, query)
    hosts = []
    seen = set()
    while url and url not in seen:
        seen.add(url)
        payload = request_json(
            url,
            context,
            headers={"Authorization": "Bearer {0}".format(token), "Accept": "application/json"},
        )
        hosts.extend(payload.get("results") or [])
        nxt = payload.get("next")
        url = urllib.parse.urljoin(base_url + "/", nxt) if nxt else None
    return hosts


def host_ip(host):
    ip = str(host.get("ip") or "").strip()
    if ip:
        return ip
    return str(host.get("last_source") or "").strip()


def host_scores(host):
    threat = host.get("threat")
    if threat is None:
        threat = host.get("t_score")
    certainty = host.get("certainty")
    if certainty is None:
        certainty = host.get("c_score")
    return threat, certainty


def host_severity(host):
    raw = str(host.get("severity") or "").strip().lower()
    if raw:
        return raw
    threat, certainty = host_scores(host)
    try:
        threat = int(threat)
        certainty = int(certainty)
    except (TypeError, ValueError):
        return ""
    if threat >= 50 and certainty >= 50:
        return "critical"
    if threat >= 50:
        return "high"
    if certainty >= 50:
        return "medium"
    return "low"


def select_watched(hosts, watch_ips):
    chosen = []
    for host in hosts:
        try:
            ip = str(ipaddress.ip_address(host_ip(host)))
        except ValueError:
            continue
        if ip in watch_ips:
            chosen.append(host)
    return chosen


def select_anomalous(hosts, levels):
    chosen = []
    seen = set()
    for host in hosts:
        severity = host_severity(host)
        if severity not in levels:
            continue
        ip = host_ip(host)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        chosen.append(host)
    return chosen


def format_lines(hosts, levels):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# vectra active hosts severity={0} generated={1} count={2}".format(
            level_label(levels), stamp, len(hosts)
        )
    ]
    for host in hosts:
        name = str(host.get("name") or "").replace("\t", " ").replace("\n", " ")
        threat, certainty = host_scores(host)
        lines.append(
            "\t".join(
                [
                    host_ip(host),
                    "threat={0}".format(threat),
                    "certainty={0}".format(certainty),
                    "severity={0}".format(host_severity(host).capitalize()),
                    "name={0}".format(name),
                ]
            )
        )
    return "\n".join(lines) + "\n"


def write_output(config_path, output, text):
    path = Path(output)
    if not path.is_absolute():
        path = Path(config_path).resolve().parent / path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    tmp.replace(path)
    for line in text.splitlines():
        print(line, flush=True)
    return path


def self_check():
    sample = [
        {"ip": "10.1.2.3", "severity": "High", "threat": 82, "certainty": 71, "name": "pc-01"},
        {"ip": "10.1.2.4", "severity": "low", "threat": 10, "certainty": 10, "name": "pc-02"},
        {"ip": "10.1.2.5", "severity": "Medium", "threat": 40, "certainty": 40, "name": "pc-03"},
        {"ip": "", "last_source": "10.1.2.6", "severity": "Critical", "threat": 90, "certainty": 80, "name": "pc-04"},
        {"ip": "10.1.2.3", "severity": "Critical", "threat": 99, "certainty": 99, "name": "dup"},
        {"ip": "", "last_source": "", "severity": "High", "name": "noip"},
        {"last_source": "10.9.9.1", "t_score": 80, "c_score": 90, "name": "brain-crit"},
        {"last_source": "10.9.9.2", "t_score": 80, "c_score": 10, "name": "brain-high"},
        {"last_source": "10.9.9.3", "t_score": 10, "c_score": 80, "name": "brain-med"},
        {"last_source": "10.9.9.4", "t_score": 10, "c_score": 10, "name": "brain-low"},
    ]
    high = parse_levels("3,4")
    ips = [host_ip(host) for host in select_anomalous(sample, high)]
    assert ips == ["10.1.2.3", "10.1.2.6", "10.9.9.1", "10.9.9.2"], ips
    text = format_lines(select_anomalous(sample, high), high)
    assert "10.1.2.4" not in text and "10.1.2.5" not in text
    assert text.startswith("# vectra active hosts severity=High,Critical")
    low = [host_ip(host) for host in select_anomalous(sample, parse_levels("1,2"))]
    assert low == ["10.1.2.4", "10.1.2.5", "10.9.9.3", "10.9.9.4"], low
    watched = select_watched(select_anomalous(sample, high), {"10.1.2.3", "10.9.9.2"})
    assert [host_ip(host) for host in watched] == ["10.1.2.3", "10.9.9.2"], watched
    print("self-check ok")


def main():
    parser = argparse.ArgumentParser(
        description="Save IPs of active Vectra hosts whose severity is listed in config."
    )
    parser.add_argument(
        "--config",
        default=str(Path(__file__).with_name("config.ini")),
        help="path to config.ini (default: beside this script)",
    )
    parser.add_argument("--self-check", action="store_true", help="run the local check and exit")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return

    cfg = load_config(args.config)
    url, client_id, client_secret, api_version, output, levels = require_settings(cfg)
    context = ssl_context(cfg)
    token = get_token(url, api_version, client_id, client_secret, context)
    chosen = select_anomalous(fetch_hosts(url, api_version, token, context), levels)
    watch = cfg.get("watch_ips", "watch_ip.txt").strip() or "watch_ip.txt"
    chosen = select_watched(chosen, read_ips(beside(args.config, watch)))
    path = write_output(args.config, output, format_lines(chosen, levels))
    print("wrote {0} ip(s) to {1}".format(len(chosen), path))


if __name__ == "__main__":
    main()
