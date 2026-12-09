#!/usr/bin/env python3.10
"""Write IPs of Vectra hosts that still have active High or Critical detections."""

import argparse
import base64
import configparser
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HIGH_SEVERITY = {"high", "critical"}
HOST_FIELDS = "ip,last_source,name,threat,certainty,severity"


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
    api_version = cfg.get("api_version", "v3.4").strip() or "v3.4"
    output = cfg.get("output", "anomalous_ips.txt").strip() or "anomalous_ips.txt"
    if not url.startswith("https://"):
        raise SystemExit("url must start with https://")
    if not client_id or not client_secret or client_id == "CHANGE_ME" or client_secret == "CHANGE_ME":
        raise SystemExit("isi client_id dan client_secret di config.ini")
    if not api_version.startswith("v"):
        raise SystemExit("api_version harus seperti v3.4")
    return url, client_id, client_secret, api_version, output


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


def get_token(base_url, client_id, client_secret, context):
    basic = base64.b64encode("{0}:{1}".format(client_id, client_secret).encode()).decode()
    body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode()
    payload = request_json(
        base_url + "/oauth2/token",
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
            "all_active": "true",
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


def select_anomalous(hosts):
    chosen = []
    seen = set()
    for host in hosts:
        severity = str(host.get("severity") or "").strip().lower()
        if severity not in HIGH_SEVERITY:
            continue
        ip = host_ip(host)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        chosen.append(host)
    return chosen


def format_lines(hosts):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# vectra active hosts severity=High,Critical generated={0} count={1}".format(
            stamp, len(hosts)
        )
    ]
    for host in hosts:
        name = str(host.get("name") or "").replace("\t", " ").replace("\n", " ")
        lines.append(
            "\t".join(
                [
                    host_ip(host),
                    "threat={0}".format(host.get("threat")),
                    "certainty={0}".format(host.get("certainty")),
                    "severity={0}".format(host.get("severity")),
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
    return path


def self_check():
    sample = [
        {"ip": "10.1.2.3", "severity": "High", "threat": 82, "certainty": 71, "name": "pc-01"},
        {"ip": "10.1.2.4", "severity": "low", "threat": 10, "certainty": 10, "name": "pc-02"},
        {"ip": "10.1.2.5", "severity": "Medium", "threat": 40, "certainty": 40, "name": "pc-03"},
        {"ip": "", "last_source": "10.1.2.6", "severity": "Critical", "threat": 90, "certainty": 80, "name": "pc-04"},
        {"ip": "10.1.2.3", "severity": "Critical", "threat": 99, "certainty": 99, "name": "dup"},
        {"ip": "", "last_source": "", "severity": "High", "name": "noip"},
    ]
    ips = [host_ip(host) for host in select_anomalous(sample)]
    assert ips == ["10.1.2.3", "10.1.2.6"], ips
    text = format_lines(select_anomalous(sample))
    assert "10.1.2.4" not in text and "10.1.2.5" not in text
    assert text.startswith("# vectra active hosts severity=High,Critical")
    print("self-check ok")


def main():
    parser = argparse.ArgumentParser(
        description="Save IPs of Vectra hosts with active High or Critical severity."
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
    url, client_id, client_secret, api_version, output = require_settings(cfg)
    context = ssl_context(cfg)
    token = get_token(url, client_id, client_secret, context)
    chosen = select_anomalous(fetch_hosts(url, api_version, token, context))
    path = write_output(args.config, output, format_lines(chosen))
    print("wrote {0} ip(s) to {1}".format(len(chosen), path))


if __name__ == "__main__":
    main()
