#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""Citrix NetScaler exposure check -- CTX697305 cluster (OVIA).

Configuration-aware, inventory-side: the lead flaw in this bulletin
bites by configuration, not by build alone, so the checker takes the
build AND the configured feature set from an operator-supplied
inventory (JSON or CSV) and never probes an appliance.

Lead: CVE-2026-107412, CVSS 4.0 9.5 (NetScaler CNA). Multiple memory
overflows, unauthenticated, when the appliance is configured as a
Gateway (SSL VPN, ICA Proxy, CVPN, or RDP Proxy) or as an AAA virtual
server. Affected before 14.1-73.57 and before 13.1-64.39; fixed in
those builds.

Partner: CVE-2026-107415, CVSS 4.0 9.3 (NetScaler CNA), same builds,
requires an Email OTP action in the configuration.

Cluster on the same bulletin, each CVSS 8.7 and feature-keyed:
CVE-2026-107411 (RTSP ALG), CVE-2026-107413 (SAML action),
CVE-2026-107414 (WebAuth action), CVE-2026-111340 (KBA).

Status on the record at build time (Dec 2026): bulletin disclosed
Nov 13, 2026; neither lead nor partner sits in CISA KEV, no public
proof of concept is on record, EPSS sits near 0.31% and 0.33%. No
exploitation is claimed.

Standing caveats: verdicts cover the appliances and fields supplied.
A build on a branch the bulletin lines do not cover returns UNKNOWN,
never a pass. Feature fields left unrecorded return UNKNOWN on the
lead line, because exposure turns on configuration.
"""
import argparse
import csv
import io
import json
import sys

FIXED = {"14.1": (73, 57), "13.1": (64, 39)}
GATEWAY_TYPES = {"ssl-vpn", "sslvpn", "ica-proxy", "icaproxy", "cvpn",
                 "rdp-proxy", "rdpproxy", "gateway"}
CLUSTER = [("CVE-2026-107411", "rtsp_alg", "RTSP ALG"),
           ("CVE-2026-107413", "saml_action", "SAML action"),
           ("CVE-2026-107414", "webauth_action", "WebAuth action"),
           ("CVE-2026-111340", "kba", "KBA")]

HEADER = ("NetScaler check -- CTX697305: CVE-2026-107412 (CVSS 4.0 "
          "9.5, unauthenticated memory overflows on Gateway or AAA "
          "configurations; fixed 14.1-73.57 / 13.1-64.39) and "
          "CVE-2026-107415 (9.3, Email OTP action), plus four 8.7 "
          "feature-keyed cluster records. Not in KEV; no public PoC "
          "on record.")

CAVEAT = ("Standing caveat: verdicts cover the appliances and fields "
          "supplied. Builds on branches outside the bulletin lines "
          "return UNKNOWN, never a pass. Exposure on the lead CVE "
          "turns on configuration, so unrecorded feature fields "
          "return UNKNOWN on that line.")


def parse_build(text):
    """'14.1-73.57' -> ('14.1', (73, 57)); None when unreadable."""
    if not text:
        return None
    t = str(text).strip()
    if "-" not in t:
        return None
    branch, _, build = t.partition("-")
    try:
        nums = tuple(int(p) for p in build.split(".") if p != "")
    except ValueError:
        return None
    if not nums or not branch:
        return None
    return branch, nums


def build_state(text):
    parsed = parse_build(text)
    if parsed is None:
        return "UNKNOWN", "build unreadable: %s" % text
    branch, nums = parsed
    if branch not in FIXED:
        return ("UNKNOWN", "branch %s is outside the bulletin lines "
                "verified for this check (14.1, 13.1)" % branch)
    if nums >= FIXED[branch]:
        return ("PATCHED", "build %s is at or past the fixed build "
                "%s-%d.%d" % (text, branch, FIXED[branch][0],
                              FIXED[branch][1]))
    return ("VULNERABLE", "build %s predates the fixed build %s-%d.%d"
            % (text, branch, FIXED[branch][0], FIXED[branch][1]))


def truthy(v):
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("true", "yes", "1", "on", "enabled"):
        return True
    if s in ("false", "no", "0", "off", "disabled", ""):
        return False
    return None


def check_appliance(app):
    name = app.get("name") or app.get("host") or "(unnamed)"
    b_state, b_detail = build_state(app.get("build") or
                                    app.get("version"))
    findings = ["build: %s -- %s" % (b_state, b_detail)]
    if b_state == "PATCHED":
        return {"name": name, "verdict": "PATCHED",
                "findings": findings}
    if b_state == "UNKNOWN":
        return {"name": name, "verdict": "UNKNOWN",
                "findings": findings}

    # Vulnerable build: configuration decides exposure.
    gateways = [str(g).strip().lower() for g in
                (app.get("gateway_types") or [])]
    gw_on = any(g in GATEWAY_TYPES for g in gateways)
    aaa = truthy(app.get("aaa_vserver"))
    features_recorded = ("gateway_types" in app or "aaa_vserver" in app)
    if gw_on or aaa is True:
        which = []
        if gw_on:
            which.append("Gateway (%s)" % ", ".join(gateways))
        if aaa is True:
            which.append("AAA virtual server")
        findings.append("CVE-2026-107412: EXPOSED -- vulnerable build "
                        "configured as %s" % " and ".join(which))
        worst = "EXPOSED"
    elif not features_recorded:
        findings.append("CVE-2026-107412: UNKNOWN -- vulnerable "
                        "build, gateway and AAA configuration "
                        "unrecorded; exposure turns on configuration")
        worst = "UNKNOWN"
    else:
        findings.append("CVE-2026-107412: AT RISK -- vulnerable "
                        "build, no Gateway or AAA configuration "
                        "recorded; the exposure path is not "
                        "configured per the inventory")
        worst = "AT RISK"

    otp = truthy(app.get("email_otp_action"))
    if otp is True:
        findings.append("CVE-2026-107415: EXPOSED -- vulnerable build "
                        "with an Email OTP action configured (9.3)")
        worst = "EXPOSED"
    elif otp is None and "email_otp_action" not in app:
        findings.append("CVE-2026-107415: UNKNOWN -- Email OTP "
                        "action state unrecorded")

    for cve, field, label in CLUSTER:
        v = truthy(app.get(field))
        if v is True:
            findings.append("%s: AT RISK -- vulnerable build with "
                            "%s enabled (8.7)" % (cve, label))
            if worst == "PATCHED":
                worst = "AT RISK"
            elif worst not in ("EXPOSED",):
                worst = "AT RISK" if worst == "UNKNOWN" else worst
        elif v is None and field not in app:
            findings.append("%s: UNKNOWN -- %s state unrecorded"
                            % (cve, label))
    return {"name": name, "verdict": worst, "findings": findings}


def load_inventory(path):
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    if path.endswith(".csv") or raw.lstrip().startswith("name,"):
        rows = list(csv.DictReader(io.StringIO(raw)))
        for r in rows:
            if r.get("gateway_types"):
                r["gateway_types"] = [g.strip() for g in
                                      r["gateway_types"].split(";")
                                      if g.strip()]
        return rows
    data = json.loads(raw)
    if isinstance(data, dict):
        return data.get("appliances") or data.get("inventory") or []
    return data


def run(apps):
    results = [check_appliance(a) for a in apps]
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    worst = "PATCHED"
    for state in ("EXPOSED", "UNKNOWN", "AT RISK", "PATCHED"):
        if counts.get(state):
            worst = state
            break
    return {"checker": "netscaler-check", "header": HEADER,
            "appliances": results, "counts": counts,
            "verdict": worst,
            "exit": 1 if worst == "EXPOSED" else 0, "caveat": CAVEAT}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="NetScaler CTX697305 exposure check from an "
                    "operator-supplied inventory (JSON or CSV).")
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        apps = load_inventory(args.inventory)
    except Exception as exc:
        print("Error: cannot read inventory: %s" % exc)
        return 2
    if not isinstance(apps, list) or not apps:
        print("Error: inventory holds no appliances.")
        return 2
    report = run(apps)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(HEADER)
        print("=" * 60)
        for r in report["appliances"]:
            print("%s -> %s" % (r["name"], r["verdict"]))
            for f in r["findings"]:
                print("   - %s" % f)
        print("=" * 60)
        print("Summary: %d appliance(s) checked." % len(report["appliances"]))
        for state, n in sorted(report["counts"].items()):
            print("  %s: %d" % (state, n))
        print("Overall: %s" % report["verdict"])
        print(CAVEAT)
    return report["exit"]


if __name__ == "__main__":
    sys.exit(main())
