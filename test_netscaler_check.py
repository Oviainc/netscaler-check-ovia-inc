#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Developed and owned by OVIA. OVIA retains all licensing rights.
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "netscaler_check.py")
sys.path.insert(0, HERE)
import netscaler_check as ns


def app(**kw):
    base = {"name": "a", "build": "14.1-60.00", "gateway_types": [],
            "aaa_vserver": False, "email_otp_action": False,
            "rtsp_alg": False, "saml_action": False,
            "webauth_action": False, "kba": False}
    base.update(kw)
    return ns.check_appliance(base)


class TestBuild(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(ns.parse_build("14.1-73.57"), ("14.1", (73, 57)))

    def test_parse_garbage(self):
        self.assertIsNone(ns.parse_build("fourteen"))

    def test_fixed_boundary_141(self):
        self.assertEqual(ns.build_state("14.1-73.57")[0], "PATCHED")

    def test_above_fixed(self):
        self.assertEqual(ns.build_state("14.1-80.10")[0], "PATCHED")

    def test_below_fixed(self):
        self.assertEqual(ns.build_state("14.1-73.56")[0], "VULNERABLE")

    def test_fixed_boundary_131(self):
        self.assertEqual(ns.build_state("13.1-64.39")[0], "PATCHED")

    def test_below_131(self):
        self.assertEqual(ns.build_state("13.1-64.38")[0], "VULNERABLE")

    def test_other_branch_unknown(self):
        self.assertEqual(ns.build_state("12.1-65.10")[0], "UNKNOWN")

    def test_unreadable_unknown(self):
        self.assertEqual(ns.build_state("")[0], "UNKNOWN")


class TestLead(unittest.TestCase):
    def test_gateway_exposed(self):
        self.assertEqual(app(gateway_types=["ssl-vpn"])["verdict"],
                         "EXPOSED")

    def test_ica_proxy_exposed(self):
        self.assertEqual(app(gateway_types=["ica-proxy"])["verdict"],
                         "EXPOSED")

    def test_aaa_exposed(self):
        self.assertEqual(app(aaa_vserver=True)["verdict"], "EXPOSED")

    def test_no_gateway_at_risk(self):
        self.assertEqual(app()["verdict"], "AT RISK")

    def test_features_unrecorded_unknown(self):
        r = ns.check_appliance({"name": "a", "build": "14.1-60.00"})
        self.assertEqual(r["verdict"], "UNKNOWN")

    def test_patched_overrides_config(self):
        r = app(build="14.1-73.57", gateway_types=["ssl-vpn"],
                aaa_vserver=True, email_otp_action=True)
        self.assertEqual(r["verdict"], "PATCHED")


class TestPartnerAndCluster(unittest.TestCase):
    def test_email_otp_exposed(self):
        self.assertEqual(app(email_otp_action=True)["verdict"],
                         "EXPOSED")

    def test_email_otp_off_not_exposed(self):
        self.assertNotEqual(app(email_otp_action=False)["verdict"],
                            "EXPOSED")

    def test_cluster_feature_at_risk(self):
        r = app(saml_action=True)
        self.assertEqual(r["verdict"], "AT RISK")
        self.assertTrue(any("CVE-2026-107413" in f
                            for f in r["findings"]))

    def test_cluster_off_no_line(self):
        r = app()
        self.assertFalse(any("AT RISK -- vulnerable build with" in f
                             for f in r["findings"]))

    def test_rtsp_cluster(self):
        r = app(rtsp_alg=True)
        self.assertTrue(any("CVE-2026-107411" in f
                            for f in r["findings"]))

    def test_kba_cluster(self):
        r = app(kba=True)
        self.assertTrue(any("CVE-2026-111340" in f
                            for f in r["findings"]))


class TestRunCliGuards(unittest.TestCase):
    def test_run_exit1(self):
        rep = ns.run([{"name": "a", "build": "14.1-60.00",
                       "gateway_types": ["ssl-vpn"]}])
        self.assertEqual(rep["exit"], 1)

    def test_run_patched_exit0(self):
        rep = ns.run([{"name": "a", "build": "14.1-73.57"}])
        self.assertEqual(rep["exit"], 0)

    def test_header_no_exploitation_claim(self):
        self.assertIn("Not in KEV", ns.HEADER)
        self.assertIn("9.5", ns.HEADER)

    def test_cli_sample(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory",
             os.path.join(HERE, "samples", "mixed-fleet.json")],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn("EXPOSED", out.stdout)

    def test_cli_json(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--json", "--inventory",
             os.path.join(HERE, "samples", "mixed-fleet.json")],
            capture_output=True, text=True)
        rep = json.loads(out.stdout)
        self.assertEqual(rep["counts"]["EXPOSED"], 2)
        self.assertEqual(rep["counts"]["PATCHED"], 2)

    def test_cli_missing_exit2(self):
        out = subprocess.run(
            [sys.executable, SCRIPT, "--inventory", "/nope.json"],
            capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)

    def test_no_network_or_subprocess_capability(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        for banned in ("import socket", "import urllib", "import http",
                       "import subprocess", "import requests",
                       "os.system"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
