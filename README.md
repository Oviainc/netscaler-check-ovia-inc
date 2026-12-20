# NetScaler Check, an OVIA original

Check Citrix NetScaler appliances against CVE-2026-107412 and the CTX697305 bulletin cluster, from build and configuration facts or an inventory file.

Sample output, on the bundled mixed fleet sample (trimmed):

```text
edge-1 -> EXPOSED
   - build: VULNERABLE -- build 14.1-60.12 predates the fixed build 14.1-73.57
   - CVE-2026-107412: EXPOSED -- vulnerable build configured as Gateway (ssl-vpn)
   - CVE-2026-107413: AT RISK -- vulnerable build with SAML action enabled (8.7)
edge-2 -> PATCHED
   - build: PATCHED -- build 13.1-64.39 is at or past the fixed build 13.1-64.39
```

Run it: `python3 netscaler_check.py --inventory samples/mixed-fleet.json`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the NetScaler exposure checker for Citrix bulletin CTX697305, built by OVIA from the CVE watch: the lead flaw bites by configuration, not by build alone, so the checker takes the build and the configured feature set from an operator-supplied inventory and never probes an appliance.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

Citrix bulletin CTX697305 was disclosed on November 13, 2026, led by CVE-2026-107412 at CVSS 4.0 9.5, unauthenticated memory overflows where the appliance runs as a Gateway or an AAA virtual server, with CVE-2026-107415 at 9.3 behind an Email OTP action. The nightly CVE watch surfaced the pair on December 12, 2026 and the checker was built on December 15, 2026: neither lead nor partner sits in CISA KEV and no public proof of concept is on record, so the register answers exposure from build and configuration facts the operator supplies. UNKNOWN never counts as a pass.

# NetScaler Exposure Check — CTX697305

Copyright (c) 2026 OVIA. All rights reserved.
Developed and owned by OVIA. OVIA retains all licensing rights.

A configuration-aware, inventory-side checker for the Citrix NetScaler bulletin CTX697305. The lead flaw bites by configuration, not by build alone, so the checker takes the build and the configured feature set from an operator-supplied inventory and never probes an appliance.

## Run

```
python3 netscaler_check.py --inventory appliances.json
python3 netscaler_check.py --inventory appliances.csv --json
```

Exit codes: 1 when any appliance verdict is EXPOSED, 0 otherwise, 2 on usage or read errors.

## The bulletin

- **CVE-2026-107412 — CVSS 4.0 9.5 (NetScaler CNA).** Multiple memory overflows, unauthenticated, when the appliance runs as a Gateway (SSL VPN, ICA Proxy, CVPN, RDP Proxy) or an AAA virtual server. Fixed in 14.1-73.57 and 13.1-64.39.
- **CVE-2026-107415 — CVSS 4.0 9.3.** Same builds; requires an Email OTP action in the configuration.
- **Cluster, CVSS 8.7 each, feature-keyed:** CVE-2026-107411 (RTSP ALG), CVE-2026-107413 (SAML action), CVE-2026-107414 (WebAuth action), CVE-2026-111340 (KBA).

Disclosed Nov 13, 2026. Neither lead nor partner sits in CISA KEV and no public proof of concept is on record; EPSS sits near 0.31% and 0.33%. No exploitation is claimed.

## Verdicts

**EXPOSED** (vulnerable build with a Gateway/AAA configuration, or an Email OTP action), **AT RISK** (vulnerable build, exposure path not configured, or a cluster feature enabled), **PATCHED** (build at or past the fixed build), **UNKNOWN** (build on a branch outside the bulletin lines, or configuration fields unrecorded — never a pass).

## Limits

Verdicts cover the appliances and fields supplied. Branches other than 14.1 and 13.1 return UNKNOWN because the bulletin lines verified for this check cover those two; a verdict on another branch waits on the bulletin's own fixed-build line for that branch.

## Licensing

Licensing: developed by OVIA; OVIA retains all licensing rights. Commercial coverage is licensed directly by OVIA on licence-fee or monthly terms. The tool itself is not sold.
