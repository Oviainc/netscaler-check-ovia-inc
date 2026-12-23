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

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

## Licensing

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
