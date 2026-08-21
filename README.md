# Privileged MCP Action verifier (pma-v0-repro)

This repository is an **opt-in** for **public listing** and **bounded execution**
of a frozen verifier. Consent here is permission to list and run the image,
not endorsement of the implementation, the publisher, or any result.

## Reproduction mode

The verifier core was written `blind_from_spec`. After that freeze, the
declared `reproduction_mode` is `other_disclosed`: OCI packaging added later
with no semantic verifier change.

Verifier core freeze commit: `fc6cb25d5d1e18396d78815723e241425447ab7d`  
Verifier core freeze tree: `1c66ef3b8ca35cfbff53938b791c56a39eef77a0`

## Image interface

The image reads `/input/bundle.tar.gz` and writes exactly one JSON object
to stdout. The report schema is `assay.privileged_mcp_action.verify.report.v0`.

## What a digest is not

A digest addresses bytes. It does not authenticate the publisher, prove
independence, prove malware safety, prove conformance, or make Docker a
sandbox.
