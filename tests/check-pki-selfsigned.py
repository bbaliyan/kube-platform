#!/usr/bin/env python3
"""Checks the selfsigned pki-issuer manifests: a bootstrap issuer signs a
long-lived CA, and platform-issuer signs with that CA, in that order."""
import glob
import sys

import yaml

docs = {}
for path in glob.glob("platform/pki-issuer/selfsigned/*.yaml"):
    with open(path) as f:
        for d in yaml.safe_load_all(f):
            docs[(d["kind"], d["metadata"]["name"])] = d

failures = []


def expect(name, condition):
    print(("ok   " if condition else "FAIL ") + name)
    if not condition:
        failures.append(name)


def wave(d):
    return int(d["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", "0"))


boot = docs.get(("ClusterIssuer", "platform-ca-bootstrap"))
ca = docs.get(("Certificate", "platform-ca"))
issuer = docs.get(("ClusterIssuer", "platform-issuer"))
expect("exactly three objects", len(docs) == 3 and boot and ca and issuer)
if failures:
    sys.exit(1)

expect("bootstrap issuer is selfSigned", boot["spec"] == {"selfSigned": {}})
expect("platform-ca is a CA", ca["spec"]["isCA"] is True)
expect("platform-ca lives in cert-manager", ca["metadata"]["namespace"] == "cert-manager")
expect("platform-ca lasts 10 years", ca["spec"]["duration"] == "87600h")
expect("platform-ca is signed by the bootstrap issuer",
       ca["spec"]["issuerRef"]["name"] == "platform-ca-bootstrap"
       and ca["spec"]["issuerRef"]["kind"] == "ClusterIssuer")
expect("platform-issuer signs with the platform-ca secret",
       issuer["spec"] == {"ca": {"secretName": ca["spec"]["secretName"]}} and ca["spec"]["secretName"] == "platform-ca")
expect("sync order: bootstrap, then CA, then platform-issuer", wave(boot) < wave(ca) < wave(issuer))

sys.exit(1 if failures else 0)
