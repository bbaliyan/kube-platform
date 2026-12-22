#!/usr/bin/env python3
"""Checks the health rule of child Applications (bootstrap/argocd-values.yaml).

  python ci/e2e/application_health.py

The rule decides when a sync wave of Applications ends. The cluster's own
Argo CD evaluates it, with the settings it runs with, so the check needs no
Lua interpreter and also proves that the rule is deployed.
"""
import json
import subprocess
import sys

AUTOMATED = {"automated": {}}
MANUAL = {}


def status(health, sync, phase=None):
    st = {"health": {"status": health}, "sync": {"status": sync}}
    if phase:
        st["operationState"] = {"phase": phase}
    return st


# name: (syncPolicy, status, expected health)
CASES = {
    "no status yet": (AUTOMATED, None, "Progressing"),
    "never synced, resources missing": (AUTOMATED, status("Missing", "OutOfSync"), "Progressing"),
    "never synced, reads healthy": (AUTOMATED, status("Healthy", "OutOfSync"), "Progressing"),
    "cannot render on the first try": (AUTOMATED, status("Healthy", "Unknown"), "Progressing"),
    "nothing to sync": (AUTOMATED, status("Healthy", "Synced"), "Healthy"),
    "sync hook running": (AUTOMATED, status("Healthy", "OutOfSync", "Running"), "Progressing"),
    "synced": (AUTOMATED, status("Healthy", "Synced", "Succeeded"), "Healthy"),
    "synced, resources starting": (AUTOMATED, status("Progressing", "Synced", "Succeeded"), "Progressing"),
    "synced, resource broken": (AUTOMATED, status("Degraded", "Synced", "Succeeded"), "Degraded"),
    "changed after a sync": (AUTOMATED, status("Healthy", "OutOfSync", "Succeeded"), "Healthy"),
    "sync failed, resources missing": (AUTOMATED, status("Missing", "OutOfSync", "Failed"), "Missing"),
    "manual, never synced": (MANUAL, status("Missing", "OutOfSync"), "Healthy"),
    "manual, sync running": (MANUAL, status("Healthy", "OutOfSync", "Running"), "Healthy"),
}


def kubectl(*args, stdin=None):
    return subprocess.run(["kubectl", "-n", "argocd", *args], input=stdin,
                          check=True, capture_output=True, text=True).stdout


def in_argocd(script, stdin):
    return kubectl("exec", "-i", "deployment/argocd-server", "--", "sh", "-c", script, stdin=stdin)


def main():
    in_argocd("cat > /tmp/health-cm.json", kubectl("get", "configmap", "argocd-cm", "-o", "json"))
    failed = 0
    for name, (policy, st, expected) in CASES.items():
        app = {"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
               "metadata": {"name": "case", "namespace": "argocd"}, "spec": {"syncPolicy": policy}}
        if st:
            app["status"] = st
        out = in_argocd("cat > /tmp/health-app.json && argocd admin settings resource-overrides health "
                        "/tmp/health-app.json --argocd-cm-path /tmp/health-cm.json", json.dumps(app))
        got = next((line.split(":", 1)[1].strip() for line in out.splitlines()
                    if line.startswith("STATUS:")), out.strip())
        if got != expected:
            failed += 1
            print(f"::error::Application health, {name}: expected {expected}, got {got}")
    print(f"Application health rule: {len(CASES) - failed}/{len(CASES)} cases pass")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
