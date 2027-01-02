#!/usr/bin/env python3
"""Checks the Proxmox CSI storage backend (platform/storage-provisioner/proxmox-csi).

It renders the storage Application of ci/clusters/proxmox-csi.yaml the way
ci/render.py does, through the bootstrap chart and then the wrapper chart, and
checks the two StorageClasses, the Secret, the images and the node DaemonSets.
Then it renders values that the chart must refuse. It needs helm and the chart
of the upstream plugin (network).
"""

import copy
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ci"))
import render  # noqa: E402

CHART = "platform/storage-provisioner/proxmox-csi"
CLUSTER = ROOT / "ci/clusters/proxmox-csi.yaml"
DEFAULT = "storageclass.kubernetes.io/is-default-class"


def setUpModule():
    global WORK, RENDERER, ENTRY, DOCS, APPS
    WORK = tempfile.TemporaryDirectory()
    render.os.environ["HELM_CACHE_HOME"] = f"{WORK.name}/helm-cache"
    render.os.environ["HELM_REPOSITORY_CONFIG"] = f"{WORK.name}/helm-repositories.yaml"
    RENDERER = render.Renderer(ROOT, WORK.name, render.kube_version(ROOT))
    root = render.load_docs(CLUSTER.read_text(encoding="utf-8"))[0]
    ENTRY = root["spec"]["sources"][0]["helm"]["valuesObject"]["storageProvisioners"][0]
    bootstrap = RENDERER.render_app(root, set())
    APPS = [d for d in bootstrap
            if d["kind"] == "Application" and d["metadata"]["name"].startswith("storage-provisioner-")]
    DOCS = RENDERER.render_app(APPS[0], set())


def tearDownModule():
    WORK.cleanup()


def of_kind(kind, docs=None):
    return {d["metadata"]["name"]: d for d in (DOCS if docs is None else docs) if d["kind"] == kind}


def render_values(values):
    """The storage Application with these helmValues."""
    app = copy.deepcopy(APPS[0])
    app["spec"]["source"]["helm"]["valuesObject"] = values
    return RENDERER.render_app(app, set())


class Render(unittest.TestCase):
    def test_the_entry_is_the_only_storage_backend(self):
        self.assertEqual([a["metadata"]["name"] for a in APPS], ["storage-provisioner-proxmox"])
        self.assertEqual(APPS[0]["spec"]["destination"]["namespace"], "kube-system")

    def test_two_classes_with_one_default_and_no_other(self):
        classes = of_kind("StorageClass")
        self.assertEqual(sorted(classes), ["k8s-app", "k8s-media"])
        defaults = [n for n, c in classes.items()
                    if c["metadata"].get("annotations", {}).get(DEFAULT) == "true"]
        self.assertEqual(defaults, ["k8s-app"])
        for name, c in classes.items():
            self.assertEqual(c["provisioner"], "csi.proxmox.sinextra.dev")
            self.assertEqual(c["parameters"]["storage"], name)
            self.assertEqual(c["volumeBindingMode"], "WaitForFirstConsumer")
            self.assertEqual(c["reclaimPolicy"], "Delete")
            self.assertIs(c["allowVolumeExpansion"], True)

    def test_no_class_without_values(self):
        self.assertEqual(of_kind("StorageClass", render_values({"proxmox-csi-plugin": {}})), {})

    def test_the_token_comes_from_a_secret_that_the_render_does_not_hold(self):
        self.assertEqual(of_kind("Secret"), {})
        volumes = of_kind("Deployment")["proxmox-csi-plugin-controller"]["spec"]["template"]["spec"]["volumes"]
        secret = next(v["secret"] for v in volumes if v["name"] == "cloud-config")
        self.assertEqual(secret["secretName"], "proxmox-csi-config")
        self.assertEqual(secret["items"], [{"key": "config.yaml", "path": "config.yaml"}])
        self.assertNotRegex(yaml.safe_dump(DOCS), r"token_secret|PVEAPIToken")

    def test_every_image_is_pinned_by_digest(self):
        images = [c["image"] for d in DOCS if d["kind"] in ("Deployment", "DaemonSet")
                  for c in d["spec"]["template"]["spec"]["containers"]]
        # With the snapshotter, which is off by default.
        on = render_values({"proxmox-csi-plugin": {"controller": {"snapshotter": {"enabled": True}}}})
        images += [c["image"] for c in of_kind("Deployment", on)["proxmox-csi-plugin-controller"]
                   ["spec"]["template"]["spec"]["containers"]]
        self.assertTrue(images)
        for image in images:
            self.assertRegex(image, r":v[0-9.]+@sha256:[0-9a-f]{64}$")

    def test_the_snapshotter_is_off(self):
        containers = of_kind("Deployment")["proxmox-csi-plugin-controller"]["spec"]["template"]["spec"]["containers"]
        self.assertNotIn("csi-snapshotter", [c["name"] for c in containers])

    def test_every_container_has_requests(self):
        for d in DOCS:
            if d["kind"] in ("Deployment", "DaemonSet"):
                for c in d["spec"]["template"]["spec"]["containers"]:
                    self.assertLessEqual({"cpu", "memory"}, set(c["resources"].get("requests", {})),
                                         f"{d['metadata']['name']}/{c['name']}")


class NodePlugin(unittest.TestCase):
    def setUp(self):
        sets = of_kind("DaemonSet")
        self.assertEqual(sorted(sets), ["proxmox-csi-plugin-node", "proxmox-csi-plugin-node-spc"])
        self.original = sets["proxmox-csi-plugin-node"]
        self.upstream = self.original["spec"]["template"]["spec"]
        self.runs = sets["proxmox-csi-plugin-node-spc"]
        self.pod = self.runs["spec"]["template"]["spec"]

    def test_only_one_daemonset_runs_and_on_every_node(self):
        self.assertEqual(self.upstream["nodeSelector"], {"kube-platform/replaced-by": "node-spc"})
        self.assertNotIn("nodeSelector", self.pod)
        self.assertIn({"operator": "Exists"}, self.pod["tolerations"])

    def test_the_sidecars_run_as_spc_t(self):
        types = {c["name"]: c["securityContext"].get("seLinuxOptions", {}).get("type")
                 for c in self.pod["containers"]}
        self.assertEqual(types, {"proxmox-csi-plugin-node": None,
                                 "csi-node-driver-registrar": "spc_t", "liveness-probe": "spc_t"})

    def test_nothing_else_differs_from_the_upstream_daemonset(self):
        want = copy.deepcopy(self.original)
        got = copy.deepcopy(self.runs)
        want["metadata"]["name"] += "-spc"
        want["spec"]["selector"]["matchLabels"]["app.kubernetes.io/component"] = "node-spc"
        want["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/component"] = "node-spc"
        del want["spec"]["template"]["spec"]["nodeSelector"]
        for c in got["spec"]["template"]["spec"]["containers"]:
            c["securityContext"].pop("seLinuxOptions", None)
        self.assertEqual(got, want)

    def test_its_selector_matches_its_pods_and_not_the_other_daemonset(self):
        selector = self.runs["spec"]["selector"]["matchLabels"]
        self.assertLessEqual(selector.items(), self.runs["spec"]["template"]["metadata"]["labels"].items())
        self.assertEqual(selector["app.kubernetes.io/component"], "node-spc")

    def test_the_node_selector_of_the_cluster_reaches_it(self):
        docs = render_values({"nodeSelector": {"example.com/storage": "proxmox"}})
        pod = of_kind("DaemonSet", docs)["proxmox-csi-plugin-node-spc"]["spec"]["template"]["spec"]
        self.assertEqual(pod["nodeSelector"], {"example.com/storage": "proxmox"})


class Refused(unittest.TestCase):
    def refused(self, values, text):
        with self.assertRaisesRegex(RuntimeError, re.escape(text)):
            render_values(values)

    def test_a_token_in_the_values(self):
        cluster = {"url": "https://pve1.example.com:8006/api2/json", "region": "pve-lab",
                   "token_id": "user@pve!id", "token_secret": "not-a-secret"}
        self.refused({"proxmox-csi-plugin": {"config": {"clusters": [cluster]}}},
                     "would put the API token in Git")

    def test_two_default_classes(self):
        default = {"storageclass.kubernetes.io/is-default-class": "true"}
        classes = [{"name": n, "storage": n, "annotations": default} for n in ("a", "b")]
        self.refused({"proxmox-csi-plugin": {"storageClass": classes}}, "only one StorageClass can be the default")

    def test_the_node_selector_of_the_upstream_daemonset(self):
        self.refused({"proxmox-csi-plugin": {"node": {"nodeSelector": {"a": "b"}}}},
                     "use the top-level nodeSelector")


if __name__ == "__main__":
    if not shutil.which("helm"):
        sys.exit("helm is not on PATH")
    unittest.main()
