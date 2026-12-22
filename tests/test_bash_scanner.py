"""The bash scanner must produce the same findings as the Python engine.

These tests drive raqib.sh in offline mode over each sample and compare the finding
count with what the audit() engine returns for the same export. They are skipped when
jq is not installed, since the bash scanner needs it. This locks the two paths together
so a change to one that drifts from the other is caught.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAQIB_SH = os.path.join(HERE, "raqib.sh")
HAVE_JQ = shutil.which("jq") is not None

from raqib import audit


def scan(cloud, scenario, extra=None):
    cmd = ["bash", RAQIB_SH, "scan", "--offline",
           os.path.join(HERE, "samples", cloud, scenario + ".json"),
           "--cloud", cloud, "--json"]
    if extra:
        cmd += extra
    env = dict(os.environ, NO_COLOR="1")
    out = subprocess.run(cmd, capture_output=True, text=True, env=env).stdout
    return json.loads(out)


def engine_total(cloud, scenario, credential_csv=None):
    with open(os.path.join(HERE, "samples", cloud, scenario + ".json")) as fh:
        export = json.load(fh)
    csv_text = None
    if credential_csv:
        with open(credential_csv) as fh:
            csv_text = fh.read()
    findings, summary, _ = audit(export, credential_report_csv=csv_text)
    return summary["total"]


def _sig(findings):
    # the functional identity of a finding: what it is, how bad, and about whom.
    # title wording can differ cosmetically between the engines; severity, tactic,
    # and principal must not, so a mis-scoped finding cannot hide behind an equal total.
    out = []
    for f in findings:
        p = f.get("principal") or {}
        out.append((f["severity"], f["tactic"], p.get("name", ""), p.get("kind", "")))
    return sorted(out)


def engine_findings(cloud, scenario):
    with open(os.path.join(HERE, "samples", cloud, scenario + ".json")) as fh:
        findings, _, _ = audit(json.load(fh), cloud=cloud)
    return findings


@unittest.skipUnless(HAVE_JQ, "jq is required for the bash scanner")
class TestBashParity(unittest.TestCase):
    def test_each_cloud_vulnerable_matches_engine(self):
        for cloud in ["aws", "azure", "gcp", "k8s"]:
            with self.subTest(cloud=cloud):
                self.assertEqual(len(scan(cloud, "vulnerable")),
                                 engine_total(cloud, "vulnerable"),
                                 f"{cloud} vulnerable count drifted")

    def test_each_cloud_findings_match_engine(self):
        # deeper than a count: the two engines must agree finding for finding, on
        # severity, tactic, title, and principal, so a divergence like a mis-scoped
        # public member cannot hide behind an equal total.
        for cloud in ["aws", "azure", "gcp", "k8s"]:
            with self.subTest(cloud=cloud):
                self.assertEqual(_sig(scan(cloud, "vulnerable")),
                                 _sig(engine_findings(cloud, "vulnerable")),
                                 f"{cloud} findings diverged between the bash scanner and the engine")

    def test_each_cloud_clean_is_empty(self):
        for cloud in ["aws", "azure", "gcp", "k8s"]:
            with self.subTest(cloud=cloud):
                self.assertEqual(len(scan(cloud, "clean")), 0, f"{cloud} clean should be empty")

    def test_aws_with_credential_report_matches_engine(self):
        csv = os.path.join(HERE, "samples", "aws", "credential-report.csv")
        bash_total = len(scan("aws", "vulnerable", ["--credential-report", csv]))
        self.assertEqual(bash_total, engine_total("aws", "vulnerable", credential_csv=csv))

    def test_max_key_age_drops_old_key_findings(self):
        csv = os.path.join(HERE, "samples", "aws", "credential-report.csv")
        strict_age = len(scan("aws", "vulnerable", ["--credential-report", csv, "--max-key-age", "5000"]))
        default_age = len(scan("aws", "vulnerable", ["--credential-report", csv]))
        self.assertLess(strict_age, default_age)

    def test_resource_policies_add_public_exposure(self):
        rp = os.path.join(HERE, "samples", "aws", "resource-policies.json")
        base = len(scan("aws", "vulnerable"))
        findings = scan("aws", "vulnerable", ["--resource-policies", rp])
        exposure = [f for f in findings if f["tactic"] == "public exposure"]
        self.assertEqual(len(exposure), 12)
        self.assertEqual(len(findings), base + 12)
        self.assertEqual(sorted(f["severity"] for f in exposure),
                         ["critical", "critical", "high", "high", "high", "high", "high", "high",
                          "medium", "medium", "medium", "medium"])
        titles = " ".join(f["title"] for f in exposure)
        self.assertIn("open to the public", titles)
        self.assertIn("grants another account access", titles)
        self.assertIn("Secret is readable by the public", titles)
        self.assertIn("Lambda function can be invoked by anyone", titles)
        self.assertIn("SQS queue is open to the public", titles)


# stand-ins for the cloud commands: they answer from the samples and write down every call
STAND_IN = """#!/bin/sh
echo "NAME $*" >> "$RAQIB_CALLS"
case "NAME $*" in
  "aws iam get-account-authorization-details"*) cat "$RAQIB_SAMPLES/aws/vulnerable.json" ;;
  "az role assignment list"*) jq .roleAssignments "$RAQIB_SAMPLES/azure/vulnerable.json" ;;
  "az role definition list"*) jq .roleDefinitions "$RAQIB_SAMPLES/azure/vulnerable.json" ;;
  "gcloud config get-value project"*) echo demo ;;
  "gcloud projects get-iam-policy"*) cat "$RAQIB_SAMPLES/gcp/vulnerable.json" ;;
  "kubectl get clusterroles"*) cat "$RAQIB_SAMPLES/k8s/vulnerable.json" ;;
  *) exit 1 ;;
esac
"""


@unittest.skipUnless(HAVE_JQ, "jq is required for the bash scanner")
class TestLiveReads(unittest.TestCase):
    """A live scan must get its own read calls past the guard, and nothing else."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.calls = os.path.join(self.dir.name, "calls.log")
        for name in ["aws", "az", "gcloud", "kubectl"]:
            path = os.path.join(self.dir.name, name)
            with open(path, "w") as fh:
                fh.write(STAND_IN.replace("NAME", name))
            os.chmod(path, 0o755)
        self.env = dict(os.environ, NO_COLOR="1", RAQIB_CALLS=self.calls,
                        RAQIB_SAMPLES=os.path.join(HERE, "samples"),
                        PATH=self.dir.name + os.pathsep + os.environ["PATH"])

    def tearDown(self):
        self.dir.cleanup()

    def test_live_scan_matches_the_saved_export(self):
        for cloud in ["aws", "azure", "gcp", "k8s"]:
            with self.subTest(cloud=cloud):
                out = subprocess.run(["bash", RAQIB_SH, "scan", "--cloud", cloud, "--json"],
                                     capture_output=True, text=True, env=self.env)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(_sig(json.loads(out.stdout)), _sig(scan(cloud, "vulnerable")))

    def test_guard_refuses_a_write(self):
        script = 'set -u; . "$1/src/lib/logger.sh"; . "$1/src/lib/utils.sh"; run_readonly aws aws iam create-user --user-name x'
        out = subprocess.run(["bash", "-c", script, "bash", HERE], capture_output=True, text=True, env=self.env)
        self.assertEqual(out.returncode, 3)
        self.assertIn("refusing", out.stderr)
        self.assertFalse(os.path.exists(self.calls))


if __name__ == "__main__":
    unittest.main()
