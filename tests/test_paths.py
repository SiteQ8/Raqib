"""Every known AWS path goes through both engines, given on every resource, on one resource
and under a permissions boundary. The sample accounts use only a few of the paths, so a path
that one engine lacks, or grades another way, does not show in them."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from raqib import audit  # noqa: E402
from raqib.modules.privesc_aws import PRIVESC_METHODS  # noqa: E402

ACCOUNT = "111122223333"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/read-only"


def user(name, actions, resource, boundary=None):
    statement = {"Effect": "Allow", "Action": actions, "Resource": resource}
    entry = {
        "UserName": name, "UserId": name, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "Path": "/",
        "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]}}],
        "GroupList": [], "AttachedManagedPolicies": [], "Tags": [],
    }
    if boundary:
        entry["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary}
    return entry


def account():
    one = f"arn:aws:iam::{ACCOUNT}:user/one-name"
    users = []
    for m in PRIVESC_METHODS:
        users += [user(m["id"] + "-wide", m["actions"], "*"), user(m["id"] + "-narrow", m["actions"], one),
                  user(m["id"] + "-capped", m["actions"], "*", BOUNDARY), user(m["id"] + "-unknown", m["actions"], "*", BOUNDARY + "-not-exported")]
    document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    policies = [{"PolicyName": "read-only", "Arn": BOUNDARY, "PolicyVersionList": [{"IsDefaultVersion": True, "VersionId": "v1", "Document": document}]}]
    return {"UserDetailList": users, "GroupDetailList": [], "RoleDetailList": [], "Policies": policies}


def by_name(findings):
    out = {}
    for f in findings:
        out.setdefault(f["principal"]["name"], []).append((f["severity"], f["tactic"], f["title"]))
    return {name: sorted(rows) for name, rows in out.items()}


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "needs bash and jq")
class TestPaths(unittest.TestCase):
    def test_both_engines_say_the_same_of_every_path(self):
        export = account()
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "export.json")
            with open(path, "w") as fh:
                json.dump(export, fh)
            out = subprocess.run(["bash", os.path.join(HERE, "raqib.sh"), "scan", "--offline", path, "--cloud", "aws", "--json"], capture_output=True, text=True)
        scanner, engine = by_name(json.loads(out.stdout)), by_name(audit(export, cloud="aws")[0])
        self.assertEqual(len(engine), 4 * len(PRIVESC_METHODS), "a path nobody reports")
        for name in engine:
            with self.subTest(path=name):
                self.assertEqual(scanner.get(name), engine[name])

    def test_a_narrow_or_capped_grant_is_a_step_lower(self):
        found = by_name(audit(account(), cloud="aws")[0])
        for m in PRIVESC_METHODS:
            self.assertEqual([found[m["id"] + end][0][0] for end in ("-wide", "-narrow", "-capped", "-unknown")], ["high", "medium", "medium", "high"], m["id"])


if __name__ == "__main__":
    unittest.main()
