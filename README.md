# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Raqib

<!-- film -->
![Eleven seconds of Raqib: an invented account gets an F with five findings, and after five permissions are changed none is left](docs/about/flow.gif)

If one account in your cloud is stolen, how far does the thief get?

**[Open it](https://siteq8.github.io/Raqib/)** | [How it works](https://siteq8.github.io/Raqib/about/) | [بالعربية](#بالعربية)
<!-- /film -->

Raqib (راقب in Arabic, the one who keeps watch) is for the team that runs a company's cloud. It reads who may do what in AWS, Azure, GCP or Kubernetes, changes nothing, and lists the access that would take a stolen account further. Each finding names who holds the access, what it allows and the change that closes it. Testers who have written permission use [S7aba](https://github.com/SiteQ8/S7aba).

## Run it

Sign in to your cloud the way you always do, then:

```
git clone https://github.com/SiteQ8/Raqib.git
cd Raqib
./raqib.sh
```

Raqib finds out which clouds you are signed in to and scans them. It needs `jq` and the command line tool of each cloud (`aws`, `az`, `gcloud` or `kubectl`), and nothing else.

| Command | What it does |
| --- | --- |
| `./raqib.sh` | Scans every cloud you are signed in to |
| `./raqib.sh --cloud aws` | Scans one of `aws`, `azure`, `gcp`, `k8s` |
| `./raqib.sh scan --credentials` | Adds the AWS credential report: root keys, console users without a second factor, old keys still active. `--max-key-age DAYS` sets what counts as old, 90 by default |
| `./raqib.sh scan --exposure` | Adds the resource policies of S3, SQS, SNS, Lambda, Secrets Manager and KMS, and flags those left open to the public or to another account |
| `./raqib.sh scan --json` | Writes the findings as JSON |
| `./raqib.sh scan --strict` | Exits with an error when there is a critical or high finding |
| `./raqib.sh score` | Grades the account from A to F and ranks whose access to fix first |
| `./raqib.sh diff old.json new.json` | Shows what appeared and what was closed between two exports |
| `./raqib.sh defends` | Lists the checks by cloud and tactic |

## What it reads

| Cloud | Commands | What it works out |
| --- | --- | --- |
| AWS | `iam get-account-authorization-details` | Inline, attached and group policies of every user and role, with permissions boundaries |
| Azure | `role assignment list`, `role definition list` | Who holds which role, at which scope, and what the role allows |
| GCP | `projects get-iam-policy` | The members of a project and their predefined and custom roles |
| Kubernetes | `get clusterroles,clusterrolebindings,roles,rolebindings` | Which subject ends up with which verbs, in one namespace or in all of them |

These commands pass through a guard in `src/lib/utils.sh`, and it refuses any command that is not on its list of reads. Raqib creates, changes and deletes nothing. It can tell you that an account is allowed to read every secret, and it never asks for the secret, an object or a key.

## What it looks for

| Tactic | Some of the access that is flagged |
| --- | --- |
| Reconnaissance | Dumping the whole IAM configuration, Reader over a subscription, Viewer over a project, listing the whole cluster |
| Privilege escalation | 21 known IAM paths in AWS, Owner and writing role assignments in Azure, setting the IAM policy or acting as a service account in GCP, cluster-admin and the escalate, bind and impersonate verbs in Kubernetes |
| Persistence | Creating users, service account keys, federated credentials, cluster role bindings, admission webhooks |
| Lateral movement | A role anyone can assume, a role granted to everyone, one identity across several subscriptions, reading the secrets of the whole cluster |
| Exfiltration | Reading every secret, object or key, listing storage keys, exporting a disk or a database |
| Defense evasion | Stopping or deleting CloudTrail, diagnostic settings, log sinks or cluster events |

`python3 raqib.py paths` prints the 21 AWS paths with the permissions each one needs. Every finding carries its MITRE ATT&CK technique. The tactics and the module names are the same as in S7aba, which looks from the attacking side.

## A saved export

The person who may read the cloud is not always the one who reviews it. Raqib reads a saved export the same way:

```
aws iam get-account-authorization-details > export.json
./raqib.sh scan --offline export.json
```

`--credential-report FILE` and `--resource-policies FILE` do the same for the two AWS additions.

## The Python engine

The repository also has an engine in Python 3.8 or later, with no packages, that reads the same exports and gives the same findings. It adds an HTML report and SARIF, which puts the findings in the security tab of a repository.

```
python3 raqib.py audit export.json --html > report.html
python3 raqib.py audit export.json --credential-report creds.csv --sarif -o raqib.sarif
```

`docs/report.html` is [what the HTML report looks like](https://siteq8.github.io/Raqib/report.html).

## Limits

- A finding says what a permission would allow. It does not say that anybody used it, because Raqib reads the settings and not the logs.
- A report without findings means that none of these checks matched. It is not proof that the account is safe.
- Azure Policy, AWS service control policies and roles given at organisation or folder level are not read yet, and they can widen or narrow the real access.
- Resource policies are read in AWS only, for the six services above.

## Tests

```
python3 -m unittest discover -s tests
```

The tests run both engines over every sample and over each of the 21 AWS paths, and fail when they disagree. The clouds are stood in for by local scripts, so nothing leaves the machine. After a change to a check, `python3 docs/build_explorer.py` refreshes the sample on the project page.

## Sample data

The accounts in `samples/` are made up, and so is every name in them. They only show how the tool works.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 8 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), says that a cloud is usually lost through an identity: a leaked key, a role with too much in it, or a sign-in without strong authentication. Raqib looks for the second.

Raqib is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
لو سرق حساب واحد في سحابتك، إلى أين يصل السارق؟

**[افتحها](https://siteq8.github.io/Raqib/)** | [شرحها](https://siteq8.github.io/Raqib/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

يقول فصل الحوسبة السحابية في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) إن الهوية في السحابة هي جدار الحماية الجديد، ويحذر من صلاحيات واسعة تمنح لتسهيل العمل ثم تنسى، وهذه هي التي يبحث عنها راقب.

راقب من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
