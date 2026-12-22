<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Raqib">
  </picture>
</p>
<!-- /logo -->

# Raqib

Raqib (راقب in Arabic, the one who keeps watch) reads who can do what in AWS, Azure, GCP or Kubernetes, with read only calls, and lists the access that would let a stolen account go further. Each finding names who holds the access, what it allows and the change that closes it.

**[Open the sample scan](https://siteq8.github.io/Raqib/)** to see the findings of four made up accounts, by cloud and by tactic.

![The sample scan: findings in four clouds, counted by attack tactic](docs/screenshots/sample-scan.png)

## Run it

Sign in to your cloud the way you always do, then:

```
git clone https://github.com/SiteQ8/Raqib.git
cd Raqib
./raqib.sh
```

Raqib finds out which cloud you are signed in to and scans it. It needs `jq` and the command line tool of that cloud (`aws`, `az`, `gcloud` or `kubectl`), and nothing else.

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

`python3 raqib.py paths` prints the 21 AWS paths with the permissions each one needs. Every finding carries its MITRE ATT&CK technique. The tactics and the module names are the ones used by [S7aba](https://github.com/SiteQ8/S7aba), which runs them from the attacking side.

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

The tests run both engines over every sample and fail when they disagree. The clouds are stood in for by local scripts, so nothing leaves the machine. After a change to a check, `python3 docs/build_explorer.py` refreshes the sample on the project page.

## Sample data

The accounts in `samples/` are made up, and so is every name in them. They only show how the tool works.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Raqib is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When a new way to gain access in one of the clouds becomes known, a check for it goes into Raqib first. The way and its fix then go into the chapters on identity and cloud. It adds:

- 21 ways an ordinary AWS user can become an administrator, and how each is closed (chapter 6, Identity, Access and National Digital Identity)
- What an attacker looks for in the permissions of each cloud, stage by stage (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- The permissions that are enough to stop or delete the logs of a cloud (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- An exercise: audit four sample accounts and decide what to fix first (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/Raqib/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

راقب أداة لمن يدير السحابة في مؤسسته، تقرأ الصلاحيات في AWS وAzure وGCP وKubernetes ولا تغير فيها شيئا، وتبين إلى أين يصل المهاجم لو سرق أحد الحسابات.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين يعرف طريق جديد لرفع الصلاحيات في إحدى السحب يكتب له فحص في راقب أولا، ثم يضاف الطريق وعلاجه إلى فصلي الهوية والسحابة.

- 21 طريقا يصير بها مستخدم عادي في AWS مديرا للحساب، وكيف يغلق كل منها (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- ما يبحث عنه المهاجم في صلاحيات كل سحابة بعد دخوله، مرتبا على مراحل الهجوم (الفصل 10، أمن الحوسبة السحابية)
- تمرين يراجع فيه القارئ أربعة حسابات تجريبية ويرتب ما يصلحه أولا (الفصل 10، أمن الحوسبة السحابية)
- الصلاحيات التي تكفي لإيقاف سجلات السحابة أو حذفها (الفصل 14، مراقبة الأمن والعمليات الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/Raqib/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
