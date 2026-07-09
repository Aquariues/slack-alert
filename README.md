# CVE Alert — Lambda Function

Scans multiple projects for known CVEs via the [OSV.dev](https://osv.dev) API, uploads per-project markdown reports to S3, and posts a **single Slack message** that groups results by project — showing project name, severity counts, and critical/high packages.

Runs as an AWS Lambda function on a daily EventBridge schedule (9:00 AM UTC).

---

## Folder structure

```
slack-alert/
├── libs/
│   ├── project-a/
│   │   ├── package-lock.json   # npm lockfile
│   │   └── gemfile.lock.rtf    # Ruby Gemfile.lock (RTF export)
│   └── project-b/
│       └── package-lock.json   # only npm, no Ruby
├── lambda_function.py
├── requirements.txt
├── build.sh
└── README.md
```

Each subdirectory inside `libs/` is treated as a separate project. The folder name becomes the project label in Slack. Supported lock files per project:

| File | Ecosystem |
|---|---|
| `package-lock.json` | npm |
| `gemfile.lock.rtf` | RubyGems |

Both files are optional — a project needs at least one.

---

## Adding or updating a project

1. Create a subfolder under `libs/` named after your project:
   ```bash
   mkdir slack-alert/libs/my-new-project
   ```
2. Copy the lock file(s) into it:
   ```bash
   cp /path/to/package-lock.json slack-alert/libs/my-new-project/
   cp /path/to/Gemfile.lock.rtf  slack-alert/libs/my-new-project/gemfile.lock.rtf
   ```
3. Rebuild and redeploy (see [Deploying to Lambda](#deploying-to-lambda)).

---

## Running locally

### Prerequisites

- Python 3.12 and a virtual environment inside `slack-alert/`:
  ```bash
  cd slack-alert
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
  ```

### How `LAMBDA_TASK_ROOT` works

On Lambda, files unpack to `/var/task/`. Locally, set `LAMBDA_TASK_ROOT` to the
`slack-alert/` folder so `libs/` resolves to `slack-alert/libs/`.

### Minimal run (no S3, no Slack)

```bash
cd slack-alert
.venv/bin/python lambda_function.py
```

Prints a JSON summary to stdout. CVE scan progress appears on stderr.
Reports are saved to `slack-alert/reports/{project}/{timestamp}/`.

### With Slack alerts

```bash
CVE_SLACK_WEBHOOK=https://hooks.slack.com/services/YOUR/WEBHOOK/URL \
  .venv/bin/python lambda_function.py
```

### With S3 upload + Slack

Requires AWS credentials (`~/.aws/credentials` or env vars):

```bash
CVE_S3_BUCKET=your-bucket-name \
CVE_SLACK_WEBHOOK=https://hooks.slack.com/services/YOUR/WEBHOOK/URL \
  .venv/bin/python lambda_function.py
```

### Using .env

```bash
cp .env.example .env
# fill in your values, then:
export $(cat .env | xargs) && .venv/bin/python lambda_function.py
```

### Example output (stdout)

```json
{
  "statusCode": 200,
  "body": {
    "status": "vulnerable",
    "projects": [
      {
        "name": "project-a",
        "vulnerable": 3,
        "clean": 198,
        "skipped": 0,
        "reports": [
          {"label": "package-lock.json", "url": "https://..."},
          {"label": "Gemfile.lock",      "url": "https://..."}
        ]
      },
      {
        "name": "project-b",
        "vulnerable": 0,
        "clean": 45,
        "skipped": 2,
        "reports": [
          {"label": "package-lock.json", "url": "(no S3 bucket configured)"}
        ]
      }
    ],
    "timestamp": "20260525_090000"
  }
}
```

---

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `LAMBDA_TASK_ROOT` | Local only | Points to `slack-alert/` so `libs/` resolves correctly. Not needed on Lambda. |
| `CVE_S3_BUCKET` | Optional | S3 bucket name for report uploads. Reports are skipped if unset. |
| `CVE_SLACK_WEBHOOK` | Optional | Slack webhook URL. Overrides Secrets Manager. Useful for local testing. |

On Lambda, `CVE_S3_BUCKET` is injected automatically from CloudFormation. The Slack webhook is read from AWS Secrets Manager at `/cve-alert/slack-webhook-url`.

---

## Deploying to Lambda

### 1. Deploy the CloudFormation stack (first time only)

```bash
aws cloudformation deploy \
  --template-file ../infrastructure.yml \
  --stack-name cve-alert \
  --parameter-overrides BucketName=YOUR-UNIQUE-BUCKET-NAME \
  --capabilities CAPABILITY_NAMED_IAM \
  --region YOUR-REGION
```

### 2. Set the Slack webhook in Secrets Manager

```bash
aws secretsmanager put-secret-value \
  --secret-id /cve-alert/slack-webhook-url \
  --secret-string '{"webhook_url": "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"}' \
  --region YOUR-REGION
```

### 3. Build the deployment ZIP

```bash
bash slack-alert/build.sh
```

This produces `slack-alert/cve-alert.zip` (~20–30 MB) containing:
- `lambda_function.py`
- `cve_checker.py`
- `libs/project-a/`, `libs/project-b/`, ... (all project lock files)
- Python dependencies (Linux x86_64 wheels)

### 4. Upload to Lambda

```bash
aws lambda update-function-code \
  --function-name CVEAlertFunction \
  --zip-file fileb://slack-alert/cve-alert.zip \
  --region YOUR-REGION
```

---

## Invoking the deployed Lambda manually

```bash
aws lambda invoke \
  --function-name CVEAlertFunction \
  --payload '{}' \
  --log-type Tail \
  --query 'LogResult' --output text \
  --region YOUR-REGION \
  response.json | base64 --decode

cat response.json
```

Logs are available in CloudWatch under `/aws/lambda/CVEAlertFunction`.
