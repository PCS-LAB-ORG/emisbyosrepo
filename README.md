# Bring Your Own Build - Scanner

Pushes vulnerability findings from **AWS Inspector2** and **Azure Defender for Cloud** to **Cortex XDR** via the Bring Your Own Scanner (BYOS) API.

```
AWS Inspector2  ──→  Lambda (Python 3.12)  ──┐
                                              ├──→  Cortex XDR  (BYOS API)
Azure Defender  ──→  Azure Function (Python 3.12) ─┘
```

Each function runs on a **6-hour schedule** and also triggers in real time on new findings (EventBridge / Event Grid). Credentials are stored in cloud-native secrets stores — no secrets in code or environment variables.

---

## Getting Started

### 1. Unzip the archive

```bash
unzip ByobScanner-share.zip
cd ByobScanner
```

### 2. Install prerequisites

| Tool | Version | Install |
|---|---|---|
| Python | 3.12+ | [python.org/downloads](https://www.python.org/downloads/) — macOS: `brew install python@3.12` · Windows: installer · Linux: `apt/yum install python3.12` |
| Terraform | 1.5+ | [developer.hashicorp.com/terraform/install](https://developer.hashicorp.com/terraform/install) — macOS: `brew install terraform` · Windows: `choco install terraform` · Linux: see HashiCorp APT/YUM repo |
| AWS CLI | v2 | [docs.aws.amazon.com/cli](https://aws.amazon.com/cli/) — macOS: `brew install awscli` · Windows: MSI installer · Linux: `curl` installer (see link) |
| zip | any | Pre-installed on macOS/Linux — Windows: use WSL or `7-Zip` |

Verify everything is ready:

```bash
terraform  --version   # Terraform v1.5+
python3    --version   # Python 3.12+
aws        --version   # aws-cli/2.x
zip        --version
```

### 3. Authenticate the AWS CLI

```bash
aws configure
# or, if using SSO:
aws sso login --profile <your-profile>
```

Confirm it is working:

```bash
aws sts get-caller-identity
```

### 4. Have your Cortex XDR API credentials ready

Open Cortex XDR → **Settings → Configurations → API Keys** and create a **Standard** key with the **Vulnerability Management** permission scope. You will need:

| Value | Where to find it |
|---|---|
| API key | Shown once at creation — copy it now |
| API key ID | Numeric ID shown next to the key |
| API URL | Shown in the API Keys settings page — e.g. `api-tenant.xdr.us.paloaltonetworks.com` |

### 5. Deploy to AWS

Run the interactive deploy script:

```bash
chmod +x scripts/deploy.sh
./scripts/deploy.sh aws
```

The script prompts you through every value. When it asks for an **AWS region** you can enter a **single region** or a **comma-separated list** to deploy to multiple regions at once:

```
Single region:    us-east-1
Multiple regions: us-east-1,us-west-2,eu-west-1
```

Each region is managed as its own Terraform workspace so all states are kept separate. The IAM role is a global AWS resource and is created once; the Lambda, EventBridge rule, and Secrets Manager secret are created per region.

The script performs these steps automatically:

```
[1/4]  Build dist/byob_lambda.zip  (once, shared)
         Installs byob_core dependencies for Linux x86-64
         Packages handler.py into a Lambda-ready zip

[2/4]  terraform apply  →  terraform/aws/global/  (once)
         Creates the shared IAM role + policy (byob-scanner-lambda-role)

[3/4]  terraform workspace select <region>  +  terraform apply  →  terraform/aws/regional/
         Per region: Lambda function, EventBridge schedule,
                     Secrets Manager secret placeholder

[4/4]  aws secretsmanager put-secret-value  --region <region>
         Stores your Cortex credentials in Secrets Manager
```

When it finishes you will see the Terraform outputs for each region:

```
lambda_function_name = "byob-scanner"
lambda_function_arn  = "arn:aws:lambda:us-east-1:..."
eventbridge_rule_arn = "arn:aws:events:us-east-1:..."
secret_arn           = "arn:aws:secretsmanager:us-east-1:..."
```

### 6. Verify the deployment

Run a dry-run integration test to confirm findings are collected and normalised correctly (no data is posted to Cortex):

```bash
pip install -e ".[dev]"   # install byob_core locally (first time only)

python3 scripts/integration_test.py --source aws --dry-run --region us-east-1
```

You should see a summary like:

```
INFO: Inspector2 filters — statuses: ['ACTIVE']  severities: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
INFO: Collecting from aws ...
INFO: Inspector2: 1115 raw findings — 1115 kept ...
INFO: Normalized 7 asset(s) into 1 batch(es)
INFO: Batch 1/1 — 7 asset(s), 1115 vuln(s)
INFO: --- DRY RUN: first batch payload ---
```

Override the default severity and status filters at the command line:

```bash
# Only CRITICAL findings
python3 scripts/integration_test.py --source aws --dry-run --region us-east-1 \
  --severities CRITICAL

# HIGH and CRITICAL, active findings only
python3 scripts/integration_test.py --source aws --dry-run --region us-east-1 \
  --severities HIGH,CRITICAL \
  --statuses ACTIVE
```

To do a live end-to-end test (posts to Cortex):

```bash
python3 scripts/integration_test.py --source aws --post --region us-east-1 \
  --severities HIGH,CRITICAL \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

### 7. Invoke the Lambda manually

```bash
aws lambda invoke \
  --function-name byob-scanner \
  --region us-east-1 \
  --payload '{}' \
  --cli-binary-format raw-in-base64-out \
  response.json && cat response.json
```

A successful response looks like:

```json
{"status": "ok", "findings_count": 1115, "batches": 1, "assets_pushed": 7, "vulnerabilities_pushed": 1115}
```

Check the logs in CloudWatch:

```bash
aws logs tail /aws/lambda/byob-scanner --follow --region us-east-1
```

---

## Teardown

To destroy all cloud resources created by the deploy script, pass `--delete`:

```bash
# Remove AWS resources
./scripts/deploy.sh aws --delete

# Remove Azure resources
./scripts/deploy.sh azure --delete

# Remove both
./scripts/deploy.sh both --delete
```

When prompted for region(s), enter the same value(s) you used at deploy time — a **single region** or a **comma-separated list**:

```
Single region:    us-east-1
Multiple regions: us-east-1,us-west-2,eu-west-1
```

The script selects the matching Terraform workspace for each region, shows a warning listing every resource that will be destroyed, and requires you to type `yes` to confirm before running `terraform destroy`.

**AWS resources removed (destroy order):**

Regional resources (per region, destroyed first):
- Lambda function (`byob-scanner`)
- EventBridge scheduled rule
- Secrets Manager secret

Global resources (destroyed last — shared across all regions):
- IAM role and policy (`byob-scanner-lambda-role`)

**Azure resources removed per region:**
- Function App
- App Service plan
- Key Vault
- Storage account
- Event Grid system topic
- Resource group

---

## Table of Contents

- [Getting Started](#getting-started)
  - [1. Unzip the archive](#1-unzip-the-archive)
  - [2. Install prerequisites](#2-install-prerequisites)
  - [3. Authenticate the AWS CLI](#3-authenticate-the-aws-cli)
  - [4. Have your Cortex XDR API credentials ready](#4-have-your-cortex-xdr-api-credentials-ready)
  - [5. Deploy to AWS](#5-deploy-to-aws)
  - [6. Verify the deployment](#6-verify-the-deployment)
  - [7. Invoke the Lambda manually](#7-invoke-the-lambda-manually)
- [Prerequisites](#prerequisites)
- [Repository structure](#repository-structure)
- [Cortex XDR credentials](#cortex-xdr-credentials)
- [Deploy](#deploy)
  - [AWS](#aws)
  - [Azure](#azure)
  - [Both clouds](#both-clouds)
- [What the script does](#what-the-script-does)
  - [Prompts — AWS](#prompts--aws)
  - [Prompts — Azure](#prompts--azure)
- [Terraform variable reference](#terraform-variable-reference)
  - [AWS — global](#aws--global-terraformawsglobal)
  - [AWS — regional](#aws--regional-terraformawsregional)
- [Environment variables reference](#environment-variables-reference)
- [Asset tags sent to Cortex XDR](#asset-tags-sent-to-cortex-xdr)
- [Development setup](#development-setup)
- [Running tests](#running-tests)
- [Test data](#test-data)
- [Integration test](#integration-test)
- [30-day age filter, coverage filter, and timestamp clamping](#30-day-age-filter-coverage-filter-and-timestamp-clamping)
- [Azure multi-subscription scanning](#azure-multi-subscription-scanning)
- [Expiring stale findings](#expiring-stale-findings)
- [Cache summary](#cache-summary)
- [Queued batch push](#queued-batch-push)
  - [When to use it](#when-to-use-it)
  - [Typical workflow](#typical-workflow)
  - [Resuming after an error](#resuming-after-an-error)
  - [Other modes](#other-modes)
  - [Batch push flag reference](#batch-push-flag-reference)
  - [Error handling behaviour](#error-handling-behaviour)
- [Cortex XSIAM long-running integration (Azure)](#cortex-xsiam-long-running-integration-azure)

---

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Python | 3.12+ | |
| Terraform | 1.5+ | |
| AWS CLI | v2 | authenticated; only needed for AWS deployment |
| Azure CLI | latest | `az login` done; only needed for Azure deployment |
| Cortex XDR | Exposure Management licence | BYOS API enabled |

---

## Repository structure

```
byob_core/                  shared Python library
  collectors/
    aws_inspector.py        AWS Inspector2 collector (status + severity filters)
    azure_defender.py       Azure Defender (Resource Graph) collector
  cortex_client.py          Cortex BYOS POST + job status check
  models.py                 RawFinding, Credentials, JobResult dataclasses
  normalizer.py             field mapping, batching, asset-level 30-day age filter, over30day tag
  secrets.py                credential loader (Secrets Manager or Key Vault)
aws_lambda/
  handler.py                Lambda entry point
  requirements.txt
azure_function/
  function_app.py           Azure Function entry point (timer + event grid)
  host.json
  requirements.txt
terraform/
  aws/
    global/                 IAM role + policy (created once per account)
    regional/               Lambda, EventBridge, Secrets Manager (per region)
  azure/                    Function App, Key Vault, Event Grid, Managed Identity
scripts/
  deploy.sh                 interactive one-command deployment
  integration_test.py       dry-run / live test helper
  batch_push.py             queued batch push with resume support; --cache-findings saves a local JSON snapshot
  expire_findings.py        post empty vulnerability lists to Cortex to clear findings for decommissioned assets
  cache_summary.py          pretty-print a findings cache file — asset/vuln counts, EXPIRES IN column, --list-ids flag
tests/                      unit tests (pytest)
test_data/
  generate_mock_data.py     generates a mock AWS findings cache (4,600 assets / 103 batches)
  mock_findings_cache.json.gz  generated output — gitignored (~7 MB gzip, ~81 MB uncompressed); run generate_mock_data.py to create
```

---

## Cortex XDR credentials

Both functions read a single JSON secret:

```json
{
  "cortex_api_key":  "<your API key>",
  "cortex_auth_id":  "<your API key ID>",
  "cortex_fqdn":     "api-<tenant>.xdr.us.paloaltonetworks.com"
}
```

Find these in Cortex XDR → **Settings → Configurations → API Keys**.
The key needs the **Vulnerability Management** (Exposure Management) permission scope.

The deploy script prompts for these values and stores them directly in Secrets Manager or Key Vault — they are never written to disk.

---

## Deploy

`scripts/deploy.sh` handles the entire deployment interactively: it checks prerequisites, prompts for credentials and settings, builds the package, applies Terraform, stores the secret, and (for Azure) deploys the function code.

### AWS

```bash
./scripts/deploy.sh aws
```

The script will prompt for:

- Cortex API key *(hidden input)*
- Cortex API key ID
- Cortex API URL
- AWS region *(default: `us-east-1`)*
- Secrets Manager secret name *(default: `byob/cortex`)*
- Inspector2 finding statuses to collect *(default: `ACTIVE`)*
- Inspector2 severities to collect *(default: `LOW,MEDIUM,HIGH,CRITICAL`)*

Then it will:

1. Build `dist/byob_lambda.zip` (Lambda-compatible package)
2. Run `terraform apply` → `terraform/aws/global/` (IAM role — once per account)
3. Per region: `terraform apply` → `terraform/aws/regional/` (Lambda, EventBridge, Secrets Manager)
4. Per region: Store credentials in AWS Secrets Manager

### Azure

```bash
./scripts/deploy.sh azure
```

The script will prompt for:

- Cortex API key *(hidden input)*
- Cortex API key ID
- Cortex API URL
- Azure subscription ID *(auto-detected from `az account show`; confirm or override)*
- Storage account name *(required — must be globally unique, 3–24 lowercase chars)*
- Azure region *(default: `eastus`)*
- Resource group name *(default: `byob-scanner-rg`)*
- Function App name *(default: `byob-scanner-func`)*
- Key Vault name *(default: `byob-scanner-kv` — must be globally unique)*
- Key Vault secret name *(default: `cortex-credentials`)*

Then it will:

1. Run `terraform init` + `terraform apply` — creates the Function App with a system-assigned Managed Identity and wires the Key Vault access policy automatically
2. Store credentials in Azure Key Vault
3. Zip and deploy the Azure Function code

### Both clouds

```bash
./scripts/deploy.sh both
```

Runs the AWS flow then the Azure flow. Cortex credentials are prompted once and reused for both.

---

## What the script does

### Prompts — AWS

| Prompt | Default | Description |
|---|---|---|
| Cortex API key | — | Hidden input; not echoed or written to disk |
| Cortex API key ID | — | Numeric ID from the XDR console |
| Cortex API URL | — | e.g. `api-tenant.xdr.us.paloaltonetworks.com` |
| AWS region(s) | `us-east-1` | Single value or comma-separated list |
| Secret name | `byob/cortex` | Secrets Manager path for the credentials JSON |
| Inspector2 statuses | `ACTIVE` | Comma-separated: `ACTIVE`, `SUPPRESSED`, `CLOSED` |
| Inspector2 severities | `LOW,MEDIUM,HIGH,CRITICAL` | Comma-separated: `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNTRIAGED` |

**Steps performed:**

```
[1/4]  Build dist/byob_lambda.zip  (once)
         pip install byob_core --target dist/lambda_pkg
           --platform manylinux2014_x86_64 --python-version 3.12
         copy aws_lambda/handler.py → dist/lambda_pkg/
         zip dist/lambda_pkg/ → dist/byob_lambda.zip

[2/4]  terraform -chdir=terraform/aws/global apply  (once per account)
         Creates: IAM role + policy (byob-scanner-lambda-role)

[3/4]  terraform workspace select <region>
       terraform -chdir=terraform/aws/regional apply  (once per region)
         Creates: Lambda function, EventBridge schedule,
                  Secrets Manager secret (placeholder)

[4/4]  aws secretsmanager put-secret-value  --region <region>
         Stores: {"cortex_api_key":..., "cortex_auth_id":..., "cortex_fqdn":...}
```

### Prompts — Azure

| Prompt | Default | Description |
|---|---|---|
| Cortex API key | — | Hidden input |
| Cortex API key ID | — | |
| Cortex API URL | — | e.g. `api-tenant.xdr.us.paloaltonetworks.com` |
| Subscription ID | auto-detected | Confirmed or overridden |
| Storage account name | *(required)* | 3–24 lowercase chars, globally unique |
| Azure region | `eastus` | Region for all resources |
| Resource group | `byob-scanner-rg` | |
| Function App name | `byob-scanner-func` | |
| Key Vault name | `byob-scanner-kv` | Globally unique |
| Secret name | `cortex-credentials` | Key Vault secret path |

**Steps performed:**

```
[1/3]  terraform -chdir=terraform/azure init
       terraform -chdir=terraform/azure apply
         Creates: Resource group, Storage account, App Service plan,
                  Linux Function App (Python 3.12, system-assigned identity),
                  Key Vault + access policies (deployer + managed identity),
                  Event Grid system topic (Microsoft.Security.Assessments)
                    → subscription to EventDrivenSync function endpoint

[2/3]  az keyvault secret set
         --vault-name <kv_name>
         --name <secret_name>
         --value '{"cortex_api_key":...}'

[3/3]  zip azure_function/ → dist/byob_azure.zip
       az functionapp deployment source config-zip
         --name <func_app_name>
         --src dist/byob_azure.zip
```

---

## Terraform variable reference

### AWS — global (`terraform/aws/global/`)

Created once per AWS account. No workspace needed.

| Variable | Default | Description |
|---|---|---|
| `cortex_secret_name` | `byob/cortex` | Used to scope the IAM policy to the correct secret ARN |

**Outputs:**

| Output | Description |
|---|---|
| `lambda_role_arn` | ARN of the shared IAM role passed to each regional deployment |
| `lambda_role_name` | Name of the IAM role |

### AWS — regional (`terraform/aws/regional/`)

One Terraform workspace per region.

| Variable | Default | Description |
|---|---|---|
| `aws_region` | `us-east-1` | Region for Lambda, EventBridge, Secrets Manager |
| `lambda_zip_path` | `../../../dist/byob_lambda.zip` | Path to the built Lambda zip |
| `lambda_role_arn` | *(required)* | ARN from the global module output |
| `cortex_secret_name` | `byob/cortex` | Secrets Manager secret name |
| `schedule_expression` | `rate(6 hours)` | EventBridge cron schedule |
| `inspector2_statuses` | `ACTIVE` | Comma-separated finding statuses to collect |
| `inspector2_severities` | `LOW,MEDIUM,HIGH,CRITICAL` | Comma-separated severities to collect |
| `inspector2_clamp_old` | `true` | Set to `false` to drop assets older than 30 days instead of clamping their `last_seen`. Maps to the `INSPECTOR2_CLAMP_OLD` Lambda env var. |
| `inspector2_lookback_hours` | `12` | Only return findings updated in the last N hours. Lambda default is `12` (tight delta). Code default when env var unset is `720` (30 days — matches Cortex API limit). `0` = no time filter |

**Outputs:**

| Output | Description |
|---|---|
| `lambda_function_name` | Lambda function name |
| `lambda_function_arn` | Lambda function ARN |
| `eventbridge_rule_arn` | Scheduled EventBridge rule ARN |
| `secret_arn` | Secrets Manager secret ARN |

### Azure variables

| Variable | Default | Description |
|---|---|---|
| `subscription_id` | *(required)* | Azure subscription ID |
| `storage_account_name` | *(required)* | Globally unique storage account name |
| `location` | `eastus` | Azure region |
| `resource_group_name` | `byob-scanner-rg` | Resource group name |
| `function_app_name` | `byob-scanner-func` | Function App name |
| `key_vault_name` | `byob-scanner-kv` | Key Vault name (globally unique) |
| `cortex_secret_name` | `cortex-credentials` | Key Vault secret name |

**Outputs:**

| Output | Description |
|---|---|
| `function_app_id` | Function App resource ID |
| `function_app_name` | Function App name |
| `function_app_default_hostname` | Public hostname |
| `keyvault_id` | Key Vault resource ID |
| `keyvault_uri` | Key Vault URI |
| `event_grid_topic_id` | Event Grid system topic resource ID |
| `managed_identity_principal_id` | Principal ID of the system-assigned identity |

---

## Environment variables reference

These are set automatically by Terraform — no manual configuration needed.

### AWS Lambda

| Variable | Default | Description |
|---|---|---|
| `CORTEX_SECRET_NAME` | *(from deploy)* | Secrets Manager secret name |
| `INSPECTOR2_STATUSES` | `ACTIVE` | Comma-separated finding statuses to collect. Valid: `ACTIVE`, `SUPPRESSED`, `CLOSED` |
| `INSPECTOR2_SEVERITIES` | `LOW,MEDIUM,HIGH,CRITICAL` | Comma-separated severities to collect. Valid: `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNTRIAGED` |
| `INSPECTOR2_LOOKBACK_HOURS` | `12` (Lambda) / `720` (code default) | Only return findings updated in the last N hours. Lambda is set to `12` for a tight 6-hour delta. Code default when unset is `720` (30 days), matching the Cortex API hard limit — findings older than 30 days are rejected with HTTP 422. Set to `0` to disable. |
| `INSPECTOR2_COVERAGE_FILTER` | `true` | Set to `false` to skip the `list-coverage` pre-check (e.g. if the IAM role lacks `inspector2:ListCoverage`). |
| `INSPECTOR2_COVERAGE_HOURS` | `720` (30 days) | The `lastScannedAt` window for the coverage filter. Only assets scanned within this many hours are included. Set to `72` to restrict to assets scanned in the last 3 days. |
| `INSPECTOR2_CLAMP_OLD` | `true` | Set to `false` to drop assets whose most-recent vuln is older than 30 days instead of clamping their `last_seen` to import time. When `true`, stale assets are included and tagged `over30day:true`. |

To change the filters after deployment without redeploying, update the Lambda environment variables directly in the AWS console or via the CLI:

```bash
aws lambda update-function-configuration \
  --function-name byob-scanner \
  --region us-east-1 \
  --environment "Variables={CORTEX_SECRET_NAME=byob/cortex,INSPECTOR2_STATUSES=ACTIVE,INSPECTOR2_SEVERITIES=HIGH,CRITICAL,INSPECTOR2_LOOKBACK_HOURS=12}"
```

### Azure Function

| Variable | Description |
|---|---|
| `CORTEX_KEYVAULT_URL` | Key Vault URI (e.g. `https://byob-scanner-kv.vault.azure.net/`) |
| `CORTEX_SECRET_NAME` | Key Vault secret name |
| `AZURE_SUBSCRIPTION_ID` | Single subscription ID (GUID). Used when neither `AZURE_MANAGEMENT_GROUP_ID` nor `AZURE_SUBSCRIPTION_IDS` is set. |
| `AZURE_SUBSCRIPTION_IDS` | Comma-separated list of subscription GUIDs to scan. Display names are auto-resolved to GUIDs at runtime. Takes precedence over `AZURE_SUBSCRIPTION_ID`. |
| `AZURE_MANAGEMENT_GROUP_ID` | Management group ID. When set, Resource Graph fans out across all subscriptions under the group automatically. Takes precedence over both subscription variables. |

---

## Development setup

```bash
git clone <repo>
cd ByobScanner
pip install -e ".[dev]"
```

Installs `byob_core` plus `pytest`, `pytest-mock`, `responses`, and `moto`.

---

## Asset tags sent to Cortex XDR

Every asset pushed to Cortex includes cloud metadata tags alongside any user-defined resource tags. Tags use `key:value` format.

### EC2 instance

| Tag | Example |
|---|---|
| `cloud:aws` | |
| `resource_type:ec2_instance` | |
| `aws_account:<account-id>` | `aws_account:123456789012` |
| `aws_region:<region>` | `aws_region:us-east-1` |
| `instance_id:<id>` | `instance_id:i-0abc1234def56789` |
| `instance_type:<type>` | `instance_type:t3.medium` |
| `platform:<platform>` | `platform:AMAZON_LINUX_2` |
| `vpc:<vpc-id>` | `vpc:vpc-0abc1234` |
| `subnet:<subnet-id>` | `subnet:subnet-0abc1234` |
| User tags (from resource) | `env:prod`, `team:platform` |

### ECR container image

| Tag | Example |
|---|---|
| `cloud:aws` | |
| `resource_type:ecr_container_image` | |
| `aws_account:<registry-id>` | `aws_account:123456789012` |
| `aws_region:<region>` | `aws_region:us-east-1` |
| `ecr_repository:<name>` | `ecr_repository:my-app` |
| `architecture:<arch>` | `architecture:x86_64` |
| `image_hash:<digest>` | `image_hash:sha256:abcd1234` |
| `image_tags:<tags>` | `image_tags:latest,v1.0` |
| User tags (from resource) | `team:platform` |

> **`origin_asset_id`** for ECR images uses the fully-qualified digest format: `<registry>.dkr.ecr.<region>.amazonaws.com/<repo>@sha256:<digest>`. This guarantees uniqueness across repositories even when the same digest is tagged in multiple repos.
>
> **`fqdn`** includes the docker tag to prevent Cortex from merging images that share the same registry hostname: `<registry>.dkr.ecr.<region>.amazonaws.com/<repo>:<tag>`.
>
> **`asset_name`** is set to the image digest (`sha256:<digest>`) so each image is identifiable by its immutable content hash.

---

## Running tests

```bash
pytest tests/ -v
```

All 52 unit tests run entirely offline — no AWS or Azure credentials required.

---

## Test data

`test_data/generate_mock_data.py` generates a realistic AWS Inspector2 findings cache file large enough to exercise the full batch pipeline — including resume, rate-limit handling, and byte-size splitting.

### What it generates

| Asset type | Assets | Findings | Notes |
|---|---|---|---|
| EC2 instances | 2,000 | ~25,000 | 5 accounts × 4 regions × 100 instances |
| Lambda functions | 1,100 | ~8,000 | 5 accounts × 4 regions × 55 functions |
| ECR images | 1,500 | ~38,000 | 5 accounts × 3 repos × 100 images |
| **Total** | **4,600** | **~71,000** | **103 batch files at 45 assets/batch** |

All assets are within the 30-day window so nothing is dropped by the age filter. Severities, CVE IDs, IP addresses, regions, and account IDs are randomised from realistic pools using a fixed seed (reproducible).

### Generate the cache file

```bash
# Default output: test_data/mock_findings_cache.json.gz  (~7 MB, gitignored)
python3 test_data/generate_mock_data.py

# Custom output path
python3 test_data/generate_mock_data.py --out /tmp/mock.json.gz

# Uncompressed (if needed)
python3 test_data/generate_mock_data.py --out test_data/mock_findings_cache.json

# Different random seed (produces different asset/CVE distribution)
python3 test_data/generate_mock_data.py --seed 123
```

Generation takes under 1 second. The output file is compressed to ~7 MB (from ~81 MB uncompressed, 11.6× ratio) using gzip and is excluded from git (`.gitignore`). Both `.json` and `.json.gz` files are transparently supported by `batch_push.py` and `cache_summary.py` — no manual decompression needed.

### Use the cache file with batch_push

```bash
# Create all 103 batch files without pushing (inspect them first)
python3 scripts/batch_push.py \
  --source aws \
  --from-cache \
  --cache-file test_data/mock_findings_cache.json.gz \
  --download-only \
  --yes

# Push all batches to Cortex (requires credentials)
python3 scripts/batch_push.py \
  --source aws \
  --from-cache \
  --cache-file test_data/mock_findings_cache.json.gz \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>

# Filter to ECR images only
python3 scripts/batch_push.py \
  --source aws \
  --from-cache \
  --cache-file test_data/mock_findings_cache.json.gz \
  --resource-type ecr \
  --download-only --yes
```

### Inspect the cache file

```bash
# Full summary — asset counts, vuln counts, EXPIRES IN column
python3 scripts/cache_summary.py --cache-file test_data/mock_findings_cache.json.gz

# ECR repo table only
python3 scripts/cache_summary.py --cache-file test_data/mock_findings_cache.json.gz --resource-type ecr

# List every origin_asset_id (for duplicate checking)
python3 scripts/cache_summary.py --cache-file test_data/mock_findings_cache.json.gz --list-ids
```

---

## Integration test

Connects to real scanner APIs but does **not** POST to Cortex by default.

```bash
# Initial full import — default 30-day window (--hours 720), matches Cortex API limit
python3 scripts/integration_test.py --source aws  --dry-run
python3 scripts/integration_test.py --source azure --dry-run

# Tight delta — last 12 hours only (matches Lambda behaviour)
python3 scripts/integration_test.py --source aws --dry-run \
  --hours 12

# Override severity filter (one or more comma-separated values)
python3 scripts/integration_test.py --source aws --dry-run \
  --severities HIGH,CRITICAL

# Override both severity and status filters
python3 scripts/integration_test.py --source aws --dry-run \
  --severities CRITICAL \
  --statuses ACTIVE,SUPPRESSED

# Specify AWS region
python3 scripts/integration_test.py --source aws --dry-run \
  --region us-west-2 \
  --severities HIGH,CRITICAL

# Full import to Cortex (first run — 30-day window, no --hours needed)
python3 scripts/integration_test.py --source aws --post \
  --region us-east-1 \
  --severities HIGH,CRITICAL \
  --statuses ACTIVE \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>

# Delta run to Cortex (subsequent runs — last 12 hours)
python3 scripts/integration_test.py --source aws --post \
  --region us-east-1 \
  --hours 12 \
  --severities HIGH,CRITICAL \
  --statuses ACTIVE \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>

# Azure (no severity/status/hours flags — not applicable)
python3 scripts/integration_test.py --source azure --post
```

**Full historical import (all assets, timestamps adjusted):**

```bash
# Import every finding regardless of age.
# --hours 0   : disable the Inspector2 time filter — fetch ALL findings
# --clamp-old : include assets older than 30 days by stamping last_seen to
#               import time (Cortex rejects values older than 30 days with
#               HTTP 422).  Any asset or vuln whose timestamp was adjusted
#               receives the tag  over30day:true  so you can locate them in
#               Cortex XDR.
python3 scripts/integration_test.py \
  --source aws \
  --post \
  --hours 0 \
  --clamp-old \
  --region us-east-1 \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

**Flag reference:**

| Flag | Default | Description |
|---|---|---|
| `--source` | *(required)* | `aws` or `azure` |
| `--dry-run` | on | Preview payload — no POST to Cortex |
| `--post` | off | Submit all batches to Cortex XDR |
| `--region` | `AWS_DEFAULT_REGION` or `us-east-1` | AWS region for Inspector2 (AWS only) |
| `--severities` | `LOW,MEDIUM,HIGH,CRITICAL` | Comma-separated Inspector2 severities (AWS only) |
| `--statuses` | `ACTIVE` | Comma-separated Inspector2 finding statuses (AWS only) |
| `--hours` | `720` (30 days) | Only collect findings updated in the last N hours. Matches the Cortex API hard limit — findings older than 30 days are rejected anyway. Use `12` to match Lambda delta behaviour. `0` = no time filter. (AWS only) |
| `--clamp-old` | off | Include assets older than 30 days by clamping their `last_seen` to import time instead of dropping them. Adds tag `over30day:true` to any asset or vuln whose timestamp was adjusted. Use with `--hours 0` for a full historical import. |
| `--coverage-hours` | `720` (30 days) | Only include assets that Inspector2 has scanned in the last N hours (uses `list-coverage`). Example: `--coverage-hours 72` restricts to assets scanned in the last 3 days. Overrides `INSPECTOR2_COVERAGE_HOURS`. AWS only. |
| `--cortex-fqdn` | `CORTEX_FQDN` env var | Cortex API URL |
| `--cortex-api-key` | `CORTEX_API_KEY` env var | Cortex API key |
| `--cortex-auth-id` | `CORTEX_AUTH_ID` env var | Cortex API key ID |

Valid `--severities` values: `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNTRIAGED`

Valid `--statuses` values: `ACTIVE`, `SUPPRESSED`, `CLOSED`

---

## 30-day age filter, coverage filter, and timestamp clamping

Before any findings are processed, the collector calls the Inspector2 **`list-coverage`** API to get the set of resources that have actually been scanned recently. Findings for resources not in that set (terminated instances, decommissioned images) are dropped at the source.

After the coverage check, the normalizer applies an **asset-level age filter** based on finding timestamps:

| Stage | What is checked | Controlled by |
|---|---|---|
| **Coverage filter** (collector) | Was this resource scanned by Inspector2 within the last N hours? | `--coverage-hours` / `INSPECTOR2_COVERAGE_HOURS` (default 720 h / 30 days) |
| **Asset age filter** (normalizer) | Is the most-recent vuln's `last_seen` within 30 days? | `--clamp-old` to override |
| **Vuln age filter** (normalizer) | Individual vuln `last_seen` — never dropped | Timestamps clamped if >30 days |

**Detailed behaviour:**

| Condition | Default behaviour | With `--clamp-old` |
|---|---|---|
| Asset not in `list-coverage` window | **Dropped by coverage filter** | Same (coverage filter is independent of `--clamp-old`) |
| Asset's most-recent vuln is within 30 days | Asset and all its vulns are included | Same |
| Individual vuln on an active asset is older than 30 days | Vuln is included but its `last_seen` is clamped to import time; tag `over30day:true` added | Same |
| Asset's most-recent vuln is older than 30 days (entire asset is stale) | **Asset is dropped** | Asset included; all timestamps clamped to import time; tag `over30day:true` added |

**Key points:**

- All vulnerabilities for a qualifying asset are always included regardless of their individual `last_seen` — old vulns on active assets are clamped, not dropped.
- The `over30day:true` tag is added to `origin_tags` on any asset where at least one timestamp was adjusted. Use this tag in Cortex XDR to filter or audit clamped findings.
- `--clamp-old` is the only flag that controls whether **stale assets** (no recent vuln in 30 days) are sent to Cortex. Use it together with `--hours 0` for a full historical import.
- To reduce the coverage window (e.g. only import assets scanned in the last 72 hours), use `--coverage-hours 72`.
- Set `INSPECTOR2_COVERAGE_FILTER=false` to disable the coverage pre-check entirely (e.g. if the IAM role lacks `inspector2:ListCoverage`).

---

## Azure multi-subscription scanning

By default the Azure collector scans a single subscription (`AZURE_SUBSCRIPTION_ID`). Two additional env vars unlock broader scope:

| Variable | Behaviour |
|---|---|
| `AZURE_MANAGEMENT_GROUP_ID` | Scan all subscriptions under the management group. Resource Graph fans out automatically — no subscription enumeration needed. **Highest precedence.** |
| `AZURE_SUBSCRIPTION_IDS` | Comma-separated list of subscription IDs or **display names**. Display names are auto-resolved to GUIDs at startup via the Azure Subscription API. Takes precedence over `AZURE_SUBSCRIPTION_ID`. |
| `AZURE_SUBSCRIPTION_ID` | Single subscription ID or display name. Fallback when the other two vars are not set. |

**Examples:**

```bash
# Scan a management group (all child subscriptions)
export AZURE_MANAGEMENT_GROUP_ID=my-management-group

# Scan two specific subscriptions by GUID
export AZURE_SUBSCRIPTION_IDS=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx,yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy

# Scan by display name (auto-resolved to GUID at runtime)
export AZURE_SUBSCRIPTION_IDS=AzurePCSLab-SemiUNTRUST,AzurePCSLab-TRUST

# Cache findings without pushing (useful for inspection / debugging)
python3 scripts/batch_push.py --source azure --cache-findings
```

> ⚠️ Subscription display names are resolved using your current Azure credentials. The identity running the script needs `Microsoft.Resources/subscriptions/read` permission on each subscription (included in the built-in **Reader** role).

---

## Expiring stale findings

`scripts/expire_findings.py` clears findings in Cortex for assets that have been decommissioned or are no longer returning data from the scanner. It reads a findings cache file (produced by `--cache-findings`) and posts empty vulnerability lists for assets whose `last_seen` is older than a configurable threshold.

```bash
# Expire assets not seen in the last 30 days
python3 scripts/expire_findings.py \
  --cache-file .byob-findings-cache-aws.json \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

Posting an empty `"vulnerabilities": []` list immediately clears all findings for that asset in Cortex. The asset itself will then age out naturally after 30 days of no activity.

---

## Cache summary

`scripts/cache_summary.py` prints a human-readable summary of a findings cache file without hitting any cloud APIs.

```bash
# Summary of an AWS findings cache
python3 scripts/cache_summary.py --cache-file .byob-findings-cache-aws.json

# Filter to ECR images only
python3 scripts/cache_summary.py --cache-file .byob-findings-cache-aws.json --resource-type ecr

# Print the origin_asset_id of every asset (for manual duplicate checking)
python3 scripts/cache_summary.py --cache-file .byob-findings-cache-aws.json --list-ids
python3 scripts/cache_summary.py --cache-file .byob-findings-cache-aws.json --list-ids --resource-type ecr
```

The ECR repo table includes an **EXPIRES IN** column showing how long until Cortex drops each image (green ≥ 7 days · yellow 2–6 days · red < 2 days · red EXPIRED).

---

`scripts/batch_push.py` solves a problem that `integration_test.py --post` cannot: **what happens if Cortex errors or rate-limits midway through pushing a large set of findings?** With the integration test you would have to re-query Inspector2 or Azure from the beginning and re-send every batch. The queued batch push avoids that by saving every batch as a local JSON file first, then pushing one file at a time and **deleting it only after Cortex accepts it**. If the run is interrupted for any reason, the remaining files stay on disk and the next run resumes exactly where it stopped.

### When to use it

| Situation | Recommended tool |
|---|---|
| Quick dry-run to inspect payload | `integration_test.py --dry-run` |
| Small delta (a few batches, low risk of rate limit) | `integration_test.py --post` |
| **Large first import** (many batches, high risk of timeout / rate limit) | **`batch_push.py`** |
| **Re-sending after a Cortex error** | **`batch_push.py`** (resume from saved files) |
| Scheduled Lambda runs | Neither — Lambda handles this automatically |

### Typical workflow

**Step 1 — download findings and push (interactive)**

```bash
pip install -e ".[dev]"   # first time only

python3 scripts/batch_push.py --source aws \
  --region us-east-1 \
  --severities HIGH,CRITICAL \
  CORTEX_SECRET_NAME=byob-scanner/cortex
```

Or with individual credentials:

```bash
python3 scripts/batch_push.py --source aws \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

The script:

1. Verifies Cortex credentials **before** collecting any data
2. Downloads findings from Inspector2
3. Saves each batch as `.byob-batches/batch_0001.json`, `batch_0002.json`, …
4. Prints a summary showing assets and vulns per file
5. Asks `Push N batch(es) to Cortex now? [Y/n]:`
6. Pushes batches one at a time — deleting each file on success
7. Cleans up the `.byob-batches/` directory when all files are gone

Example output:

```
INFO: Cortex credentials: secret 'byob-scanner/cortex' verified.
INFO: Collecting findings from aws ...
INFO: Collected 2,847 findings.
INFO: Saving 3 batch file(s) to '.byob-batches' ...
INFO:   batch_0001.json — 40 asset(s), 1,024 vuln(s)
INFO:   batch_0002.json — 40 asset(s),   998 vuln(s)
INFO:   batch_0003.json — 18 asset(s),   825 vuln(s)

Push 3 batch(es) to Cortex now? [Y/n]: Y

INFO: ─── Pushing batch 1/3: batch_0001.json
INFO:   Accepted | job_id=abc-123  status=DONE  assets=40  vulns=1024
INFO:   Deleted batch_0001.json
INFO: ─── Pushing batch 2/3: batch_0002.json
INFO:   Accepted | job_id=abc-124  status=DONE  assets=40  vulns=998
INFO:   Deleted batch_0002.json
INFO: ─── Pushing batch 3/3: batch_0003.json
INFO:   Accepted | job_id=abc-125  status=DONE  assets=18  vulns=825
INFO:   Deleted batch_0003.json
INFO: All batches pushed successfully.
```

### Resuming after an error

If Cortex returns a rate-limit error (or any other failure) mid-push, the script stops immediately and leaves all remaining files on disk:

```
ERROR: Rate limit exhausted on batch batch_0002.json.
       Remaining batches (2 of 3) are still saved in '.byob-batches'.
       Re-run this script to continue.
```

Simply re-run the same command. The script detects the leftover files and prompts:

```
INFO: Found 2 pending batch file(s) (of 3 total) — 58 asset(s), 1,823 vuln(s) waiting.

  Options:
    [Y] / Enter  — continue pushing pending batches
    [r]          — delete pending batches and re-download fresh findings
    [a]          — abort (leave pending batches, exit now)

  Choice [Y/r/a]: Y
```

Choosing **Y** (or pressing Enter) resumes from `batch_0002.json` — no re-querying Inspector2.
Choosing **r** discards the saved files and starts a fresh download.

### Other modes

**Download only — inspect files before committing to push:**

```bash
python3 scripts/batch_push.py --source aws --download-only
# Saves batch files, then exits.
# Re-run without --download-only (or with --push-only) when ready to push.
```

**Push only — use a previously downloaded set:**

```bash
python3 scripts/batch_push.py --push-only \
  --cortex-fqdn api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

**Non-interactive (for scripting / CI):**

```bash
# --yes skips all prompts: auto-continue pending batches, auto-push after download
python3 scripts/batch_push.py --source aws --yes \
  CORTEX_SECRET_NAME=byob-scanner/cortex
```

**Specify a custom batch directory:**

```bash
python3 scripts/batch_push.py --source aws --batch-dir /tmp/inspector-batches
```

**Full historical import (all assets, timestamps adjusted):**

```bash
# Import every finding regardless of age and push to Cortex.
# --hours 0   : disable Inspector2 time filter — fetch ALL findings
# --clamp-old : include assets older than 30 days by stamping last_seen to
#               import time.  Adds tag  over30day:true  to any asset or
#               vuln whose timestamp was adjusted.
# Use batch_push.py (not integration_test.py) for this because a full
# historical export can produce dozens of batches — the resume capability
# means a rate-limit or network error won't force you to re-download.
python3 scripts/batch_push.py \
  --source aws \
  --hours 0 \
  --clamp-old \
  --cortex-fqdn   api-tenant.xdr.us.paloaltonetworks.com \
  --cortex-api-key <key> \
  --cortex-auth-id <id>
```

The script will print each asset/vuln count, let you review the batch files, and then prompt before pushing:

```
INFO: Inspector2 lookback:   disabled (no time filter)
INFO: Collecting findings from aws ...
INFO: Collected 14,382 findings.
INFO: Clamped last_seen to import time for 31 asset(s) with old vuln timestamps; tagged with 'over30day:true'.
INFO: Normalized 212 asset(s) into 6 batch file(s)
...
Push 6 batch(es) to Cortex now? [Y/n]:
```

After Cortex accepts each batch the file is deleted. If the run is interrupted, re-run the same command — the script detects the remaining files and resumes from where it left off.

### Batch push flag reference

| Flag | Default | Description |
|---|---|---|
| `--source` | *(required unless `--push-only`)* | `aws` or `azure` — which scanner to collect from |
| `--push-only` | off | Skip download; push existing batch files only. Errors if no files exist. |
| `--download-only` | off | Save batches to disk and exit. Re-run without this flag to push. |
| `--yes` / `-y` | off | Non-interactive: auto-continue pending batches and auto-push after download |
| `--batch-dir` | `.byob-batches` | Directory where batch JSON files are stored |
| `--hours` | `720` (30 days) | Lookback window in hours. `0` = no time filter (full export). AWS only. |
| `--clamp-old` | off | Include assets older than 30 days by clamping their `last_seen` to import time. Adds tag `over30day:true` to any adjusted entry. Also applies when pushing pre-saved batch files. Use with `--hours 0` for a full historical import. |
| `--coverage-hours` | `720` (30 days) | Only include assets that Inspector2 has scanned in the last N hours (uses `list-coverage`). Example: `--coverage-hours 72` restricts to assets scanned in the last 3 days. Overrides `INSPECTOR2_COVERAGE_HOURS`. AWS only. |
| `--severities` | `LOW,MEDIUM,HIGH,CRITICAL` | Comma-separated severity levels. AWS only. |
| `--statuses` | `ACTIVE` | Comma-separated finding statuses. AWS only. |
| `--region` | `AWS_DEFAULT_REGION` or `us-east-1` | AWS region for Inspector2. AWS only. |
| `--cache-findings` | off | Save a local JSON cache of all collected findings before batching. Useful for re-normalising or debugging without re-querying the scanner. Works for both `aws` and `azure` sources. |
| `--cache-file` | `.byob-findings-cache-<source>.json` | Path for the findings cache file written by `--cache-findings`. |
| `--cortex-fqdn` | `CORTEX_FQDN` env var | Cortex API URL |
| `--cortex-api-key` | `CORTEX_API_KEY` env var | Cortex API key |
| `--cortex-auth-id` | `CORTEX_AUTH_ID` env var | Cortex API key ID |

Cortex credentials can also be supplied via `CORTEX_SECRET_NAME` (AWS Secrets Manager) or `CORTEX_SECRET_NAME` + `CORTEX_KEYVAULT_URL` (Azure Key Vault). The script verifies the secret is accessible **before** starting the download.

### Error handling behaviour

| Error | What happens |
|---|---|
| Cortex 429 — rate limit exhausted (after 30 s / 60 s / 300 s retries) | Stops. Remaining batch files stay on disk. Re-run to resume. |
| Cortex 422 — validation error on one batch | Skips that batch and continues pushing the rest. |
| Any other network or HTTP error | Stops. Remaining files stay on disk. Re-run to resume. |
| Batch file unreadable / corrupt | Logs the error, skips that file, continues with the rest. |
| All batches pushed successfully | Batch files and `.byob-batches/` directory are deleted automatically. |

---

## Cortex XSIAM long-running integration (Azure)

This runs the Azure pipeline (Defender for Cloud → BYOS API) inside a **Cortex XSIAM long-running integration container**, so you don't need the Azure Function, Key Vault or Event Grid. It supports Azure only. It uses the same `byob_core` collector parser, normalizer and Cortex client as the Azure Function, so findings come out identical.

```
Azure Resource Graph (REST; engine VM managed identity, or app registration)
   → byob_core azure_defender._parse  →  normalizer.normalize  →  cortex_client.submit_all
                      (all inside the XSIAM long-running container)
```

### Build the import file

```bash
pip install -e ".[dev]"            # first time only (provides PyYAML)
python3 scripts/build_xsiam_integration.py
# → dist/integration-ByobAzureDefender.yml
```

The output is a single unified integration YML (metadata + code). Rebuild it whenever `byob_core` or `xsiam/ByobAzureDefender/` changes.

| Source | Purpose |
|---|---|
| `xsiam/ByobAzureDefender/ByobAzureDefender.py` | Integration code: Azure REST client, long-running loop, commands |
| `xsiam/ByobAzureDefender/ByobAzureDefender.yml` | Parameters, commands, docker image, `longRunning: true` |
| `xsiam/ByobAzureDefender/ByobAzureDefender_description.md` | Help text shown in the instance settings |
| `xsiam/ByobAzureDefender/tenacity_shim.py` | Stand-in for `tenacity` (not in the stock image) |
| `scripts/build_xsiam_integration.py` | Embeds `byob_core` + shim and writes the unified YML |

The stock `demisto/python3` image has `requests` but no Azure SDK, `tenacity` or `byob_core`. The build therefore embeds each needed `byob_core` module as its own module object, registered in `sys.modules` at startup, so none of their globals land in CommonServerPython's namespace. The integration calls Azure over REST instead of through the SDK. You don't need a custom Docker image.

### Azure prerequisites

The integration signs in to Azure in one of two ways. Both need the **Security Reader** role on each subscription to scan, or on a management group. This is the same role the Azure Function's managed identity gets in `terraform/azure/keyvault.tf`. Granting a role needs **Owner** or **User Access Administrator** rights at that scope.

**Managed Identity (default, no app registration).** Use this when the integration runs on an XSIAM engine hosted on an Azure VM.

1. Azure portal → the engine VM → **Security → Identity** → **System assigned** → **On** → Save. Or attach a user-assigned identity under **User assigned**.
2. Grant that identity **Security Reader**:

   ```bash
   # system-assigned: the VM's principal ID
   PRINCIPAL_ID=$(az vm show -g <engine-rg> -n <engine-vm> --query identity.principalId -o tsv)
   az role assignment create --assignee-object-id "$PRINCIPAL_ID" --assignee-principal-type ServicePrincipal \
     --role "Security Reader" --scope /subscriptions/<subscription-id>
   # or: --scope /providers/Microsoft.Management/managementGroups/<mg-id>
   ```

3. In the instance settings, set **Run on** to that engine. The token comes from the VM's Instance Metadata Service at `169.254.169.254`, which only exists inside an Azure VM. Managed Identity therefore can't work in the XSIAM cloud tenant without an engine. Requests to `169.254.169.254` always skip the proxy, even with **Use system proxy settings** enabled.

**Client Secret.** Use this when you have an Entra ID app registration: create a client secret and give the app **Security Reader**.

### Import and configure in XSIAM

1. **Settings → Configurations → Data Collection → Automation & Feed Integrations → Upload** (upload icon) → choose `dist/integration-ByobAzureDefender.yml`.
2. Search for **BYOS Azure Defender (Long Running)** → **Add instance**:

| Parameter | Value |
|---|---|
| Run on | **The Azure-hosted engine** (required for Managed Identity) |
| Azure authentication method | `Managed Identity` (default) or `Client Secret` |
| Managed identity client ID | Managed Identity only: blank for system-assigned, otherwise the user-assigned identity's client ID |
| Azure Tenant ID | Client Secret only: directory (tenant) ID |
| Azure Client ID / Secret | Client Secret only: app registration client ID and secret |
| Azure Management Group ID | *or* leave blank and use Subscription IDs |
| Azure Subscription IDs or names | Comma-separated GUIDs or display names |
| Cortex API URL | e.g. `api-tenant.xdr.us.paloaltonetworks.com` |
| Cortex API Key ID / API Key | Standard key with **Vulnerability Management** permission |
| Sync interval (hours) | Default `6` (minimum `0.25`) |
| Include assets with no findings in the last 30 days | Same as `--clamp-old` |
| Detailed logging | Off by default. Logs every Azure and Cortex request, Cortex's response bodies and the start of each batch (API key redacted) |
| Long running instance | **Leave enabled** |

3. Click **Test**. It requests an Azure token, runs a one-row Resource Graph query, and makes a no-op Cortex call to confirm the API key is accepted. Nothing is pushed. If it can't reach `169.254.169.254`, the instance isn't running on an Azure-hosted engine. A 403 means the identity doesn't have **Security Reader** yet. New role assignments can take a few minutes to take effect.
4. **Save & exit**. The container starts and runs its first sync straight away.

### Operation

| Command | What it does |
|---|---|
| `!byob-azure-sync dry_run=true` | Collects and normalizes, shows counts, pushes nothing |
| `!byob-azure-sync` | Runs a full sync now |
| `!byob-azure-status` | Last result, last error, minutes until the next sync |

- The schedule is anchored on the **last successful sync**, which is saved in the instance's integration context. Restarting the container doesn't trigger an immediate re-push.
- A failed sync is retried after 15 minutes. Each result appears in the instance's health status (red when it fails).
- `byob_core` log lines are forwarded to the server log with the prefix `ByobAzureDefender`.
- The Azure Function's real-time Event Grid trigger has no equivalent here; findings arrive on the sync interval.

### Testing

```bash
pytest tests/test_xsiam_integration.py tests/test_xsiam_build.py
```

`scripts/xsiam_container_smoke_check.py` runs the built YML against the **real** CommonServerPython inside the `demisto/python3` image (or a clean Python 3.12 venv). See the docstring for the exact commands.
