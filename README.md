# 🟧 AWS **Macie** Terraform Module

> **Turns on Amazon Macie sensitive-data discovery for an account+Region in one call — the Macie account enablement (the keystone) plus regex PII/PHI custom data identifiers, findings-suppression filters, one-time / scheduled S3 classification jobs, and an optional CMK-encrypted results-export configuration, all correctly ordered and secure-by-default.** Built for the AWS provider **v6.x**.

[![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.12-7B42BC)](https://www.terraform.io)
[![aws](https://img.shields.io/badge/aws-6.x-FF9900)](https://registry.terraform.io/providers/hashicorp/aws/latest)
[![module](https://img.shields.io/badge/module-v1.0.0-1F6FEB)](#)
[![type](https://img.shields.io/badge/type-composite-8957E5)](#)
[![resources](https://img.shields.io/badge/resources-5-2E7D32)](#)

---

## 🧩 Overview

- 🔎 **Sensitive-data discovery, fully wired.** Creates `aws_macie2_account` (the keystone) plus everything that is meaningless without it: custom data identifiers, findings filters, classification jobs, and the classification-results export configuration.
- 🟢 **On by default.** The secure baseline enables Macie (`status = "ENABLED"`) and selects the **fastest** finding-publishing cadence (`FIFTEEN_MINUTES`) so PII/privacy-regulation exposure surfaces in Security Hub / EventBridge in minutes, not hours.
- 🧬 **Custom PII/PHI detectors.** `custom_data_identifiers` are regex-based detectors for organization-specific formats (member/loan account numbers) that Macie's managed identifiers don't cover — referenced by classification jobs via `custom_data_identifier_ids`.
- 🗂️ **Discovery jobs against your S3 estate.** `classification_jobs` scan caller-owned buckets — `ONE_TIME` or `SCHEDULED`, by explicit bucket list **or** property/tag-based `bucket_criteria`, with object-level `scoping`.
- 🔐 **CMK-encrypted long-term results — the one real KMS lever.** The **only** place a customer-managed key genuinely applies in the Macie family is `aws_macie2_classification_export_configuration`, whose `kms_key_arn` is **Required** by the provider. Omit it (90-day AWS-managed-key retention) or supply a CMK from `terraform-aws-kms` — there is no AWS-managed-key export path.
- 🔁 **Correct ordering, automatically.** Macie children take no account id, so every child carries `depends_on = [aws_macie2_account.this]` — the graph encodes `account → identifiers / filters / jobs / export` and tears down in reverse.
- 🏷️ **Tags where they're accepted.** `var.tags` flows to the **taggable** resources (jobs, filters, custom data identifiers) and merges with provider `default_tags`; **`aws_macie2_account` and the export configuration are not taggable**.

> 💡 **Why it matters:** Macie is the account's automated sensitive-data radar — it inventories S3 and classifies objects for PII, PHI, credentials, and financial data. For an FI under regulatory oversight handling PII (privacy-regulation), knowing *which buckets hold member financial data* is the precondition for every downstream control: encryption, access scoping, retention, and breach response. One consistent module keeps that discovery posture — enabled, fast-publishing, custom-detector-aware, and (optionally) exporting results to a CMK-encrypted bucket — identical across every account and Region.

---

## ❤️ Support this project

If these Terraform modules have been helpful to you or your organization, I'd appreciate your support in any of the following ways:

- ⭐ **Star this repository** to help others discover this Terraform module.
- 🤝 **Connect with me on LinkedIn:** [linkedin.com/in/microsoftexpert](https://www.linkedin.com/in/microsoftexpert)
- ☕ **Buy me a coffee:** [buymeacoffee.com/microsoftexpert](https://buymeacoffee.com/microsoftexpert)

Whether it's a star, a professional connection, or a coffee, every gesture helps keep these modules actively maintained and continually improving. Thank you for being part of the community!

---

## 🗺️ Where this fits in the family

`terraform-aws-macie` is a **security consumer** — it wires foundation resources (the S3 buckets to scan, an export bucket, a CMK for that export) into the account's data-discovery plane and feeds findings downstream to aggregation and response.

```mermaid
flowchart LR
 s3["terraform-aws-s3-bucket<br/>scan targets + results-export bucket"]
 kms["terraform-aws-kms<br/>export CMK"]
 macie["terraform-aws-macie"]
 hub["terraform-aws-security-hub<br/>findings aggregation"]
 eb["terraform-aws-eventbridge<br/>finding-driven response"]
 gd["terraform-aws-guardduty<br/>threat-detection peer"]

 s3 -->|"bucket names / export bucket_name"| macie
 kms -->|"export kms_key_arn"| macie
 macie -.->|"policy + sensitive-data findings"| hub
 macie -.->|"finding events"| eb
 gd -.->|"security peer"| macie

 style macie fill:#FF9900,color:#fff,stroke:#cc7a00,stroke-width:2px
```

---

## 🧬 What this module builds

```mermaid
flowchart TD
 subgraph mod["terraform-aws-macie"]
 acct["aws_macie2_account.this<br/>(keystone)<br/>status + finding_publishing_frequency"]
 cdi["aws_macie2_custom_data_identifier.this<br/>for_each custom_data_identifiers"]
 filt["aws_macie2_findings_filter.this<br/>for_each findings_filters"]
 job["aws_macie2_classification_job.this<br/>for_each classification_jobs"]
 exp["aws_macie2_classification_export_configuration.this<br/>optional, guarded for_each"]
 end

 acct -.->|depends_on| cdi
 acct -.->|depends_on| filt
 acct -.->|depends_on| job
 acct -.->|depends_on| exp
 cdi -->|custom_data_identifier_ids| job

 style acct fill:#FF9900,color:#fff,stroke:#cc7a00,stroke-width:2px
 style exp stroke-dasharray: 5 5
```

| Resource | Count | Created when |
|---|---|---|
| `aws_macie2_account.this` | 1 | always (keystone; **singleton per account+Region**) |
| `aws_macie2_custom_data_identifier.this` | 0..N | one per `custom_data_identifiers` entry |
| `aws_macie2_findings_filter.this` | 0..N | one per `findings_filters` entry |
| `aws_macie2_classification_job.this` | 0..N | one per `classification_jobs` entry |
| `aws_macie2_classification_export_configuration.this` | 0 or 1 | `classification_export_configuration != null` (**singleton per Region**) |

---

## ✅ Provider / Versions

| Requirement | Version |
|---|---|
| Terraform | `>= 1.12.0` |
| `hashicorp/aws` | `>= 6.0, < 7.0` |

The module declares only a `required_providers` block (`providers.tf`) and inherits the configured provider. There is **no `provider {}` block** and **no credential variable** — credentials resolve through the standard AWS chain at the root/pipeline level (env vars → SSO/shared credentials → `assume_role` → instance profile / IRSA → OIDC web identity). Macie is **regional**: the account enablement and all children are created in the inherited provider's Region. To turn Macie on in multiple Regions, instantiate this module once per Region with provider aliases.

---

## 🔑 Required IAM Permissions

Least-privilege actions the **Terraform execution identity** needs to manage this module.

| Action | Required for | Notes |
|---|---|---|
| `macie2:EnableMacie`, `macie2:DisableMacie`, `macie2:GetMacieSession`, `macie2:UpdateMacieSession` | Account lifecycle (enable / pause / update publishing frequency) | The keystone `aws_macie2_account` |
| `macie2:CreateClassificationJob`, `macie2:DescribeClassificationJob`, `macie2:UpdateClassificationJob`, `macie2:ListClassificationJobs` | Classification jobs | Cancel/pause is an **update**, not a delete — jobs cannot be deleted via the API |
| `macie2:CreateFindingsFilter`, `macie2:GetFindingsFilter`, `macie2:UpdateFindingsFilter`, `macie2:DeleteFindingsFilter` | Findings filters | Only when `findings_filters` is set |
| `macie2:CreateCustomDataIdentifier`, `macie2:GetCustomDataIdentifier`, `macie2:DeleteCustomDataIdentifier`, `macie2:ListCustomDataIdentifiers` | Custom data identifiers | Delete is a soft-delete on the AWS side |
| `macie2:PutClassificationExportConfiguration`, `macie2:GetClassificationExportConfiguration` | Results-export configuration | Only when `classification_export_configuration` is set |
| `macie2:TagResource`, `macie2:UntagResource`, `macie2:ListTagsForResource` | Tagging | Jobs, filters, custom data identifiers only (**account + export config untaggable**) |
| `iam:CreateServiceLinkedRole` | SLR auto-creation for `macie.amazonaws.com` | First `EnableMacie` in the account+Region — AWS creates `AWSServiceRoleForAmazonMacie` transparently |

> 🔒 **The CMK grants are not on the Terraform identity.** When `classification_export_configuration` is used, `kms:GenerateDataKey` / `kms:Decrypt` / `kms:DescribeKey` must be granted to the **Macie service-linked role** in the **CMK key policy** (`terraform-aws-kms`) — **not** to the Terraform runner. Macie validates this at create time.

> ℹ️ **No `iam:PassRole`.** Macie uses a service-linked role it manages itself; this module passes no IAM role.

---

## 📋 AWS Prerequisites

- **Service-linked role.** Enabling Macie auto-creates **`AWSServiceRoleForAmazonMacie`** (via `iam:CreateServiceLinkedRole` for `macie.amazonaws.com`) if it does not already exist. **Disabling Macie does NOT delete this role** — remove it separately (`iam:DeleteServiceLinkedRole`) only after Macie is fully disabled, if a full teardown is required.
- **One Macie account per account+Region (singleton).** `aws_macie2_account` is a singleton. A second instance against the same account+Region will conflict with (or silently adopt) the same underlying Macie session. Do not instantiate this module twice against the same account+Region — use provider aliases (one instance per Region).
- **Classification jobs cannot be deleted via the API.** Terraform can cancel/pause a running job (`job_status = "CANCELLED"`) but the Macie API has no `DeleteClassificationJob` — `terraform destroy` cancels the job and removes it from state; the job record persists on the AWS side until AWS's own retention.
- **Export configuration is a per-Region singleton.** Only one `aws_macie2_classification_export_configuration` may exist per account+Region — modeled here as an optional single object, never a `for_each`. Its **import id is the Region string** (`terraform import... us-east-1`).
- **Results retention without export.** Without an export configuration, Macie retains sensitive-data discovery **results** for only **90 days** under an AWS-managed key you cannot configure (findings themselves follow Macie's own retention). Supply `classification_export_configuration` for durable, CMK-encrypted retention.
- **Scan / export S3 buckets are out of scope.** The buckets Macie scans and the results-export destination bucket are created, encrypted, public-access-blocked, and policy-managed by **`terraform-aws-s3-bucket`** — referenced here by name only.
- **Service quotas.** Job concurrency and S3 object-processing rate are subject to Macie service quotas — check the Service Quotas console before sizing large one-time jobs against big buckets.
- **Region availability.** Macie is not available in every AWS Region — verify target-Region support before deploying.

---

## 📁 Module Structure

```
terraform-aws-macie/
├── providers.tf # required_providers (aws >= 6.0, < 7.0); no provider block
├── variables.tf # status → frequency → custom_data_identifiers → findings_filters → classification_jobs → export config → tags → timeouts
├── main.tf # account (this) → custom data identifiers / filters / jobs / export (all depends_on account)
├── outputs.tf # id + service_role_arn + status + child id/arn maps + tags_all
├── README.md # this file
└── SCOPE.md # in/out-of-scope, IAM permissions, prerequisites, gotchas
```

---

## ⚙️ Quick Start

Smallest secure call — Macie on, fastest publishing, nothing scanned yet:

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # Secure defaults already on: status = "ENABLED",
  # finding_publishing_frequency = "FIFTEEN_MINUTES". Add classification_jobs
  # to actually scan buckets.

  tags = {
    Environment = "prod"
    CostCenter  = "1234"
  }
}
```

---

## 🔌 Cross-Module Contract

### Consumes

| Input | Type | Source module |
|---|---|---|
| `classification_jobs[*].s3_job_definition.bucket_definitions[*].buckets` | `list(string)` (bucket names) | `terraform-aws-s3-bucket` (`name`/`id`) |
| `classification_export_configuration.bucket_name` | `string` (bucket name) | `terraform-aws-s3-bucket` (`name`/`id`) |
| `classification_export_configuration.kms_key_arn` | `string` (KMS key ARN) | `terraform-aws-kms` (`arn`) |
| `classification_jobs[*].custom_data_identifier_ids` | `list(string)` | this module's `custom_data_identifier_ids` output |

### Emits

| Output | Description | Consumed by |
|---|---|---|
| `id` | Macie account enablement id | reference / audit |
| `service_role_arn` | ARN of the `AWSServiceRoleForAmazonMacie` SLR | `terraform-aws-kms` (export CMK key-policy principal) |
| `status` | Current account status (`ENABLED`/`PAUSED`) | audit/compliance reporting |
| `finding_publishing_frequency` | Configured publishing cadence | audit |
| `custom_data_identifier_ids` / `custom_data_identifier_arns` | Maps of name → id / ARN | job `custom_data_identifier_ids`; IAM policy scoping |
| `findings_filter_ids` / `findings_filter_arns` | Maps of name → id / ARN | IAM policy scoping `macie2:UpdateFindingsFilter` |
| `classification_job_ids` / `classification_job_arns` | Maps of name → job id / job ARN | audit / Security Hub correlation |
| `classification_export_configuration_id` | Export config id (Region string), or `null` | audit / troubleshooting |
| `tags_all` | Merged tags per taggable child (jobs / filters / identifiers) | governance/audit |

---

## 📚 Example Library

<details>
<summary><strong>1 · Minimal secure baseline (Macie on, fast publishing)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # status = "ENABLED", finding_publishing_frequency = "FIFTEEN_MINUTES" — all defaults.
}
```
</details>

<details>
<summary><strong>2 · Tags (merge with provider <code>default_tags</code>)</strong></summary>

```hcl
# Caller's provider block owns default_tags; the module never sets it.
provider "aws" {
  default_tags { tags = { Owner = "security", ManagedBy = "terraform" } }
}

module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # Tags flow ONLY to taggable children (jobs/filters/custom data identifiers).
  # aws_macie2_account and the export configuration are NOT taggable.
  tags = {
    Environment = "prod" # resource tag — wins over default_tags on key conflict
    DataClass   = "npi"
  }

  classification_jobs = {
    npi-sweep = {
      job_type          = "ONE_TIME"
      s3_job_definition = { bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-loans"] }] }
      tags              = { Reviewed = "2026-07" } # per-job tag wins over module tags
    }
  }
}
# module.macie.tags_all.classification_jobs["npi-sweep"]
# == { Owner, ManagedBy, Environment, DataClass, Reviewed }
```
</details>

<details>
<summary><strong>3 · Tune publishing cadence (event-volume tradeoff)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # Opt-out of the fastest default (documented exception) to reduce event volume.
  finding_publishing_frequency = "SIX_HOURS" # default FIFTEEN_MINUTES
}
```
</details>

<details>
<summary><strong>4 · Custom data identifier — organization-specific PII/PHI regex</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  custom_data_identifiers = {
    casey-loan-number = {
      regex                  = "-[0-9]{9}"         # REQUIRED by the Macie API
      keywords               = ["loan", "account"] # must appear near a match
      ignore_words           = ["sample", "test"]  # matches near these are ignored
      maximum_match_distance = 50                  # chars between keyword and match (1-300)
      description            = "financial-services loan account number format"
    }
  }
}
# Wire module.macie.custom_data_identifier_ids["casey-loan-number"] into a job below.
```
</details>

<details>
<summary><strong>5 · One-time classification job over explicit buckets</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  classification_jobs = {
    initial-npi-inventory = {
      job_type            = "ONE_TIME"
      description         = "Baseline sensitive-data inventory of the PII estate"
      initial_run         = true
      sampling_percentage = 100
      s3_job_definition = {
        bucket_definitions = [
          { account_id = "123456789012", buckets = ["casey-loans", "casey-member-docs"] }
        ]
      }
    }
  }
}
```
</details>

<details>
<summary><strong>6 · Scheduled daily job with a custom data identifier</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  custom_data_identifiers = {
    casey-loan-number = { regex = "-[0-9]{9}" }
  }

  classification_jobs = {
    daily-npi-sweep = {
      job_type                   = "SCHEDULED"
      schedule_frequency         = { daily_schedule = true } # or weekly_schedule = "MONDAY" | monthly_schedule = 1
      custom_data_identifier_ids = [module.macie.custom_data_identifier_ids["casey-loan-number"]]
      s3_job_definition = {
        bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-loans"] }]
      }
    }
  }
}
# SCHEDULED jobs MUST set schedule_frequency; ONE_TIME jobs must NOT (variable-validated).
```
</details>

<details>
<summary><strong>7 · Property/tag-based bucket selection (<code>bucket_criteria</code>)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  classification_jobs = {
    tagged-npi-buckets = {
      job_type           = "SCHEDULED"
      schedule_frequency = { weekly_schedule = "MONDAY" }
      s3_job_definition = {
        # Selects buckets by criteria instead of an explicit list.
        # bucket_criteria CONFLICTS with bucket_definitions — set exactly one.
        bucket_criteria = {
          includes = {
            and = [
              { tag_criterion = { comparator = "EQ", tag_values = [{ key = "DataClass", value = "npi" }] } }
            ]
          }
        }
      }
    }
  }
}
```
</details>

<details>
<summary><strong>8 · Object-level <code>scoping</code> (include/exclude within buckets)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  classification_jobs = {
    scoped-sweep = {
      job_type = "ONE_TIME"
      s3_job_definition = {
        bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-loans"] }]
        scoping = {
          includes = {
            and = [
              { simple_scope_term = { comparator = "STARTS_WITH", key = "OBJECT_KEY", values = ["statements/"] } }
            ]
          }
          excludes = {
            and = [
              { simple_scope_term = { comparator = "EQ", key = "OBJECT_EXTENSION", values = ["log"] } }
            ]
          }
        }
      }
    }
  }
}
```
</details>

<details>
<summary><strong>9 · Findings filter — auto-archive vetted, known-benign findings</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  findings_filters = {
    archive-low-severity-sandbox = {
      action      = "ARCHIVE" # ARCHIVE auto-archives matches | NOOP just saves the view
      description = "Suppress low-severity findings from the sandbox bucket"
      position    = 1
      finding_criteria = {
        "severity.description"            = { eq = ["Low"] }
        "resourcesAffected.s3Bucket.name" = { eq = ["casey-sandbox"] }
      }
      tags = { Reviewed = "2026-07" }
    }
  }
}
# Never use ARCHIVE to mask genuine PII exposure — only reviewed, known-benign noise.
```
</details>

<details>
<summary><strong>10 · CMK-encrypted results export (the one real KMS lever)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  classification_export_configuration = {
    bucket_name = module.results_bucket.id # from terraform-aws-s3-bucket
    kms_key_arn = module.results_kms.arn   # from terraform-aws-kms (REQUIRED)
    key_prefix  = "macie/results/"
  }
}
# kms_key_arn is REQUIRED — there is NO AWS-managed-key export path. The CMK key
# policy must grant the Macie SLR kms:GenerateDataKey/kms:Decrypt, and the bucket
# policy must allow Macie to write — both owned by the kms/s3 modules, not here.
```
</details>

<details>
<summary><strong>11 · Pause monitoring without destroying resources</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # Secure-by-default opt-out: suspends NEW analysis but keeps jobs, filters,
  # identifiers, and historical findings. NOT the same as destroying the account
  # association (which permanently deletes all Macie-managed resources).
  status = "PAUSED"
}
```
</details>

<details>
<summary><strong>12 · Job / filter operation timeouts</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  classification_jobs = {
    big-sweep = {
      job_type          = "ONE_TIME"
      s3_job_definition = { bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-archive"] }] }
    }
  }

  # Jobs honor create + update; filters and custom data identifiers honor create only.
  timeouts = { create = "15m", update = "15m" }
}
```
</details>

<details>
<summary><strong>13 · Multi-Region coverage with provider aliases</strong></summary>

```hcl
# Macie is regional and singular — one enablement per Region. Instantiate per Region.
provider "aws" { region = "us-east-1" }
provider "aws" {
  alias  = "west"
  region = "us-west-2"
}

module "macie_use1" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"
}

module "macie_usw2" {
  source    = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"
  providers = { aws = aws.west }
}
```
</details>

<details>
<summary><strong>14 · End-to-end composition — CMK + results bucket + Macie + scheduled job + export</strong></summary>

```hcl
# Customer-managed CMK for the results-export destination
module "results_kms" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-kms?ref=v1.0.0"
  name   = "casey/macie-results"
  # key policy grants the Macie SLR kms:GenerateDataKey/kms:Decrypt:
  key_service_principals = ["macie.amazonaws.com"]
}

# Secure results-export bucket (SSE-KMS, public access blocked)
module "results_bucket" {
  source      = "git::https://github.com/microsoftexpert/terraform-aws-s3-bucket?ref=v1.0.0"
  bucket      = "casey-aws-macie-results"
  kms_key_arn = module.results_kms.arn
  #... attach the Macie bucket policy allowing macie.amazonaws.com to write
}

# This module — enablement + custom detector + scheduled job + CMK-encrypted export
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  custom_data_identifiers = {
    casey-loan-number = { regex = "-[0-9]{9}", keywords = ["loan"] }
  }

  classification_jobs = {
    weekly-npi-sweep = {
      job_type                   = "SCHEDULED"
      schedule_frequency         = { weekly_schedule = "MONDAY" }
      custom_data_identifier_ids = [module.macie.custom_data_identifier_ids["casey-loan-number"]]
      s3_job_definition = {
        bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-loans", "casey-member-docs"] }]
      }
    }
  }

  classification_export_configuration = {
    bucket_name = module.results_bucket.id
    kms_key_arn = module.results_kms.arn
    key_prefix  = "macie/results/"
  }

  tags = { Environment = "prod", DataClass = "npi" }

  # Bucket/key policies must exist first — depend on them at the root if needed:
  # depends_on = [module.results_bucket, module.results_kms]
}
```
</details>

<details>
<summary><strong>15 · Least-privilege / secure variant (no export, scoped tags, paused after baseline)</strong></summary>

```hcl
module "macie" {
  source = "git::https://github.com/microsoftexpert/terraform-aws-macie?ref=v1.0.0"

  # Enabled and fastest publishing for maximum PII-exposure visibility.
  status                       = "ENABLED"
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  # A single tightly-scoped one-time baseline; no long-term export (accept the
  # 90-day AWS-managed-key retention rather than standing up an export bucket).
  classification_jobs = {
    baseline = {
      job_type            = "ONE_TIME"
      sampling_percentage = 100
      s3_job_definition   = { bucket_definitions = [{ account_id = "123456789012", buckets = ["casey-npi-only"] }] }
      tags                = { Scope = "npi-only" }
    }
  }

  tags = { DataClass = "npi", Owner = "security" }
  # classification_export_configuration omitted → no CMK export, 90-day results retention.
}
```
</details>

---

## 📥 Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `status` | `string` | `"ENABLED"` | Macie account status (secure baseline). `"PAUSED"` suspends new analysis, retains resources. |
| `finding_publishing_frequency` | `string` | `"FIFTEEN_MINUTES"` | Publishing cadence: `FIFTEEN_MINUTES` / `ONE_HOUR` / `SIX_HOURS`. |
| `custom_data_identifiers` | `map(object({...}))` | `{}` | Regex PII/PHI detectors keyed by name; `regex` (required), `keywords`, `ignore_words`, `maximum_match_distance`, per-item `tags`. |
| `findings_filters` | `map(object({...}))` | `{}` | Findings filters keyed by name; `action` (`ARCHIVE`/`NOOP`), `position`, `finding_criteria`, per-item `tags`. |
| `classification_jobs` | `map(object({...}))` | `{}` | Discovery jobs keyed by name; `job_type`, `s3_job_definition` (required), `schedule_frequency`, `custom_data_identifier_ids`, per-item `tags`. |
| `classification_export_configuration` | `object({...})` | `null` | Optional CMK-encrypted results export; `bucket_name` + `kms_key_arn` (both required). Per-Region singleton. |
| `tags` | `map(string)` | `{}` | Tags for taggable resources (jobs/filters/identifiers); merge with `default_tags` (resource tags win). |
| `timeouts` | `object({...})` | `{}` | `create` (+ `update` for jobs) timeouts where the resource exposes them. |

See `variables.tf` for full heredoc schemas and validation rules.

---

## 🧾 Outputs

| Name | Description |
|---|---|
| `id` | Macie account enablement id. |
| `service_role_arn` | ARN of the `AWSServiceRoleForAmazonMacie` service-linked role. |
| `status` | Current account status (`ENABLED`/`PAUSED`). |
| `finding_publishing_frequency` | Configured publishing cadence. |
| `custom_data_identifier_ids` / `custom_data_identifier_arns` | Maps of identifier name → id / ARN. |
| `findings_filter_ids` / `findings_filter_arns` | Maps of filter name → id / ARN. |
| `classification_job_ids` / `classification_job_arns` | Maps of job name → job id / job ARN. |
| `classification_export_configuration_id` | Export config id (Region string), or `null` when unconfigured. |
| `tags_all` | Merged `tags_all` per taggable child collection (`classification_jobs` / `findings_filters` / `custom_data_identifiers`). |

---

## 🧠 Architecture Notes

- **No account ARN.** `aws_macie2_account` exposes **no `arn`** — only `id`, `service_role`, `status`, `created_at`, `updated_at`. Macie account enablement has no ARN of its own, so the module's primary cross-resource reference is `service_role_arn` (the SLR ARN, for CMK key policies), plus child-level `arn` maps where the schema provides them.
- **Child ARN/id formats.** `findings_filter_arns` and `custom_data_identifier_arns` are `arn:<partition>:macie2:<region>:<account>:...`. Provider v6.53.0 **does** expose `job_arn` and `job_id` on `aws_macie2_classification_job` (`arn:<partition>:macie2:<region>:<account>:classification-job/<job-id>`) — surfaced as `classification_job_arns`, correcting the SCOPE.md prediction that jobs had "no ARN".
- **Force-new fields.** A custom data identifier's `name` (map key) and `regex`, and a findings filter's `name` (map key), are FORCE-NEW — renaming a map key destroys and recreates that resource. Most `classification_job` `s3_job_definition` / `job_type` fields are effectively FORCE-NEW; a job cannot be reshaped in place. The account's `status` and `finding_publishing_frequency` are **mutable**.
- **`tags` ↔ `tags_all` ↔ `default_tags`.** `var.tags` flows only to the **taggable** resources — jobs, filters, custom data identifiers. **`aws_macie2_account` and `aws_macie2_classification_export_configuration` accept no tags.** `tags_all` (surfaced per taggable child) is the provider-computed merge of resource tags over provider `default_tags`, with **resource tags winning** on key conflict. Child collections additionally merge per-item tags over `var.tags` (per-item wins). `default_tags` is the caller's provider-block concern — **never** set here.
- **Ordering & eventual consistency.** Macie children take no account/detector id, so every child carries an explicit `depends_on = [aws_macie2_account.this]` (mirroring `terraform-aws-security-hub`). The graph guarantees Macie is enabled before any child and destroys children first. IAM/policy and SLR propagation can cause a transient create failure that succeeds on retry.
- **Destroy ordering & blast radius.** Destroy reverses creation. **Destroying the account association (not pausing) permanently deletes all Macie-managed resources** — jobs, custom data identifiers, and findings. Prefer `status = "PAUSED"` to suspend. `terraform destroy` on a classification job cancels it (there is no delete API) and drops it from state.
- **us-east-1 globals.** N/A — Macie is a **regional** service with no global-resource coupling. There is **no `region` variable**; everything lives in the inherited provider's Region. For multi-Region coverage, use one module instance per Region via provider aliases (example 13).

---

## 🧱 Design Principles

Secure-by-default posture and every opt-out, explicitly:

| Posture | Default | Opt-out / Notes |
|---|---|---|
| Macie account | enabled (`status = "ENABLED"`) | `status = "PAUSED"` — suspends new analysis, retains resources (safe); destroying deletes everything (high blast radius) |
| Finding publishing frequency | `FIFTEEN_MINUTES` (fastest) | `ONE_HOUR` / `SIX_HOURS` to reduce event volume |
| Long-term results export | **not created** unless `classification_export_configuration` is supplied | omit → Macie keeps results 90 days under an AWS-managed key |
| Results-export encryption (when configured) | **customer-managed CMK required** by the provider schema | N/A — there is no AWS-managed-key export path; the provider enforces CMK-only |
| Suppression filters | none — no findings hidden | add `findings_filters` (ARCHIVE) only for vetted, known-benign noise |
| Custom detectors | none — managed identifiers only | add `custom_data_identifiers` for org-specific PII/PHI formats |

> The module bakes in *discovery posture* (Macie on, fastest publishing, CMK-only export when used) and deliberately leaves *what to suppress* (`findings_filters`) and *what to detect beyond the managed set* (`custom_data_identifiers`) to the caller — both are reviewed security decisions, never convenience defaults.

Other principles:
- **One composite, one keystone.** The account owns only the resources meaningless without Macie enabled (identifiers, filters, jobs, export). The **scan buckets**, the **export bucket**, and the **CMK** are deliberately out of scope (referenced by name/ARN) — shared governance resources owned by `terraform-aws-s3-bucket` and `terraform-aws-kms` — keeping blast radius to the Macie service plane.
- **Organization-wide Macie administration is excluded.** Delegated-admin, member accounts, and org configuration are a distinct, singleton-per-org lifecycle left for a future `terraform-aws-macie-organization` module.
- **`for_each`, never `count`,** for every collection — keyed by stable caller strings so reorders don't churn the plan.
- **Honest outputs.** No fabricated account ARN; `arn` is emitted only where the schema provides one, and `tags_all` reflects only taggable children.

---

## 🚀 Runbook

```powershell
# Validate without backend or credentials
terraform init -backend=false
terraform validate
terraform fmt -check
```

> `plan` / `apply` require valid AWS credentials (profile / SSO / OIDC) resolved through the standard provider chain, a configured Region, and the IAM actions listed above. When using `classification_export_configuration`, the results bucket policy and the CMK key policy must already grant the Macie service-linked role before the export configuration can be created.

> ⚠️ Always pin the module source with `?ref=v1.0.0` — never a branch.

---

## 🧪 Testing

- `terraform init -backend=false && terraform validate` — schema + reference integrity.
- `terraform fmt -check` — canonical formatting.
- `terraform plan` against a sandbox account to confirm the account enablement and any identifiers/filters/jobs/export materialize in the correct order (children after the account).
- Assert `module.macie.id`, `service_role_arn`, `status`, and (if configured) `classification_job_arns` / `findings_filter_arns` / `classification_export_configuration_id` in your root-module test harness.
- After apply, confirm in the console / CLI (`aws macie2 get-macie-session`) that `status` is `ENABLED` and `findingPublishingFrequency` matches.

---

## 💬 Example Output

```text
module.macie.aws_macie2_account.this: Creation complete after 4s [id=abc123def456...]
module.macie.aws_macie2_custom_data_identifier.this["casey-loan-number"]: Creation complete after 2s
module.macie.aws_macie2_classification_job.this["weekly-npi-sweep"]: Creation complete after 3s
module.macie.aws_macie2_classification_export_configuration.this["this"]: Creation complete after 2s

Outputs:
id = "abc123def456abc123def456abc12345"
service_role_arn = "arn:aws:iam::123456789012:role/aws-service-role/macie.amazonaws.com/AWSServiceRoleForAmazonMacie"
status = "ENABLED"
classification_job_arns = {
 "weekly-npi-sweep" = "arn:aws:macie2:us-east-1:123456789012:classification-job/1a2b3c4d5e6f"
}
custom_data_identifier_ids = { "casey-loan-number" = "1a2b3c4d-5e6f-7890-abcd-ef1234567890" }
```

---

## 🔍 Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `ConflictException` / `Macie is already enabled` | An account enablement already exists in this account+Region (singleton) | Import the existing account, or manage Macie from a single module instance per Region |
| `AccessDeniedException` enabling Macie | Identity lacks `macie2:EnableMacie` or `iam:CreateServiceLinkedRole` | Grant the account actions and SLR creation for `macie.amazonaws.com` |
| Export config rejected / `kms_key_arn` required | `classification_export_configuration.kms_key_arn` missing or not a CMK ARN | Supply a customer-managed CMK ARN from `terraform-aws-kms` — there is no AWS-managed-key path |
| Export create fails with a KMS/S3 error | CMK key policy or bucket policy doesn't grant the Macie SLR | Grant the Macie SLR `kms:GenerateDataKey`/`kms:Decrypt` on the CMK and write access on the bucket (kms/s3 modules) |
| `SCHEDULED job requires schedule_frequency` (or the inverse) | `job_type`/`schedule_frequency` mismatch | SCHEDULED must set `schedule_frequency`; ONE_TIME must omit it (module-validated) |
| `bucket_definitions` and `bucket_criteria` conflict | Both set on one job's `s3_job_definition` | Set exactly one (module-validated) — explicit buckets **or** property/tag criteria |
| A classification job won't delete on destroy | The Macie API has no `DeleteClassificationJob` | Expected — Terraform cancels the job and drops it from state; the record persists on the AWS side |
| Renaming a filter / identifier recreates it every plan | `name` (the map key) and `regex` are FORCE-NEW | Keep map keys and regex stable; change `action`/`description` in place instead |
| Findings disappear after a destroy | Destroying the account association deletes all Macie-managed resources | Use `status = "PAUSED"` to suspend; export results first via the export configuration |
| Tag drift on every plan | A tag also set by provider `default_tags` with a different value | Let resource tags win, or remove the overlap from `default_tags`; note the account/export config are untaggable |

---

## 🔗 Related Docs

- [Amazon Macie User Guide](https://docs.aws.amazon.com/macie/latest/user/what-is-macie.html)
- [Storing and retaining sensitive data discovery results](https://docs.aws.amazon.com/macie/latest/user/discovery-results-retention.html)
- [Data protection in Amazon Macie](https://docs.aws.amazon.com/macie/latest/user/data-protection.html)
- [Building custom data identifiers](https://docs.aws.amazon.com/macie/latest/user/custom-data-identifiers.html)
- [Amazon Macie quotas](https://docs.aws.amazon.com/macie/latest/user/macie-quotas.html)
- Terraform: [`aws_macie2_account`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/macie2_account) · [`aws_macie2_custom_data_identifier`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/macie2_custom_data_identifier) · [`aws_macie2_findings_filter`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/macie2_findings_filter) · [`aws_macie2_classification_job`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/macie2_classification_job) · [`aws_macie2_classification_export_configuration`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/macie2_classification_export_configuration)
- Sibling modules: `terraform-aws-s3-bucket`, `terraform-aws-kms`, `terraform-aws-guardduty`, `terraform-aws-security-hub`, `terraform-aws-eventbridge`
- Module internals: `SCOPE.md`

---

> 🧡 *"Infrastructure as Code should be standardized, consistent, and secure."*
