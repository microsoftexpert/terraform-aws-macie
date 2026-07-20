# terraform-aws-macie — SCOPE

Composite module for **Amazon Macie** sensitive-data discovery: account-level
enablement, one-time/scheduled classification jobs against caller-owned S3
buckets, findings filters (suppression/triage automation), custom data
identifiers (regex PII/PHI patterns), and the classification-results export
configuration (the *only* point in this module where a customer-managed KMS
key genuinely applies). A single module call turns on Macie for the account
and wires up NPI/GLBA-relevant sensitive-data discovery against the caller's
S3 estate.

- **Module type:** Composite
- **Primary resource (keystone):** `aws_macie2_account.this`

## In-scope resources

The module manages **all** of the following (allow-list):

- `aws_macie2_account` — keystone; enables/pauses Macie for the account in the Region
- `aws_macie2_classification_job` — one-time or scheduled sensitive-data discovery jobs (`for_each` over `map(object(...))`)
- `aws_macie2_findings_filter` — saved filter/suppression criteria applied to findings (`for_each`)
- `aws_macie2_custom_data_identifier` — regex-based custom PII/PHI detectors (`for_each`)
- `aws_macie2_classification_export_configuration` — **added during verification, not in the original brief.** This is the single Terraform-native resource in the Macie family that accepts a `kms_key_arn` argument. It is a **per-Region singleton** (at most one per account per Region) that tells Macie where to durably export sensitive-data discovery *results* (as opposed to findings, which stay in Macie 90 days regardless). Modeled as optional (`count`-free — a single-item map keyed `"this"`) so callers who don't need long-term result retention can omit it.

> ℹ️ **Correction to the starting brief:** the brief listed only `aws_macie2_account`,
> `aws_macie2_classification_job`, `aws_macie2_findings_filter`, and
> `aws_macie2_custom_data_identifier`. Live-provider verification (`hashicorp/aws`
> v6.53.0) found a fifth resource, `aws_macie2_classification_export_configuration`,
> which is the *only* place a KMS key genuinely belongs in this module. It has been
> added in-scope rather than fabricating a `kms_key_arn` argument on a resource whose
> schema doesn't support one. See "Secure-by-default decisions" below for the full
> encryption-model finding.

## Out-of-scope resources (consumed by reference)

Referenced by `arn`, never created here:

- **S3 buckets** — the caller's scan targets (`aws_macie2_classification_job`
  `s3_job_definition.bucket_definitions[].buckets`) and the results-export
  destination bucket (`aws_macie2_classification_export_configuration.s3_destination.bucket_name`).
  Both come from `terraform-aws-s3-bucket` by bucket name/ARN. This module never
  creates, encrypts, or applies a public-access-block to those buckets — that
  posture is entirely the S3 module's responsibility.
- **KMS CMK** — for the classification-results export destination only, from
  `terraform-aws-kms` by `arn`. The key's policy must independently grant Macie
  (via its service-linked role) `kms:GenerateDataKey` / `kms:Decrypt` — this
  module does not manage KMS key policies.
- **AWS Organizations delegated-admin wiring** (`aws_macie2_organization_admin_account`,
  `aws_macie2_organization_configuration`, `aws_macie2_member`,
  `aws_macie2_invitation_accepter`) — multi-account Macie administration is a
  distinct concern (organization-wide, singleton-per-org) and is deliberately
  excluded from this per-account module. A future `terraform-aws-macie-organization`
  module (Phase 2+) would own that surface if Casey's needs centralized Macie
  administration across the organization's accounts.
- **AWS-managed key used for Macie's own internal storage** (findings, job
  metadata, custom data identifiers at rest) — this key is entirely AWS-owned;
  no Terraform argument exists to point it at a CMK, so there is nothing for
  this module to reference or configure.

## Consumes

| Input | Type | Source module |
|---|---|---|
| `scan_bucket_names` (per classification job, via `s3_job_definition`) | `list(string)` (bucket names) | `terraform-aws-s3-bucket` (`name`/`id`) |
| `export_destination_bucket_name` (classification export config) | `string` (bucket name) | `terraform-aws-s3-bucket` (`name`/`id`) |
| `export_kms_key_arn` (classification export config) | `string` (ARN) | `terraform-aws-kms` (`arn`) |

## Required IAM permissions

Least-privilege actions the Terraform identity needs:

| Action | Required for |
|---|---|
| `macie2:EnableMacie`, `macie2:DisableMacie`, `macie2:GetMacieSession`, `macie2:UpdateMacieSession` | `aws_macie2_account` lifecycle (enable/pause/update finding-publishing frequency) |
| `macie2:CreateClassificationJob`, `macie2:DescribeClassificationJob`, `macie2:UpdateClassificationJob`, `macie2:ListClassificationJobs` | `aws_macie2_classification_job` lifecycle (job cancel/pause is an update, not a delete — jobs cannot be deleted via the API) |
| `macie2:CreateFindingsFilter`, `macie2:GetFindingsFilter`, `macie2:UpdateFindingsFilter`, `macie2:DeleteFindingsFilter` | `aws_macie2_findings_filter` lifecycle |
| `macie2:CreateCustomDataIdentifier`, `macie2:GetCustomDataIdentifier`, `macie2:DeleteCustomDataIdentifier`, `macie2:ListCustomDataIdentifiers` | `aws_macie2_custom_data_identifier` lifecycle (delete is a soft-delete on the AWS side) |
| `macie2:PutClassificationExportConfiguration`, `macie2:GetClassificationExportConfiguration` | `aws_macie2_classification_export_configuration` lifecycle |
| `macie2:TagResource`, `macie2:UntagResource`, `macie2:ListTagsForResource` | Tagging classification jobs, findings filters, and custom data identifiers (the account resource itself is not taggable — see Provider gotchas) |
| `iam:CreateServiceLinkedRole` | One-time auto-creation of `AWSServiceRoleForAmazonMacie` on first `EnableMacie` call in the account/Region (the caller's principal needs this even though Terraform never calls it directly — AWS creates the role transparently during `EnableMacie`) |
| `kms:DescribeKey`, `kms:GenerateDataKey`, `kms:Decrypt` (on the target CMK's key policy, granted to the Macie service-linked role, not the Terraform identity) | Only when `aws_macie2_classification_export_configuration` is used with a customer-managed key — this permission is granted in the **KMS key policy**, not the Terraform-runner IAM policy |

## AWS Prerequisites

- **Per-Region enablement.** `aws_macie2_account` enables Macie only in the
  Region the provider is configured for. A multi-Region deployment requires
  one module call per Region (via provider aliases), each producing its own
  account resource, jobs, filters, and identifiers.
- **Service-linked role auto-created.** Enabling Macie (`EnableMacie` /
  `aws_macie2_account.this`) automatically creates
  **`AWSServiceRoleForAmazonMacie`** in the account if it does not already
  exist. Disabling Macie does **not** delete this role — it must be removed
  separately (`iam:DeleteServiceLinkedRole`) if full cleanup is required, and
  only after Macie is fully disabled.
- **One Macie account per account/Region.** `aws_macie2_account` is a
  singleton — a second `aws_macie2_account` resource against the same
  account/Region will conflict with (or silently adopt) the same underlying
  Macie session. Do not instantiate this module twice against the same
  account/Region pair.
- **Classification jobs cannot be deleted via the API.** Terraform can
  cancel/pause a `RUNNING` job (`job_status = "CANCELLED"`) but the AWS Macie
  API has no `DeleteClassificationJob` operation — `terraform destroy` marks
  the job cancelled and removes it from state; the job record itself persists
  on the AWS side until AWS's own retention/cleanup.
- **Classification export configuration is a per-Region singleton.** Only one
  `aws_macie2_classification_export_configuration` may exist per account per
  Region — model it as an optional single-item collection, never a `for_each`
  over multiple destinations.
- **Findings retention without export.** Without a classification-results
  export configuration, Macie retains sensitive-data discovery *results* for
  only 90 days (findings themselves are retained longer, per Macie's standard
  findings retention). Document this cost/retention tradeoff for callers who
  skip the export-configuration resource.
- **Service quotas.** Default quota of 1 concurrent running job per account
  per Region for `ONE_TIME` jobs is not a hard AWS-wide limit but job
  concurrency and S3 object processing rate are subject to Macie service
  quotas — see the Service Quotas console for current values before sizing
  large one-time jobs against big buckets.
- **Region availability.** Macie is not available in every AWS Region; verify
  target Region support before deploying.

## Emits

| Output | Description | Consumed by |
|---|---|---|
| `id` | Macie account id (from `aws_macie2_account.this`) | Reference / audit; rarely consumed downstream since Macie is account-singleton |
| `service_role_arn` | ARN of the auto-created `AWSServiceRoleForAmazonMacie` service-linked role | `terraform-aws-kms` (key-policy principal, when granting the service-linked role access to a CMK for classification export) |
| `status` | Current Macie account status (`ENABLED`/`PAUSED`) | Audit/compliance reporting |
| `finding_publishing_frequency` | Configured publishing cadence (`FIFTEEN_MINUTES`/`ONE_HOUR`/`SIX_HOURS`) | Audit |
| `classification_job_ids` / `classification_job_arns` | Map of classification job id / ARN by caller key | Audit / Security Hub correlation |
| `findings_filter_ids` / `findings_filter_arns` | Map of findings-filter id/ARN by caller key | IAM policies scoping `macie2:UpdateFindingsFilter` to specific filter ARNs |
| `custom_data_identifier_ids` / `custom_data_identifier_arns` | Map of custom-data-identifier id/ARN by caller key | Referenced by `custom_data_identifier_ids` on classification jobs; IAM policy scoping |
| `classification_export_configuration_id` | id of the export configuration (region-keyed), if created | Audit / troubleshooting |
| `tags_all` | Merged tags (incl. provider `default_tags`) surfaced per taggable child resource (classification jobs, findings filters, custom data identifiers) | Governance/audit |

> ℹ️ **No single `arn` output for the module as a whole.** Unlike most Casey's AWS
> composites, the keystone resource (`aws_macie2_account`) does not expose an
> `arn` attribute in the provider schema — Macie account enablement has no ARN
> of its own. The module instead emits `arn` at the child-resource level
> (`findings_filter_arns`, `custom_data_identifier_arns`, `classification_job_arns`)
> where the schema genuinely provides one, plus `service_role_arn` for the
> service-linked role.
>
> ⚠️ **Correction confirmed during authoring (provider v6.53.0):** contrary to
> the earlier prediction that `aws_macie2_classification_job` "has no `arn` — only
> `id`", the live schema **does** expose both `job_id` and `job_arn` (computed) on
> `aws_macie2_classification_job` (`arn:<partition>:macie2:<region>:<account>:classification-job/<job-id>`).
> The module therefore surfaces `classification_job_arns` as a real,
> schema-verified output — no manual ARN-string construction is needed.

## Provider gotchas

- **`aws_macie2_account` has no `arn` output.** Only `id`, `service_role`,
  `status`, `finding_publishing_frequency`, `created_at`, `updated_at`. Do not
  fabricate an ARN for it — there is none.
- **`aws_macie2_classification_job` DOES expose `job_arn` and `job_id`** (both
  computed) in provider v6.53.0, alongside `id`, `created_at`,
  `user_paused_details`, and `tags_all`. The module surfaces `classification_job_arns`
  from the verified `job_arn` attribute — no manual ARN-string construction is
  required (this corrects the original brief's assumption that the job had no ARN).
  Findings filters use `position` (not GuardDuty's `rank`), and their
  `finding_criteria` criterion fields are `eq`/`eq_exact_match`/`neq`/`gt`/`gte`/
  `lt`/`lte` (not GuardDuty's `equals`/`greater_than` set).
- **No `count`, `for_each`-only for child collections**, keyed by a stable
  caller-supplied string per the composite-module standard.
- **Classification jobs are effectively immutable in shape.** Many
  `s3_job_definition` / `scoping` fields are set at creation; changing bucket
  scope after creation may force a new job rather than updating in place —
  verify field-by-field force-new behavior against the live schema before
  assuming in-place updates for a given field.
- **`aws_macie2_classification_export_configuration` import id is the Region
  string**, not a generated id — e.g. `terraform import ... us-east-1`. It is
  also a singleton: a second resource block targeting the same
  account/Region will conflict.
- **`tags` / `tags_all` do not apply to every resource in this composite.**
  `aws_macie2_account` and `aws_macie2_classification_export_configuration`
  are **not taggable** in the provider schema (no `tags` argument, no
  `tags_all` output) — only `aws_macie2_classification_job`,
  `aws_macie2_findings_filter`, and `aws_macie2_custom_data_identifier` accept
  `tags` and expose `tags_all`. `var.tags` is wired only to those three.
- **Disabling Macie is destructive on the AWS side.** Per AWS's own
  documentation, disabling Macie (`status = "PAUSED"` is non-destructive, but
  fully disabling/removing the account association) permanently deletes all
  Macie-managed resources for the account — jobs, custom data identifiers,
  and findings. `terraform destroy` on this module's keystone should be
  treated as a high-blast-radius, human-confirmed action.
- **Service-linked role is not cleaned up on destroy.** `terraform destroy`
  removes the Terraform-managed resources but AWS does not delete
  `AWSServiceRoleForAmazonMacie` automatically; it must be removed separately
  if a full account teardown is required.

## Secure-by-default decisions

> ⚠️ **Encryption-model correction (verified against the live provider schema
> and AWS documentation — this materially changes the starting brief's claim
> that "Macie results [are] encrypted with a CMK" as a blanket module
> default):**
>
> - **None of `aws_macie2_account`, `aws_macie2_classification_job`,
>   `aws_macie2_findings_filter`, or `aws_macie2_custom_data_identifier`
>   expose a `kms_key_arn` / `kms_key_id` argument.** Macie's own internal
>   storage of findings, job metadata, and custom data identifiers is
>   encrypted at rest using an **AWS-owned/managed key** that is not
>   customer-configurable through any Terraform resource in the `hashicorp/aws`
>   provider — there is no opt-in or opt-out lever here at all; it is
>   AWS's fixed behavior (confirmed via the Macie "Data protection" AWS
>   documentation page).
> - **The only genuine customer-managed-KMS control point is
>   `aws_macie2_classification_export_configuration.s3_destination.kms_key_arn`**,
>   which is a **`Required`** argument on that resource. It encrypts
>   sensitive-data discovery *results* (JSON Lines analysis records) written
>   to the **caller's S3 bucket** — a bucket owned and encrypted per
>   `terraform-aws-s3-bucket`'s own posture, not by Macie or this module. This
>   module cannot default that key to "AWS-managed" the way other Casey's modules
>   default `kms_key_id = null`, because the provider marks the argument
>   `Required` whenever the export-configuration resource is created — the
>   secure-by-default posture here is: **either omit the export configuration
>   resource entirely (accepting AWS's fixed 90-day results retention with
>   AWS-managed-key protection under the hood) or supply a customer-managed
>   CMK when long-term retention is enabled.** There is no code path in which
>   this module creates the export configuration with an AWS-managed key —
>   the schema does not allow it.
> - **Public access to scan/export S3 buckets** is entirely out of scope —
>   those buckets are created and secured by `terraform-aws-s3-bucket`
>   (public-access-block, bucket policy, SSE) before being referenced here by
>   name/ARN.

| Posture | Default | Opt-out / Notes |
|---|---|---|
| Macie account status | `ENABLED` | `status = "PAUSED"` — pausing (not deleting) suspends new analysis without destroying historical resources |
| Finding-publishing frequency | `FIFTEEN_MINUTES` (fastest available — favors rapid Security Hub/EventBridge visibility for NPI exposure) | `finding_publishing_frequency = "ONE_HOUR"` or `"SIX_HOURS"` to reduce event volume |
| Classification-results long-term export | **Not created unless the caller supplies `export_kms_key_arn` and `export_destination_bucket_name`** | Omitting both means Macie retains results for only 90 days under AWS's own (non-CMK) encryption — an explicit, documented tradeoff, not a silent gap |
| Classification-results encryption (when export IS configured) | **Customer-managed KMS key required by the provider schema** — this module has no code path to use an AWS-managed key for the export destination | N/A — the provider itself enforces CMK-only for this resource |
| Findings filter default action | Caller-specified (`ARCHIVE` or `NOOP`) — no module default is imposed since filter intent is inherently workload-specific | — |
| Job tagging | `tags` wired to jobs/filters/custom-data-identifiers | Not applicable to `aws_macie2_account` / export-configuration (not taggable resources) |

## Design decisions

- **`aws_macie2_classification_export_configuration` added in-scope** despite
  being absent from the original brief, because it is the only accurate place
  to expose a KMS-key variable; adding a fake `kms_key_arn` to
  `aws_macie2_account` or `aws_macie2_classification_job` would document a
  control that does not exist in the provider and would silently no-op at
  `terraform apply` (the argument would simply be rejected), which is a worse
  outcome for a regulated-FI module than including the one resource that
  actually carries the argument.
- **Organizations-wide Macie administration excluded.** Delegated-admin,
  member accounts, and org-wide configuration are a distinct lifecycle
  (organization-management-account-only, typically a one-time setup) and
  don't fit the composite's per-account child-collection pattern. Left for a
  potential future `terraform-aws-macie-organization` module.
- **Classification jobs, findings filters, and custom data identifiers are
  independent `for_each` collections**, not nested inside one another,
  because a findings filter and a custom data identifier both have lifecycles
  independent of any specific job — a custom data identifier can be
  referenced by zero, one, or many jobs via `custom_data_identifier_ids`.
- **No `region` variable.** Per this module suite's region convention, Macie is
  Region-scoped like most services (not a global resource like CloudFront/
  ACM/WAFv2-CLOUDFRONT), so the module relies on provider inheritance; a
  caller needing multi-Region Macie coverage instantiates this module once
  per Region via distinct provider configurations.
