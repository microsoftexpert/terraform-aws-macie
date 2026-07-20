###############################################################################
# tf_mod_aws_macie — variables
#
# Composite module for Amazon Macie sensitive-data discovery. The keystone is the
# per-Region account enablement (aws_macie2_account.this). Child collections
# (custom data identifiers, findings filters, classification jobs) are for_each
# maps keyed by a stable caller string; the classification-results export
# configuration is an optional single object (a per-Region singleton).
#
# Secure-by-default: Macie is ENABLED and finding publishing is set to the fastest
# cadence (FIFTEEN_MINUTES) so PII/privacy-regulation exposure surfaces in Security Hub /
# EventBridge as fast as possible. The one genuine customer-managed-KMS lever in
# the Macie family — the export configuration's kms_key_arn — is Required by the
# provider whenever that resource is created (there is no AWS-managed-key code
# path); see the classification_export_configuration variable and README.
###############################################################################

# --- Account enablement (keystone) -----------------------------------------

variable "status" {
 description = <<EOT
Status of Amazon Macie for this account in this Region.

Defaults to ENABLED (secure baseline — continuous sensitive-data discovery
on). Setting PAUSED suspends new analysis while retaining Macie-managed resources
(jobs, filters, custom data identifiers) and historical findings; it is NOT the
same as destroying the account association, which permanently deletes all
Macie-managed resources for the account. Pausing is the safe opt-out; destroying
is high-blast-radius. Valid values: ENABLED, PAUSED.
EOT
 type = string
 default = "ENABLED"

 validation {
 condition = contains(["ENABLED", "PAUSED"], var.status)
 error_message = "status must be one of: ENABLED, PAUSED."
 }
}

variable "finding_publishing_frequency" {
 description = <<EOT
How often Macie publishes updates to policy findings for the account to AWS
Security Hub and Amazon EventBridge.

Defaults to FIFTEEN_MINUTES (fastest — tightest detection-to-response loop,
preferred for a regulated FI handling PII). Valid values: FIFTEEN_MINUTES,
ONE_HOUR, SIX_HOURS. Raise this only to reduce event volume, as a documented
exception.
EOT
 type = string
 default = "FIFTEEN_MINUTES"

 validation {
 condition = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.finding_publishing_frequency)
 error_message = "finding_publishing_frequency must be one of: FIFTEEN_MINUTES, ONE_HOUR, SIX_HOURS."
 }
}

# --- Custom data identifiers (regex PII/PHI detectors) ----------------------

variable "custom_data_identifiers" {
 description = <<EOT
Map of custom data identifiers keyed by a stable name (the map key is used as the
identifier `name`). Each entry is one aws_macie2_custom_data_identifier — a
regex-based detector for organization-specific sensitive data (e.g. member/loan
account-number formats) that Macie's managed identifiers do not cover.

 custom_data_identifiers = {
 "casey-loan-number" = {
 regex = "-[0-9]{9}" # REQUIRED by the Macie API
 keywords = optional(set(string)) # proximity keywords that must appear near a match
 ignore_words = optional(set(string)) # matches containing these are ignored
 maximum_match_distance = optional(number) # 1-300 chars between keyword and match
 description = optional(string)
 tags = optional(map(string), {})
 }
 }

Defaults to {} (no custom identifiers — Macie still uses its full managed set).
The identifier `name` and `regex` are FORCE-NEW — changing either recreates the
identifier. tags merge module-level var.tags with per-identifier tags
(per-identifier wins). Referenced from a classification job via
classification_jobs[*].custom_data_identifier_ids using this module's
custom_data_identifier_ids output.
EOT
 type = map(object({
 regex = optional(string)
 keywords = optional(set(string))
 ignore_words = optional(set(string))
 maximum_match_distance = optional(number)
 description = optional(string)
 tags = optional(map(string), {})
 }))
 default = {}

 validation {
 condition = alltrue([for c in values(var.custom_data_identifiers): try(length(c.regex) > 0, false)])
 error_message = "Each custom_data_identifiers entry must set a non-empty regex — the Macie CreateCustomDataIdentifier API requires a regular expression."
 }

 validation {
 condition = alltrue([
 for c in values(var.custom_data_identifiers):
 c.maximum_match_distance == null || try(c.maximum_match_distance >= 1 && c.maximum_match_distance <= 300, false)
 ])
 error_message = "custom_data_identifiers[*].maximum_match_distance must be between 1 and 300, or null."
 }
}

# --- Findings filters (suppression / triage automation) ---------------------

variable "findings_filters" {
 description = <<EOT
Map of findings filters keyed by a stable name (the map key is used as the filter
`name`). Each entry is one aws_macie2_findings_filter — saved filter criteria that
either auto-archive matching findings (ARCHIVE) or simply save a view (NOOP).

 findings_filters = {
 "archive-known-benign" = {
 action = "ARCHIVE" # ARCHIVE (auto-archive matches) | NOOP (save the view, no action)
 description = optional(string)
 position = optional(number) # display/apply order in the console
 finding_criteria = {
 # keyed by the Macie finding field name; each value is the comparison(s)
 # to apply to that field. At least one field is required.
 "severity.description" = { eq = ["High"] }
 "category" = { eq = ["CLASSIFICATION"] }
 "resourcesAffected.s3Bucket.name" = { eq = ["casey-npi-bucket"] }
 }
 tags = optional(map(string), {})
 }
 }

Per-field comparators (all optional; combine as the field allows):
 eq — equals any of these values (list(string))
 eq_exact_match — equals exactly this set of values (list(string))
 neq — not equal to any of these values (list(string))
 gt / gte — greater than / greater than or equal (string, numeric/epoch)
 lt / lte — less than / less than or equal (string, numeric/epoch)

Defaults to {} (no filters — no findings hidden or archived). The filter `name`
(map key) is FORCE-NEW. Use ARCHIVE only to suppress vetted, known-benign
findings — never to mask genuine PII exposure. tags merge module-level var.tags
with per-filter tags (per-filter wins).
EOT
 type = map(object({
 action = string
 description = optional(string)
 position = optional(number)
 finding_criteria = map(object({
 eq = optional(list(string))
 eq_exact_match = optional(list(string))
 neq = optional(list(string))
 gt = optional(string)
 gte = optional(string)
 lt = optional(string)
 lte = optional(string)
 }))
 tags = optional(map(string), {})
 }))
 default = {}

 validation {
 condition = alltrue([for f in values(var.findings_filters): contains(["ARCHIVE", "NOOP"], f.action)])
 error_message = "Each findings_filters action must be one of: ARCHIVE, NOOP."
 }

 validation {
 condition = alltrue([for f in values(var.findings_filters): length(f.finding_criteria) > 0])
 error_message = "Each findings_filters entry must define at least one finding_criteria field."
 }
}

# --- Classification jobs (one-time / scheduled discovery) -------------------

variable "classification_jobs" {
 description = <<EOT
Map of sensitive-data discovery jobs keyed by a stable name (the map key is used
as the job `name`). Each entry is one aws_macie2_classification_job that scans
caller-owned S3 buckets for sensitive data.

 classification_jobs = {
 "quarterly-npi-sweep" = {
 job_type = "SCHEDULED" # ONE_TIME | SCHEDULED
 description = optional(string)
 initial_run = optional(bool) # analyze existing eligible objects immediately
 sampling_percentage = optional(number) # 1-100 (percentage of eligible objects analyzed)
 job_status = optional(string) # RUNNING | PAUSED | CANCELLED (to pause/cancel post-create)
 custom_data_identifier_ids = optional(list(string)) # wire from this module's custom_data_identifier_ids

 # REQUIRED. Provide EXACTLY ONE of bucket_definitions or bucket_criteria.
 s3_job_definition = {
 # (a) explicit buckets by owning account
 bucket_definitions = [
 { account_id = "123456789012", buckets = ["casey-npi-bucket", "casey-loans"] }
 ]
 # (b) property/tag-based bucket selection (conflicts with bucket_definitions)
 # bucket_criteria = { includes = { and = [{ simple_criterion = { comparator = "EQ", key = "S3_BUCKET_NAME", values = ["casey-npi-bucket"] } }] } }

 # optional object-level include/exclude scoping
 # scoping = { includes = { and = [{ simple_scope_term = { comparator = "STARTS_WITH", key = "OBJECT_KEY", values = ["reports/"] } }] } }
 }

 # REQUIRED when job_type = SCHEDULED, FORBIDDEN when ONE_TIME.
 schedule_frequency = { daily_schedule = true } # or weekly_schedule = "MONDAY" | monthly_schedule = 1

 tags = optional(map(string), {})
 }
 }

Defaults to {} (no jobs — the account is enabled but nothing is scanned yet).
Classification jobs cannot be deleted via the Macie API — terraform destroy
cancels the job and removes it from state, but the job record persists on the AWS
side until AWS's own retention. Many s3_job_definition fields are effectively
FORCE-NEW. tags merge module-level var.tags with per-job tags (per-job wins).
EOT
 type = map(object({
 job_type = string
 description = optional(string)
 initial_run = optional(bool)
 sampling_percentage = optional(number)
 job_status = optional(string)
 custom_data_identifier_ids = optional(list(string))

 s3_job_definition = object({
 bucket_definitions = optional(list(object({
 account_id = string
 buckets = list(string)
 })), [])

 bucket_criteria = optional(object({
 includes = optional(object({
 and = optional(list(object({
 simple_criterion = optional(object({
 comparator = optional(string)
 key = optional(string)
 values = optional(list(string))
 }))
 tag_criterion = optional(object({
 comparator = optional(string)
 tag_values = optional(list(object({
 key = optional(string)
 value = optional(string)
 })), [])
 }))
 })), [])
 }))
 excludes = optional(object({
 and = optional(list(object({
 simple_criterion = optional(object({
 comparator = optional(string)
 key = optional(string)
 values = optional(list(string))
 }))
 tag_criterion = optional(object({
 comparator = optional(string)
 tag_values = optional(list(object({
 key = optional(string)
 value = optional(string)
 })), [])
 }))
 })), [])
 }))
 }))

 scoping = optional(object({
 includes = optional(object({
 and = optional(list(object({
 simple_scope_term = optional(object({
 comparator = optional(string)
 key = optional(string)
 values = optional(list(string))
 }))
 tag_scope_term = optional(object({
 comparator = optional(string)
 key = optional(string)
 target = optional(string)
 tag_values = optional(list(object({
 key = optional(string)
 value = optional(string)
 })), [])
 }))
 })), [])
 }))
 excludes = optional(object({
 and = optional(list(object({
 simple_scope_term = optional(object({
 comparator = optional(string)
 key = optional(string)
 values = optional(list(string))
 }))
 tag_scope_term = optional(object({
 comparator = optional(string)
 key = optional(string)
 target = optional(string)
 tag_values = optional(list(object({
 key = optional(string)
 value = optional(string)
 })), [])
 }))
 })), [])
 }))
 }))
 })

 schedule_frequency = optional(object({
 daily_schedule = optional(bool)
 weekly_schedule = optional(string)
 monthly_schedule = optional(number)
 }))

 tags = optional(map(string), {})
 }))
 default = {}

 validation {
 condition = alltrue([for j in values(var.classification_jobs): contains(["ONE_TIME", "SCHEDULED"], j.job_type)])
 error_message = "Each classification_jobs job_type must be one of: ONE_TIME, SCHEDULED."
 }

 validation {
 condition = alltrue([
 for j in values(var.classification_jobs):
 j.job_type == "SCHEDULED" ? j.schedule_frequency != null: j.schedule_frequency == null
 ])
 error_message = "A SCHEDULED classification job must set schedule_frequency; a ONE_TIME job must not (the Macie API rejects the mismatch)."
 }

 validation {
 condition = alltrue([
 for j in values(var.classification_jobs):
 (length(j.s3_job_definition.bucket_definitions) > 0) != (j.s3_job_definition.bucket_criteria != null)
 ])
 error_message = "Each classification job's s3_job_definition must set EXACTLY ONE of bucket_definitions (explicit buckets) or bucket_criteria (property/tag-based selection) — they conflict in the Macie API."
 }

 validation {
 condition = alltrue([
 for j in values(var.classification_jobs):
 j.sampling_percentage == null || try(j.sampling_percentage >= 1 && j.sampling_percentage <= 100, false)
 ])
 error_message = "classification_jobs[*].sampling_percentage must be between 1 and 100, or null."
 }

 validation {
 condition = alltrue([
 for j in values(var.classification_jobs):
 j.job_status == null || contains(["RUNNING", "PAUSED", "CANCELLED"], j.job_status)
 ])
 error_message = "classification_jobs[*].job_status, when set, must be one of: RUNNING, PAUSED, CANCELLED."
 }
}

# --- Classification-results export configuration (per-Region singleton) -----

variable "classification_export_configuration" {
 description = <<EOT
Optional long-term export of sensitive-data discovery RESULTS to a caller-owned S3
bucket (aws_macie2_classification_export_configuration). This is a per-Region
SINGLETON — at most one may exist per account per Region — so it is modeled as a
single object, never a for_each collection.

 classification_export_configuration = {
 bucket_name = string # S3 bucket name — from terraform-aws-s3-bucket (name/id)
 kms_key_arn = string # KMS CMK ARN — from terraform-aws-kms (arn); REQUIRED by the provider
 key_prefix = optional(string) # object-key prefix within the bucket
 }

Defaults to null (no long-term export). WITHOUT this resource, Macie retains
sensitive-data discovery results for only 90 days under an AWS-managed key you
cannot configure — an explicit, documented retention tradeoff, not a silent gap.

SECURE-BY-DEFAULT NOTE: kms_key_arn is REQUIRED by the provider schema — there is
NO code path in which this module exports results under an AWS-managed key. Either
omit this resource entirely (accepting the 90-day AWS-managed-key retention) or
supply a customer-managed CMK for long-term, auditable, revocable encryption. The
CMK's key policy must independently grant the Macie service-linked role
kms:GenerateDataKey / kms:Decrypt — this module does not manage KMS key policies.
The destination bucket's public-access-block, bucket policy, and SSE posture are
owned by terraform-aws-s3-bucket, not this module. Import id is the Region string.
EOT
 type = object({
 bucket_name = string
 kms_key_arn = string
 key_prefix = optional(string)
 })
 default = null

 validation {
 condition = var.classification_export_configuration == null || can(regex("^arn:aws[a-zA-Z-]*:kms:", var.classification_export_configuration.kms_key_arn))
 error_message = "classification_export_configuration.kms_key_arn must be a KMS key ARN (arn:aws:kms:...). Macie requires a customer-managed CMK for the results-export destination."
 }

 validation {
 condition = var.classification_export_configuration == null || try(length(var.classification_export_configuration.bucket_name) > 0, false)
 error_message = "classification_export_configuration.bucket_name must be a non-empty S3 bucket name."
 }
}

# --- Universal tail: tags, then timeouts ------------------------------------

variable "tags" {
 description = <<EOT
A map of tags to assign to the TAGGABLE resources created by this module —
classification jobs, findings filters, and custom data identifiers. These merge
with provider-level default_tags; resource tags win on key conflict. Child
collections additionally merge per-item tags over these (per-item wins).

NOTE: aws_macie2_account (the keystone) and
aws_macie2_classification_export_configuration are NOT taggable in the provider
schema — they expose no `tags` argument and no `tags_all` — so var.tags is
intentionally not wired to them. The tags_all output surfaces the merged set from
the taggable child resources only.
EOT
 type = map(string)
 default = {}
}

variable "timeouts" {
 description = <<EOT
Optional Terraform operation timeouts, applied where the underlying Macie resource
exposes them: classification jobs honor `create` and `update`; findings filters
and custom data identifiers honor `create` only. The account enablement and the
export configuration expose no configurable timeouts.
EOT
 type = object({
 create = optional(string)
 update = optional(string)
 })
 default = {}
}
