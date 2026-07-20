###############################################################################
# tf_mod_aws_macie — main
#
# Keystone: aws_macie2_account.this (one Macie enablement per account per Region).
# The child resources (custom data identifiers, findings filters, classification
# jobs, export configuration) do NOT reference the account by attribute — Macie's
# child resources take no account/detector id — so an explicit
# `depends_on = [aws_macie2_account.this]` establishes the create/destroy ordering
# (Macie must be enabled before any child can be created). This mirrors the
# terraform-aws-security-hub pattern.
#
# Only the taggable children (jobs, filters, custom data identifiers) receive
# var.tags; aws_macie2_account and the export configuration are not taggable.
###############################################################################

# --- Account enablement (keystone) -----------------------------------------

resource "aws_macie2_account" "this" {
 status = var.status
 finding_publishing_frequency = var.finding_publishing_frequency
}

# --- Custom data identifiers (regex PII/PHI detectors) ----------------------

resource "aws_macie2_custom_data_identifier" "this" {
 for_each = var.custom_data_identifiers

 name = each.key
 regex = try(each.value.regex, null)
 keywords = try(each.value.keywords, null)
 ignore_words = try(each.value.ignore_words, null)
 maximum_match_distance = try(each.value.maximum_match_distance, null)
 description = try(each.value.description, null)

 tags = merge(var.tags, try(each.value.tags, {}))

 dynamic "timeouts" {
 for_each = try(var.timeouts.create, null) != null ? [var.timeouts]: []
 content {
 create = try(timeouts.value.create, null)
 }
 }

 depends_on = [aws_macie2_account.this]
}

# --- Findings filters (suppression / triage automation) ---------------------

resource "aws_macie2_findings_filter" "this" {
 for_each = var.findings_filters

 name = each.key
 action = each.value.action
 description = try(each.value.description, null)
 position = try(each.value.position, null)

 finding_criteria {
 dynamic "criterion" {
 for_each = each.value.finding_criteria
 content {
 field = criterion.key
 eq = try(criterion.value.eq, null)
 eq_exact_match = try(criterion.value.eq_exact_match, null)
 neq = try(criterion.value.neq, null)
 gt = try(criterion.value.gt, null)
 gte = try(criterion.value.gte, null)
 lt = try(criterion.value.lt, null)
 lte = try(criterion.value.lte, null)
 }
 }
 }

 tags = merge(var.tags, try(each.value.tags, {}))

 dynamic "timeouts" {
 for_each = try(var.timeouts.create, null) != null ? [var.timeouts]: []
 content {
 create = try(timeouts.value.create, null)
 }
 }

 depends_on = [aws_macie2_account.this]
}

# --- Classification jobs (one-time / scheduled discovery) -------------------

resource "aws_macie2_classification_job" "this" {
 for_each = var.classification_jobs

 name = each.key
 job_type = each.value.job_type
 description = try(each.value.description, null)
 initial_run = try(each.value.initial_run, null)
 sampling_percentage = try(each.value.sampling_percentage, null)
 job_status = try(each.value.job_status, null)
 custom_data_identifier_ids = try(each.value.custom_data_identifier_ids, null)

 s3_job_definition {
 # (a) explicit buckets by owning account
 dynamic "bucket_definitions" {
 for_each = try(each.value.s3_job_definition.bucket_definitions, [])
 content {
 account_id = bucket_definitions.value.account_id
 buckets = bucket_definitions.value.buckets
 }
 }

 # (b) property/tag-based bucket selection (conflicts with bucket_definitions)
 dynamic "bucket_criteria" {
 for_each = try(each.value.s3_job_definition.bucket_criteria, null) != null ? [each.value.s3_job_definition.bucket_criteria]: []
 content {
 dynamic "includes" {
 for_each = try(bucket_criteria.value.includes, null) != null ? [bucket_criteria.value.includes]: []
 content {
 dynamic "and" {
 for_each = try(includes.value.and, [])
 content {
 dynamic "simple_criterion" {
 for_each = try(and.value.simple_criterion, null) != null ? [and.value.simple_criterion]: []
 content {
 comparator = try(simple_criterion.value.comparator, null)
 key = try(simple_criterion.value.key, null)
 values = try(simple_criterion.value.values, null)
 }
 }
 dynamic "tag_criterion" {
 for_each = try(and.value.tag_criterion, null) != null ? [and.value.tag_criterion]: []
 content {
 comparator = try(tag_criterion.value.comparator, null)
 dynamic "tag_values" {
 for_each = try(tag_criterion.value.tag_values, [])
 content {
 key = try(tag_values.value.key, null)
 value = try(tag_values.value.value, null)
 }
 }
 }
 }
 }
 }
 }
 }
 dynamic "excludes" {
 for_each = try(bucket_criteria.value.excludes, null) != null ? [bucket_criteria.value.excludes]: []
 content {
 dynamic "and" {
 for_each = try(excludes.value.and, [])
 content {
 dynamic "simple_criterion" {
 for_each = try(and.value.simple_criterion, null) != null ? [and.value.simple_criterion]: []
 content {
 comparator = try(simple_criterion.value.comparator, null)
 key = try(simple_criterion.value.key, null)
 values = try(simple_criterion.value.values, null)
 }
 }
 dynamic "tag_criterion" {
 for_each = try(and.value.tag_criterion, null) != null ? [and.value.tag_criterion]: []
 content {
 comparator = try(tag_criterion.value.comparator, null)
 dynamic "tag_values" {
 for_each = try(tag_criterion.value.tag_values, [])
 content {
 key = try(tag_values.value.key, null)
 value = try(tag_values.value.value, null)
 }
 }
 }
 }
 }
 }
 }
 }
 }
 }

 # optional object-level include/exclude scoping
 dynamic "scoping" {
 for_each = try(each.value.s3_job_definition.scoping, null) != null ? [each.value.s3_job_definition.scoping]: []
 content {
 dynamic "includes" {
 for_each = try(scoping.value.includes, null) != null ? [scoping.value.includes]: []
 content {
 dynamic "and" {
 for_each = try(includes.value.and, [])
 content {
 dynamic "simple_scope_term" {
 for_each = try(and.value.simple_scope_term, null) != null ? [and.value.simple_scope_term]: []
 content {
 comparator = try(simple_scope_term.value.comparator, null)
 key = try(simple_scope_term.value.key, null)
 values = try(simple_scope_term.value.values, null)
 }
 }
 dynamic "tag_scope_term" {
 for_each = try(and.value.tag_scope_term, null) != null ? [and.value.tag_scope_term]: []
 content {
 comparator = try(tag_scope_term.value.comparator, null)
 key = try(tag_scope_term.value.key, null)
 target = try(tag_scope_term.value.target, null)
 dynamic "tag_values" {
 for_each = try(tag_scope_term.value.tag_values, [])
 content {
 key = try(tag_values.value.key, null)
 value = try(tag_values.value.value, null)
 }
 }
 }
 }
 }
 }
 }
 }
 dynamic "excludes" {
 for_each = try(scoping.value.excludes, null) != null ? [scoping.value.excludes]: []
 content {
 dynamic "and" {
 for_each = try(excludes.value.and, [])
 content {
 dynamic "simple_scope_term" {
 for_each = try(and.value.simple_scope_term, null) != null ? [and.value.simple_scope_term]: []
 content {
 comparator = try(simple_scope_term.value.comparator, null)
 key = try(simple_scope_term.value.key, null)
 values = try(simple_scope_term.value.values, null)
 }
 }
 dynamic "tag_scope_term" {
 for_each = try(and.value.tag_scope_term, null) != null ? [and.value.tag_scope_term]: []
 content {
 comparator = try(tag_scope_term.value.comparator, null)
 key = try(tag_scope_term.value.key, null)
 target = try(tag_scope_term.value.target, null)
 dynamic "tag_values" {
 for_each = try(tag_scope_term.value.tag_values, [])
 content {
 key = try(tag_values.value.key, null)
 value = try(tag_values.value.value, null)
 }
 }
 }
 }
 }
 }
 }
 }
 }
 }
 }

 # Recurrence — required for SCHEDULED, absent for ONE_TIME (variable-validated).
 dynamic "schedule_frequency" {
 for_each = try(each.value.schedule_frequency, null) != null ? [each.value.schedule_frequency]: []
 content {
 daily_schedule = try(schedule_frequency.value.daily_schedule, null)
 weekly_schedule = try(schedule_frequency.value.weekly_schedule, null)
 monthly_schedule = try(schedule_frequency.value.monthly_schedule, null)
 }
 }

 tags = merge(var.tags, try(each.value.tags, {}))

 dynamic "timeouts" {
 for_each = (try(var.timeouts.create, null) != null || try(var.timeouts.update, null) != null) ? [var.timeouts]: []
 content {
 create = try(timeouts.value.create, null)
 update = try(timeouts.value.update, null)
 }
 }

 depends_on = [aws_macie2_account.this]
}

# --- Classification-results export configuration (per-Region singleton) -----
#
# Guarded via for_each over a single-item map (no count). Rendered only when the
# caller supplies var.classification_export_configuration. kms_key_arn is Required
# by the provider — there is no AWS-managed-key path. Not taggable.
###############################################################################

resource "aws_macie2_classification_export_configuration" "this" {
 for_each = var.classification_export_configuration != null ? { this = var.classification_export_configuration }: {}

 s3_destination {
 bucket_name = each.value.bucket_name
 kms_key_arn = each.value.kms_key_arn
 key_prefix = try(each.value.key_prefix, null)
 }

 depends_on = [aws_macie2_account.this]
}
