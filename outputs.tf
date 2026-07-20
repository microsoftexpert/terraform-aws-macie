###############################################################################
# tf_mod_aws_macie — outputs
#
# The keystone aws_macie2_account exposes NO arn attribute (Macie account
# enablement has no ARN of its own — only id and service_role). This module
# therefore emits `arn` at the child-resource level where the schema genuinely
# provides one (findings filters, custom data identifiers, classification jobs),
# plus service_role_arn for the auto-created service-linked role. Resource maps
# are keyed by the same stable keys used on input for easy cross-referencing.
###############################################################################

# --- Account (keystone) ----------------------------------------------------

output "id" {
 description = "The unique identifier (ID) of the Macie account enablement. Reference/audit; rarely consumed downstream since Macie is an account+Region singleton."
 value = aws_macie2_account.this.id
}

output "service_role_arn" {
 description = <<EOT
ARN of the AWSServiceRoleForAmazonMacie service-linked role that lets Macie
monitor and analyze data in this account. Wire into terraform-aws-kms as a
key-policy principal when granting Macie access to a CMK for the
classification-results export destination.
EOT
 value = aws_macie2_account.this.service_role
}

output "status" {
 description = "Current Macie account status (ENABLED or PAUSED). Consumed by audit/compliance reporting."
 value = aws_macie2_account.this.status
}

output "finding_publishing_frequency" {
 description = "The configured finding-publishing frequency (FIFTEEN_MINUTES / ONE_HOUR / SIX_HOURS)."
 value = aws_macie2_account.this.finding_publishing_frequency
}

# --- Custom data identifiers -----------------------------------------------

output "custom_data_identifier_ids" {
 description = "Map of custom-data-identifier name => id for every managed aws_macie2_custom_data_identifier. Feed these into classification_jobs[*].custom_data_identifier_ids."
 value = { for k, v in aws_macie2_custom_data_identifier.this: k => v.id }
}

output "custom_data_identifier_arns" {
 description = "Map of custom-data-identifier name => ARN. Used for IAM policies that scope macie2 actions to specific identifier ARNs."
 value = { for k, v in aws_macie2_custom_data_identifier.this: k => v.arn }
}

# --- Findings filters ------------------------------------------------------

output "findings_filter_ids" {
 description = "Map of findings-filter name => id for every managed aws_macie2_findings_filter."
 value = { for k, v in aws_macie2_findings_filter.this: k => v.id }
}

output "findings_filter_arns" {
 description = "Map of findings-filter name => ARN. Used for IAM policies scoping macie2:UpdateFindingsFilter to specific filter ARNs."
 value = { for k, v in aws_macie2_findings_filter.this: k => v.arn }
}

# --- Classification jobs ---------------------------------------------------

output "classification_job_ids" {
 description = "Map of classification-job name => job id for every managed aws_macie2_classification_job. Consumed by audit / Security Hub correlation."
 value = { for k, v in aws_macie2_classification_job.this: k => v.job_id }
}

output "classification_job_arns" {
 description = <<EOT
Map of classification-job name => job ARN. NOTE: unlike the SCOPE.md prediction,
provider v6.53.0 DOES expose job_arn on aws_macie2_classification_job, so it is
surfaced here (format: arn:<partition>:macie2:<region>:<account>:classification-job/<job-id>).
EOT
 value = { for k, v in aws_macie2_classification_job.this: k => v.job_arn }
}

# --- Classification-results export configuration ---------------------------

output "classification_export_configuration_id" {
 description = "id of the classification-results export configuration (the Region string), or null when none is configured."
 value = try(aws_macie2_classification_export_configuration.this["this"].id, null)
}

# --- Tags -------------------------------------------------------------------

output "tags_all" {
 description = <<EOT
Computed tags_all (resource tags merged over provider default_tags; resource tags
win on key conflict) for each TAGGABLE child resource, keyed by resource type then
caller key. aws_macie2_account and the export configuration are NOT taggable in
the provider schema, so they do not appear here — this is the honest analog of the
single tags_all output on other AWS modules, since the keystone has no tags.
EOT
 value = {
 classification_jobs = { for k, v in aws_macie2_classification_job.this: k => v.tags_all }
 findings_filters = { for k, v in aws_macie2_findings_filter.this: k => v.tags_all }
 custom_data_identifiers = { for k, v in aws_macie2_custom_data_identifier.this: k => v.tags_all }
 }
}
