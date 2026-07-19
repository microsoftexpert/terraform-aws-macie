terraform {
 required_version = ">= 1.12.0"

 required_providers {
 aws = {
 source = "hashicorp/aws"
 version = ">= 6.0, < 7.0"
 }
 }
}

# No provider "aws" {} block is declared inside this module.
#
# Amazon Macie is a regional service: the account enablement (aws_macie2_account),
# every classification job, findings filter, custom data identifier, and the
# classification-results export configuration are created in the Region of the
# inherited provider. The caller configures region, credentials, default_tags, and
# assume_role at the root module / pipeline level, and this module inherits that
# provider.
#
# Macie allows exactly ONE account enablement per account per Region (a singleton).
# To turn Macie on in multiple Regions, instantiate this module once per Region
# using provider aliases passed via `providers = { aws = aws.<region_alias> }`.
