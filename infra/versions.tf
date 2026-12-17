terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
  # Local state (gitignored). It holds the generated PII HMAC key, so keep the file private.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      project    = "sutraguard"
      managed-by = "terraform"
    }
  }
}

# CloudFront and AWS Budgets are global; Cognito's hosted UI certificate isn't needed
# because we use the free *.amazoncognito.com domain.
data "aws_caller_identity" "me" {}
data "aws_partition" "current" {}
