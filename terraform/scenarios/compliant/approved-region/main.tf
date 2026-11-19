terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.65.0"
    }
  }
}

provider "aws" {
  region                      = "ap-south-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_s3_bucket" "approved_region" {
  bucket = "secure-iac-approved-region"

  tags = {
    Environment = "test"
    Owner       = "platform-team"
    Project     = "secure-iac"
  }
}

resource "aws_s3_bucket_public_access_block" "approved_region" {
  bucket = aws_s3_bucket.approved_region.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
