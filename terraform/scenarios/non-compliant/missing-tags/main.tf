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

resource "aws_s3_bucket" "missing_tags" {
  bucket = "secure-iac-missing-tags"

  tags = {
    Environment = "test"
    Project     = "secure-iac"
  }
}

resource "aws_s3_bucket_public_access_block" "missing_tags" {
  bucket = aws_s3_bucket.missing_tags.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
