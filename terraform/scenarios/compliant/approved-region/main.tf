terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "approved_region" {
  bucket = "secure-iac-approved-region"

  tags = {
    Environment = "test"
    Owner       = "platform-team"
    Project     = "secure-iac"
  }
}
