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

resource "aws_s3_bucket" "missing_tags" {
  bucket = "secure-iac-missing-tags"

  tags = {
    Environment = "test"
    Project     = "secure-iac"
  }
}
