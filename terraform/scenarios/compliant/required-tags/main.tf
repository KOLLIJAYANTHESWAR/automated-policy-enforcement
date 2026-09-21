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

resource "aws_s3_bucket" "required_tags" {
  bucket = "secure-iac-required-tags"

  tags = {
    Environment = "test"
    Owner       = "platform-team"
    Project     = "secure-iac"
  }
}
