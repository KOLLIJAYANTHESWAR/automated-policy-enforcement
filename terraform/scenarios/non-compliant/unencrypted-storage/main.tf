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

resource "aws_ebs_volume" "unencrypted_volume" {
  availability_zone = "ap-south-1a"
  size              = 20
  encrypted         = false

  tags = {
    Environment = "test"
    Owner       = "platform-team"
    Project     = "secure-iac"
  }
}
