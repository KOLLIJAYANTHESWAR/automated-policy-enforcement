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

resource "aws_ebs_volume" "unencrypted_volume" {
  availability_zone = "ap-south-1a"
  size              = 20
  encrypted         = false

  tags = {
    Environment = "test"
    Project     = "secure-iac"
  }
}
