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

resource "aws_security_group" "open_ssh" {
  name        = "secure-iac-open-ssh"
  description = "Intentionally non-compliant SSH rule for policy testing"

  ingress {
    description = "Unrestricted SSH - should fail SEC-001"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
