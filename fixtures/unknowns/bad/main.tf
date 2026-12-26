terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_kms_key" "target" {
  description         = "target"
  enable_key_rotation = true
}

resource "aws_iam_policy" "unknown_policy" {
  name = "kai-unknowns-bad"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = aws_kms_key.target.arn
    }]
  })
}

resource "aws_ebs_volume" "unknown_encryption" {
  availability_zone = "us-east-1a"
  size              = 1
}
