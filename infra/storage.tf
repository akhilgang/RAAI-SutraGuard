# ---------------------------------------------------------------- DynamoDB (on demand)
# Pay-per-request: no idle cost, no throttling surprises. Storage stays inside the 25 GB
# always-free allowance. Point-in-time recovery is off (it isn't free).

resource "aws_dynamodb_table" "control" {
  name         = "${var.prefix}-control"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
}

resource "aws_dynamodb_table" "audit" {
  name         = "${var.prefix}-audit"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "N"
  }
}

resource "aws_dynamodb_table" "state" {
  name         = "${var.prefix}-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  attribute {
    name = "gsi1pk"
    type = "S"
  }
  attribute {
    name = "gsi1sk"
    type = "S"
  }
  global_secondary_index {
    name            = "gsi1"
    projection_type = "ALL"
    key_schema {
      attribute_name = "gsi1pk"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "gsi1sk"
      key_type       = "RANGE"
    }
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
}

# ---------------------------------------------------------------- S3: artifacts
# Evidence packs, audit exports, anchors and agent policies. Object Lock is enabled so the
# jobs function can write anchors/exports under governance-mode retention it can't shorten
# or bypass. `deploy.py destroy` empties the bucket with the admin's bypass permission.

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "artifacts" {
  bucket              = "${var.prefix}-artifacts-${random_id.suffix.hex}"
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket     = aws_s3_bucket.artifacts.id
  depends_on = [aws_s3_bucket_versioning.artifacts]
  rule {
    id     = "evidence-packs-expire"
    status = "Enabled"
    filter { prefix = "evidence/" }
    expiration { days = 90 }
    noncurrent_version_expiration { noncurrent_days = 1 }
  }
  rule {
    id     = "old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration { noncurrent_days = var.anchor_retention_days + 1 }
    abort_incomplete_multipart_upload { days_after_initiation = 1 }
  }
}

resource "aws_s3_bucket_policy" "artifacts_tls" {
  bucket = aws_s3_bucket.artifacts.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.artifacts]
}

# ---------------------------------------------------------------- SSM (standard, free)

resource "random_password" "pii_key" {
  length  = 48
  special = false
}

resource "aws_ssm_parameter" "pii_key" {
  name        = "/${var.prefix}/pii-hmac-key"
  description = "HMAC key for PII tokens in the audit log."
  type        = "SecureString" # AWS-managed aws/ssm key: free
  tier        = "Standard"
  value       = random_password.pii_key.result
}

resource "aws_ssm_parameter" "llm_key" {
  for_each    = toset(["groq", "gemini"])
  name        = "/${var.prefix}/${each.key}-api-key"
  description = "Free-tier ${each.key} API key for live LoanSathi runs. Set it yourself; Terraform won't overwrite it."
  type        = "SecureString"
  tier        = "Standard"
  value       = "unset"
  lifecycle { ignore_changes = [value] }
}
