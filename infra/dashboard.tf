# Static dashboard: private S3 bucket behind CloudFront (origin access control).
# CloudFront's always-free tier covers 1 TB and 10M requests a month.

resource "aws_s3_bucket" "dashboard" {
  bucket        = "${var.prefix}-dashboard-${random_id.suffix.hex}"
  force_destroy = true # only static files, rebuilt on every deploy
}

resource "aws_s3_bucket_public_access_block" "dashboard" {
  bucket                  = aws_s3_bucket.dashboard.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudfront_origin_access_control" "dashboard" {
  name                              = "${var.prefix}-dashboard"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_response_headers_policy" "dashboard" {
  name = "${var.prefix}-security-headers"
  security_headers_config {
    content_type_options { override = true }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "no-referrer"
      override        = true
    }
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      override                   = true
    }
    content_security_policy {
      content_security_policy = "default-src 'self'; connect-src 'self' https://*.lambda-url.${var.region}.on.aws https://*.amazoncognito.com; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://*.amazoncognito.com"
      override                = true
    }
  }
}

data "aws_cloudfront_cache_policy" "optimized" {
  name = "Managed-CachingOptimized"
}

resource "aws_cloudfront_distribution" "dashboard" {
  enabled             = true
  default_root_object = "index.html"
  price_class         = "PriceClass_200" # includes India edge locations
  comment             = "SutraGuard dashboard"

  origin {
    domain_name              = aws_s3_bucket.dashboard.bucket_regional_domain_name
    origin_id                = "dashboard"
    origin_access_control_id = aws_cloudfront_origin_access_control.dashboard.id
  }

  default_cache_behavior {
    target_origin_id           = "dashboard"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = data.aws_cloudfront_cache_policy.optimized.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.dashboard.id
    compress                   = true
  }

  restrictions {
    geo_restriction { restriction_type = "none" }
  }

  viewer_certificate { cloudfront_default_certificate = true }
}

data "aws_iam_policy_document" "dashboard_bucket" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.dashboard.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.dashboard.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "dashboard" {
  bucket     = aws_s3_bucket.dashboard.id
  policy     = data.aws_iam_policy_document.dashboard_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.dashboard]
}

locals {
  dashboard_files = {
    "index.html" = "text/html; charset=utf-8"
    "app.js"     = "text/javascript; charset=utf-8"
    "style.css"  = "text/css; charset=utf-8"
  }
}

resource "aws_s3_object" "dashboard" {
  for_each      = local.dashboard_files
  bucket        = aws_s3_bucket.dashboard.id
  key           = each.key
  source        = "${path.module}/../dashboard/${each.key}"
  etag          = filemd5("${path.module}/../dashboard/${each.key}")
  content_type  = each.value
  cache_control = "no-cache"
}

resource "aws_s3_object" "dashboard_config" {
  bucket        = aws_s3_bucket.dashboard.id
  key           = "config.js"
  content_type  = "text/javascript; charset=utf-8"
  cache_control = "no-cache"
  content = "window.SG_CONFIG = ${jsonencode({
    consoleUrl    = aws_lambda_function_url.fn["console"].function_url
    adminUrl      = aws_lambda_function_url.fn["admin"].function_url
    cognitoDomain = "https://${aws_cognito_user_pool_domain.main.domain}.auth.${var.region}.amazoncognito.com"
    clientId      = aws_cognito_user_pool_client.dashboard.id
    redirectUri   = "${local.dashboard_origin}/"
  })};\n"
}
