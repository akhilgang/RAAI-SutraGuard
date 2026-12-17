# Cognito Lite tier: free up to 10,000 monthly active users. Only an admin can create
# accounts (no self sign-up). Group membership decides what a person can do.

resource "aws_cognito_user_pool" "main" {
  name                     = var.prefix
  user_pool_tier           = "LITE"
  deletion_protection      = "INACTIVE"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  mfa_configuration        = "OPTIONAL"
  software_token_mfa_configuration { enabled = true } # TOTP apps: free

  admin_create_user_config { allow_admin_create_user_only = true }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = false
    temporary_password_validity_days = 3
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }
}

resource "aws_cognito_user_group" "role" {
  for_each     = toset(["admin", "credit_officer", "senior_credit_officer", "customer_comms_reviewer"])
  name         = each.key
  user_pool_id = aws_cognito_user_pool.main.id
  description  = each.key == "admin" ? "Kill switch, drills, incidents" : "Reviewer role from the agent policy"
}

resource "aws_cognito_user_pool_domain" "main" {
  domain       = "${var.prefix}-${random_id.suffix.hex}"
  user_pool_id = aws_cognito_user_pool.main.id
}

resource "aws_cognito_user_pool_client" "dashboard" {
  name                                 = "dashboard"
  user_pool_id                         = aws_cognito_user_pool.main.id
  generate_secret                      = false # browser app: authorization code + PKCE
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = ["${local.dashboard_origin}/"]
  logout_urls                          = ["${local.dashboard_origin}/"]
  access_token_validity                = 60
  id_token_validity                    = 60
  refresh_token_validity               = 1
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
  prevent_user_existence_errors = "ENABLED"
  explicit_auth_flows           = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"]
}
