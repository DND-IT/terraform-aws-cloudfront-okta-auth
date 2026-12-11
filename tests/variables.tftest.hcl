mock_provider "aws" {
  override_data {
    target = data.aws_region.current
    values = {
      region = "eu-central-1"
    }
  }

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "123456789012"
    }
  }
}

variables {
  okta_client_id     = "0oa123"
  okta_client_secret = "secret"
  okta_issuer        = "https://acme.okta.com"
}

run "rejects_http_issuer" {
  command = plan

  variables {
    okta_issuer = "http://acme.okta.com"
  }

  expect_failures = [var.okta_issuer]
}

run "rejects_trailing_slash" {
  command = plan

  variables {
    okta_issuer = "https://acme.okta.com/"
  }

  expect_failures = [var.okta_issuer]
}

run "rejects_non_oauth2_path" {
  command = plan

  variables {
    okta_issuer = "https://acme.okta.com/foo"
  }

  expect_failures = [var.okta_issuer]
}

run "rejects_empty_client_id" {
  command = plan

  variables {
    okta_client_id = ""
  }

  expect_failures = [var.okta_client_id]
}

run "rejects_non_integer_secret_version" {
  command = plan

  variables {
    okta_client_secret_version = 1.5
  }

  expect_failures = [var.okta_client_secret_version]
}

run "rejects_long_name" {
  command = plan

  variables {
    name = "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcde"
  }

  expect_failures = [var.name]
}

run "rejects_short_session_ttl" {
  command = plan

  variables {
    session_ttl_seconds = 60
  }

  expect_failures = [var.session_ttl_seconds]
}

run "rejects_rewrite_without_function" {
  command = plan

  variables {
    viewer_request_rewrite = "request.uri = '/x';"
  }

  expect_failures = [var.viewer_request_rewrite]
}

run "rejects_a_groups_table_that_is_not_an_arn" {
  command = plan

  variables {
    groups_table_arn = "user-groups"
  }

  expect_failures = [var.groups_table_arn]
}

run "rejects_both_okta_issuer_and_cognito" {
  command = plan

  variables {
    cognito = {
      issuer = "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_AbC123"
      domain = "auth.example.com"
    }
  }

  expect_failures = [var.cognito]
}

run "rejects_neither_okta_issuer_nor_cognito" {
  command = plan

  variables {
    okta_issuer = null
  }

  expect_failures = [var.cognito]
}

run "rejects_a_cognito_issuer_that_is_not_a_pool" {
  command = plan

  variables {
    okta_issuer = null
    cognito = {
      issuer = "https://auth.example.com"
      domain = "auth.example.com"
    }
  }

  expect_failures = [var.cognito]
}

run "rejects_a_cognito_domain_with_a_scheme" {
  command = plan

  variables {
    okta_issuer = null
    cognito = {
      issuer = "https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_AbC123"
      domain = "https://auth.example.com"
    }
  }

  expect_failures = [var.cognito]
}
