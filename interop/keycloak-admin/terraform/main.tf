# A small configuration for the keycloak/keycloak Terraform provider:
# a realm with a confidential client, a realm role, a client role, a
# group tree and a user with roles and group membership; realm fields
# Hekatekey keeps as written, events config, a client scope and the
# realm's and the client's optional scopes.
#
# terraform apply -var url=... -var username=... -var password=... -var realm=...

terraform {
  required_providers {
    keycloak = {
      source  = "keycloak/keycloak"
      version = ">= 5.0.0"
    }
  }
}

variable "url" { type = string }
variable "username" { type = string }
variable "password" {
  type      = string
  sensitive = true
}
variable "realm" { type = string }

provider "keycloak" {
  client_id = "admin-cli"
  username  = var.username
  password  = var.password
  url       = var.url
  realm     = "master"
}

resource "keycloak_realm" "realm" {
  realm        = var.realm
  enabled      = true
  display_name = "Terraform Realm"

  # What Hekatekey does and reports: refresh tokens rotate on every use and
  # a refresh family has an absolute lifetime. Declared so a plan after
  # apply is empty.
  revoke_refresh_token                 = true
  offline_session_max_lifespan_enabled = true

  # Not modelled by Hekatekey: kept with the realm and read back.
  attributes = {
    tf = "yes"
  }
}

resource "keycloak_realm_events" "events" {
  realm_id                     = keycloak_realm.realm.id
  events_enabled               = true
  admin_events_enabled         = true
  admin_events_details_enabled = false
  events_listeners             = ["jboss-logging"]
}

resource "keycloak_openid_client_scope" "reports" {
  realm_id               = keycloak_realm.realm.id
  name                   = "tf-reports"
  description            = "Reports"
  include_in_token_scope = true
}

resource "keycloak_openid_user_attribute_protocol_mapper" "department" {
  realm_id        = keycloak_realm.realm.id
  client_scope_id = keycloak_openid_client_scope.reports.id
  name            = "tf-department"
  user_attribute  = "department"
  claim_name      = "company.department"
}

resource "keycloak_openid_audience_protocol_mapper" "audience" {
  realm_id                 = keycloak_realm.realm.id
  client_id                = keycloak_openid_client.app.id
  name                     = "tf-audience"
  included_custom_audience = "https://api.example.test"
}

resource "keycloak_openid_group_membership_protocol_mapper" "groups" {
  realm_id   = keycloak_realm.realm.id
  client_id  = keycloak_openid_client.app.id
  name       = "tf-groups"
  claim_name = "groups"
}

resource "keycloak_openid_user_realm_role_protocol_mapper" "roles" {
  realm_id    = keycloak_realm.realm.id
  client_id   = keycloak_openid_client.app.id
  name        = "tf-roles"
  claim_name  = "roles"
  multivalued = true
}

resource "keycloak_openid_hardcoded_claim_protocol_mapper" "tier" {
  realm_id         = keycloak_realm.realm.id
  client_id        = keycloak_openid_client.app.id
  name             = "tf-tier"
  claim_name       = "tier"
  claim_value      = "3"
  claim_value_type = "int"
}

locals {
  # A new realm's default scopes (Keycloak's and Hekatekey's), and its
  # optional ones plus tf-reports.
  default_scopes = ["acr", "basic", "email", "profile", "roles", "web-origins"]
  optional_scopes = [
    "address",
    "phone",
    "offline_access",
    "microprofile-jwt",
    "organization",
    keycloak_openid_client_scope.reports.name,
  ]
}

resource "keycloak_client_scope_assignments" "realm" {
  realm_id        = keycloak_realm.realm.id
  default_scopes  = local.default_scopes
  optional_scopes = local.optional_scopes
}

resource "keycloak_client_scope_assignments" "app" {
  realm_id        = keycloak_realm.realm.id
  client_id       = keycloak_openid_client.app.id
  default_scopes  = local.default_scopes
  optional_scopes = local.optional_scopes
}

resource "keycloak_openid_client" "app" {
  realm_id                 = keycloak_realm.realm.id
  client_id                = "${var.realm}-app"
  name                     = "Terraform App"
  access_type              = "CONFIDENTIAL"
  standard_flow_enabled    = true
  service_accounts_enabled = true
  full_scope_allowed       = false
  valid_redirect_uris      = ["https://tf.example.test/callback"]
  web_origins              = ["https://tf.example.test"]
  client_secret            = "terraform-secret-0123456789abcdef01234567"
}

resource "keycloak_role" "reader" {
  realm_id    = keycloak_realm.realm.id
  name        = "tf-reader"
  description = "Reads"
}

resource "keycloak_generic_role_mapper" "reports_reader" {
  realm_id        = keycloak_realm.realm.id
  client_scope_id = keycloak_openid_client_scope.reports.id
  role_id         = keycloak_role.reader.id
}

resource "keycloak_generic_role_mapper" "app_editor" {
  realm_id  = keycloak_realm.realm.id
  client_id = keycloak_openid_client.app.id
  role_id   = keycloak_role.editor.id
}

resource "keycloak_role" "app_admin" {
  realm_id  = keycloak_realm.realm.id
  client_id = keycloak_openid_client.app.id
  name      = "tf-app-admin"
}

resource "keycloak_role" "editor" {
  realm_id        = keycloak_realm.realm.id
  name            = "tf-editor"
  composite_roles = [keycloak_role.reader.id]
}

resource "keycloak_group" "parent" {
  realm_id = keycloak_realm.realm.id
  name     = "tf-staff"
}

resource "keycloak_group" "child" {
  realm_id  = keycloak_realm.realm.id
  parent_id = keycloak_group.parent.id
  name      = "tf-team"
}

resource "keycloak_group_roles" "parent_roles" {
  realm_id = keycloak_realm.realm.id
  group_id = keycloak_group.parent.id
  role_ids = [keycloak_role.reader.id]
}

resource "keycloak_user" "dave" {
  realm_id       = keycloak_realm.realm.id
  username       = "dave"
  email          = "dave@example.test"
  first_name     = "Dave"
  last_name      = "Bowman"
  enabled        = true
  email_verified = true

  initial_password {
    value     = "dave horse battery staple 5"
    temporary = false
  }
}

resource "keycloak_user_groups" "dave_groups" {
  realm_id  = keycloak_realm.realm.id
  user_id   = keycloak_user.dave.id
  group_ids = [keycloak_group.child.id]
}

resource "keycloak_user_roles" "dave_roles" {
  realm_id = keycloak_realm.realm.id
  user_id  = keycloak_user.dave.id
  role_ids = [keycloak_role.editor.id, keycloak_role.app_admin.id]
  # Keep the roles a new user already holds (Hekatekey's membership role,
  # Keycloak's default-roles-<realm>).
  exhaustive = false
}

output "client_uuid" { value = keycloak_openid_client.app.id }
output "user_id" { value = keycloak_user.dave.id }
output "child_path" { value = keycloak_group.child.path }
