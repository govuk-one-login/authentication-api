common_state_bucket = "digital-identity-dev-tfstate"

# URIs
internal_sector_uri   = "https://identity.integration.account.gov.uk"
access_token_jwks_url = "https://oidc.integration.account.gov.uk/.well-known/jwks.json"

# Sizing
redis_node_size        = "cache.t2.small"
lambda_min_concurrency = 0

# App-specific
openapi_spec_filename = "openapi_v2.yaml"

# Feature flags
mfa_method_management_api_enabled            = true
ais_call_in_authenticate_enabled             = true
account_management_international_sms_enabled = false
test_signing_key_enabled                     = false

# Logging
logging_endpoint_arns = []

# FMS
am_api_fms_tag_value = "accountmanagementint"

#Vpc endpoint IDs
# di-account-integration, di-account-components-integration
home_vpc_endpoint_id = ["vpce-0e594accb3d775457", "vpce-00865f4c00dcdbb83"]

# CIDR blocks
new_auth_privatesub_cidr_blocks   = ["10.6.10.0/23", "10.6.12.0/23", "10.6.14.0/23"]
new_auth_protectedsub_cidr_blocks = ["10.6.4.0/23", "10.6.6.0/23", "10.6.8.0/23"]

# CIDR blocks Spoke Vpc
new_auth_spoke_privatesub_cidr_blocks   = ["10.1.198.0/23", "10.1.200.0/23", "10.1.202.0/23"]
new_auth_spoke_protectedsub_cidr_blocks = ["10.1.204.0/23", "10.1.206.0/23", "10.1.208.0/23"]
