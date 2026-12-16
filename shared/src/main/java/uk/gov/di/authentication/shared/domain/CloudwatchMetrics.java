package uk.gov.di.authentication.shared.domain;

public enum CloudwatchMetrics {
    AUTHENTICATION_SUCCESS("AuthenticationSuccess"),
    AUTHENTICATION_SUCCESS_NEW_ACCOUNT_BY_CLIENT("AuthenticationSuccessNewAccountByClient"),
    AUTHENTICATION_SUCCESS_EXISTING_ACCOUNT_BY_CLIENT(
            "AuthenticationSuccessExistingAccountByClient"),
    SIGN_IN_NEW_ACCOUNT_BY_CLIENT("SignInNewAccountByClient"),
    SIGN_IN_EXISTING_ACCOUNT_BY_CLIENT("SignInExistingAccountByClient"),
    LOGOUT_SUCCESS("LogoutSuccess"),
    EMAIL_CHECK_DURATION("EmailCheckDuration"),
    REAUTH_REQUESTED("ReauthRequested"),
    REAUTH_FAILED("ReauthFailed"),
    REAUTH_SUCCESS("ReauthSuccess"),
    MFA_RESET_HANDOFF("MfaResetHandoff"),
    ACCESS_TOKEN_SERVICE_INITIAL_QUERY_ATTEMPT("AccessTokenServiceInitialQueryAttempt"),
    ACCESS_TOKEN_SERVICE_INITIAL_QUERY_SUCCESS("AccessTokenServiceInitialQuerySuccess"),
    ACCESS_TOKEN_SERVICE_CONSISTENT_READ_QUERY_ATTEMPT(
            "AccessTokenServiceConsistentReadQueryAttempt"),
    ACCESS_TOKEN_SERVICE_CONSISTENT_READ_QUERY_SUCCESS(
            "AccessTokenServiceConsistentReadQueryAttemptSuccess"),
    USER_SUBMITTED_CREDENTIAL("UserSubmittedCredential"),
    MFA_RESET_IPV_RESPONSE("MfaResetIpvResponse"),
    MFA_RESET_AUTHORISATION_ERROR("ReverifyAuthorisationError"),
    SMS_NOTIFICATION_SENT("SmsNotificationSent"),
    SMS_RESEND_REQUESTED("SmsResendRequested"),
    EMAIL_NOTIFICATION_SENT("EmailNotificationSent"),
    SMS_NOTIFICATION_ERROR("SmsNotificationError"),
    EMAIL_NOTIFICATION_ERROR("EmailNotificationError"),
    SMS_LIMIT_EXCEEDED("SmsLimitExceeded"),
    INTERNATIONAL_SMS_SENT("InternationalSmsSent"),
    DOMESTIC_SMS_SENT("DomesticSmsSent"),
    FORCED_MFA_RESET_INITIATED("ForcedMfaResetInitiated"),
    FORCED_MFA_RESET_COMPLETED("ForcedMfaResetCompleted"),
    PASSKEY_VERIFICATION_SUCCESSFUL("PasskeyVerificationSuccessful"),
    PASSKEY_VERIFICATION_FAILED("PasskeyVerificationFailed"),
    PASSKEY_AUTHENTICATION_SUCCESSFUL("PasskeyAuthenticationSuccessful"),
    PASSKEY_AUTHENTICATION_GENERATED("PasskeyAuthenticationGenerated"),
    PASSKEY_AUTHENTICATION_GENERATION_FAILED("PasskeyAuthenticationGenerationFailed"),
    PASSKEY_AUTHENTICATION_REQUESTED("PasskeyAuthenticationRequested"),
    AMC_AUTHORISATION_REQUESTED("AMCAuthorisationRequested"),
    AMC_FAILURE_REQUESTING_AUTHORISATION("AMCFailureRequestingAuthorisation"),
    AMC_AUTHORISATION_RECEIVED("AMCAuthorisationReceived"),
    AMC_FAILURE_GETTING_AUTHORISATION("AMCFailureGettingAuthorisation"),
    PASSKEY_DELETION_SUCCESSFUL("PasskeyDeletionSuccessful"),
    PASSKEY_DELETION_FAILED("PasskeyDeletionFailed"),
    SELF_SERVE_ACCOUNT_DELETION_SUCCESSFUL("SelfServeAccountDeletionSuccessful"),
    SELF_SERVE_ACCOUNT_DELETION_FAILED("SelfServeAccountDeletionFailed"),
    PASSWORD_REHASH_COMPLETED("PasswordRehashCompleted"),
    CORRECT_PASSWORD_ENTERED("CorrectPasswordEntered"),
    INCORRECT_PASSWORD_ENTERED("IncorrectPasswordEntered"),
    LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_PASSWORDS("LockedOutTooManyIncorrectPasswords"),
    LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_MFA_CODES("LockedOutTooManyIncorrectMfaCodes"),
    PASSWORD_RESET_SUCCESSFULLY("PasswordResetSuccessfully"),
    CORRECT_EMAIL_CODE_ENTERED("CorrectEmailCodeEntered"),
    INCORRECT_EMAIL_CODE_ENTERED("IncorrectEmailCodeEntered"),
    CORRECT_MFA_CODE_ENTERED("CorrectMfaCodeEntered"),
    INCORRECT_MFA_CODE_ENTERED("IncorrectMfaCodeEntered"),
    ACCOUNT_PARTIALLY_CREATED("AccountPartiallyCreated"),
    AUTH_CODE_ISSUED("AuthCodeIssued"),
    ENHANCED_AUTH_CODE_BLOCKED("EnhancedAuthCodeBlocked"),
    GUARDRAIL_PREVENTED_INACTIVE_ACCOUNT_DELETION("GuardrailPreventedInactiveAccountDeletion"),
    AUTH_CODE_PROTECTION_OVERRIDE("AuthCodeProtectionOverride"),
    LOCKED_FOR_SENDING_TOO_MANY_SMS_CODES("LockedForSendingTooManySmsCodes");

    private String value;

    CloudwatchMetrics(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }
}
