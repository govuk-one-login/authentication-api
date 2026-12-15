package uk.gov.di.authentication.shared.domain;

import uk.gov.di.authentication.shared.entity.JourneyType;

import java.util.Map;

public enum CloudwatchMetricDimensions {
    ACCOUNT("Account"),
    ENVIRONMENT("Environment"),
    CLIENT("Client"),
    IS_TEST("IsTest"),
    REQUESTED_LEVEL_OF_CONFIDENCE("RequestedLevelOfConfidence"),
    MFA_REQUIRED("MfaRequired"),
    CLIENT_NAME("ClientName"),
    CREDENTIAL_TYPE("CredentialType"),
    JOURNEY_TYPE("JourneyType"),
    FAILURE_REASON("FailureReason"),
    IPV_RESPONSE("IpvResponse"),
    MFA_METHOD_TYPE("MfaMethodType"),
    MFA_METHOD_PRIORITY_IDENTIFIER("MfaMethodPriorityIdentifier"),
    APPLICATION("Application"),
    NOTIFICATION_TYPE("NotificationType"),
    COUNTRY("Country"),
    NOTIFICATION_HTTP_ERROR("NotificationHttpError"),
    SMS_DESTINATION_TYPE("SmsDestinationType"),
    LOG_GROUP("LogGroup"),
    SERVICE_TYPE("ServiceType"),
    SERVICE_NAME("ServiceName"),
    MFA_RESET_TYPE("MfaResetType"),
    PASSKEY_AUTHENTICATION_GENERATION_FAILURE_REASON(
            "PasskeyAuthenticationGenerationFailureReason"),
    AMC_JOURNEY_TYPE("AMCJourneyType"),
    AMC_AUTHORISATION_OVERALL_SUCCESS("AMCAuthorisationOverallSuccess"),
    AMC_SCOPE("AMCScope"),
    OLD_MEMORY("OldMemory"),
    OLD_ITERATIONS("OldIterations"),
    OLD_PARALLELISM("OldParallelism"),
    NEW_MEMORY("NewMemory"),
    NEW_ITERATIONS("NewIterations"),
    NEW_PARALLELISM("NewParallelism"),
    GUARDRAIL_TYPE("GuardrailType"),
    LOGIN_TYPE("LoginType"),
    LOCKED_ON_THIS_ATTEMPT("LockedOnThisAttempt");

    private String value;

    CloudwatchMetricDimensions(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static Map.Entry<String, String> environmentDimension(String environment) {
        return Map.entry(ENVIRONMENT.getValue(), environment);
    }

    public static Map.Entry<String, String> journeyTypeDimension(JourneyType journeyType) {
        return Map.entry(JOURNEY_TYPE.getValue(), journeyType.getValue());
    }
}
