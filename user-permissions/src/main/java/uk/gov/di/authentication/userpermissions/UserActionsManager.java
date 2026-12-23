package uk.gov.di.authentication.userpermissions;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions;
import uk.gov.di.authentication.shared.domain.CloudwatchMetrics;
import uk.gov.di.authentication.shared.entity.AuthSessionItem;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CodeRequestType.SupportedCodeType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.CredentialTrustLevel;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.NotificationType;
import uk.gov.di.authentication.shared.entity.Result;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.services.AuthSessionService;
import uk.gov.di.authentication.shared.services.AuthenticationAttemptsService;
import uk.gov.di.authentication.shared.services.CloudwatchMetricsService;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.userpermissions.entity.InMemoryLockoutStateHolder;
import uk.gov.di.authentication.userpermissions.entity.PermissionContext;
import uk.gov.di.authentication.userpermissions.entity.TrackingError;

import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;

import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.environmentDimension;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.journeyTypeDimension;
import static uk.gov.di.authentication.shared.entity.NotificationType.RESET_PASSWORD_WITH_CODE;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_CHANGE_HOW_GET_SECURITY_CODES;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_EMAIL;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_REQUEST_BLOCKED_KEY_PREFIX;

public class UserActionsManager {

    private static final Logger LOG = LogManager.getLogger(UserActionsManager.class);

    private final ConfigurationService configurationService;
    private CodeStorageService codeStorageService;
    private AuthSessionService authSessionService;
    private AuthenticationAttemptsService authenticationAttemptsService;
    private CloudwatchMetricsService cloudwatchMetricsService;

    public UserActionsManager(ConfigurationService configurationService) {
        this.configurationService = configurationService;
    }

    public UserActionsManager(
            ConfigurationService configurationService,
            CodeStorageService codeStorageService,
            AuthSessionService authSessionService,
            CloudwatchMetricsService cloudwatchMetricsService) {
        this.configurationService = configurationService;
        this.codeStorageService = codeStorageService;
        this.authSessionService = authSessionService;
        this.cloudwatchMetricsService = cloudwatchMetricsService;
    }

    public UserActionsManager(
            ConfigurationService configurationService,
            CodeStorageService codeStorageService,
            AuthSessionService authSessionService,
            AuthenticationAttemptsService authenticationAttemptsService,
            CloudwatchMetricsService cloudwatchMetricsService) {
        this.configurationService = configurationService;
        this.codeStorageService = codeStorageService;
        this.authSessionService = authSessionService;
        this.authenticationAttemptsService = authenticationAttemptsService;
        this.cloudwatchMetricsService = cloudwatchMetricsService;
    }

    public Result<TrackingError, Void> incorrectEmailAddressReceived(
            JourneyType journeyType, PermissionContext permissionContext) {
        if (journeyType == JourneyType.REAUTHENTICATION) {
            try {

                String identifier =
                        permissionContext.internalSubjectId() != null
                                ? permissionContext.internalSubjectId()
                                : permissionContext.rpPairwiseId();
                getAuthenticationAttemptsService()
                        .createOrIncrementCount(
                                identifier,
                                NowHelper.nowPlus(
                                                configurationService.getReauthEnterEmailCountTTL(),
                                                ChronoUnit.SECONDS)
                                        .toInstant()
                                        .getEpochSecond(),
                                JourneyType.REAUTHENTICATION,
                                CountType.ENTER_EMAIL);
            } catch (RuntimeException e) {
                LOG.error(
                        "Failed to store incorrect email count in AuthenticationAttemptsService",
                        e);
                return Result.failure(TrackingError.STORAGE_SERVICE_ERROR);
            }
        }

        return Result.success(null);
    }

    public Result<TrackingError, Void> sentEmailOtpNotification(
            JourneyType journeyType, PermissionContext permissionContext) {

        if (journeyType == JourneyType.PASSWORD_RESET) {
            var updatedSession = permissionContext.authSessionItem().incrementPasswordResetCount();
            getAuthSessionService().updateSession(updatedSession);

            var authSessionPasswordResetCount = updatedSession.getPasswordResetCount();
            incrementCodeRequestCountInAuthenticationAttempts(
                    permissionContext, journeyType, CountType.REQUEST_PASSWORD_RESET_CODE);
            var authenticationAttemptsPasswordResetCount =
                    getCodeRequestCountFromAuthenticationAttempts(
                            permissionContext, journeyType, CountType.REQUEST_PASSWORD_RESET_CODE);
            if (authenticationAttemptsPasswordResetCount.isPresent()) {
                LOG.info(
                        "Password reset email request count consistency: journey type: {}, auth session count: {}, authentication attempts count: {}, match: {}, is_smoke_test: {}",
                        journeyType,
                        authSessionPasswordResetCount,
                        authenticationAttemptsPasswordResetCount.get(),
                        authSessionPasswordResetCount
                                == authenticationAttemptsPasswordResetCount.get(),
                        permissionContext.authSessionItem().getIsSmokeTest());
            }

            if (authSessionPasswordResetCount >= configurationService.getCodeMaxRetries()) {
                blockAndResetForEmail(
                        permissionContext.emailAddress(),
                        RESET_PASSWORD_WITH_CODE,
                        journeyType,
                        updatedSession.resetPasswordResetCount());
            }
            return Result.success(null);
        }

        var notificationType =
                switch (journeyType) {
                    case REGISTRATION -> VERIFY_EMAIL;
                    case ACCOUNT_RECOVERY -> VERIFY_CHANGE_HOW_GET_SECURITY_CODES;
                    default -> null;
                };

        if (notificationType == null) {
            return Result.success(null);
        }

        var updatedSession =
                permissionContext
                        .authSessionItem()
                        .incrementCodeRequestCount(notificationType, journeyType);
        getAuthSessionService().updateSession(updatedSession);

        var authSessionEmailCodeRequestCount =
                updatedSession.getCodeRequestCount(notificationType, journeyType);

        incrementCodeRequestCountInAuthenticationAttempts(
                permissionContext, journeyType, CountType.REQUEST_EMAIL_CODE);
        var authenticationAttemptsEmailCodeRequestCount =
                getCodeRequestCountFromAuthenticationAttempts(
                        permissionContext, journeyType, CountType.REQUEST_EMAIL_CODE);

        if (authenticationAttemptsEmailCodeRequestCount.isPresent()) {
            LOG.info(
                    "Email Code request count consistency: journey type: {}, auth session count: {}, authentication attempts count: {}, match: {}, is_smoke_test: {}",
                    journeyType,
                    authSessionEmailCodeRequestCount,
                    authenticationAttemptsEmailCodeRequestCount.get(),
                    authSessionEmailCodeRequestCount
                            == authenticationAttemptsEmailCodeRequestCount.get(),
                    permissionContext.authSessionItem().getIsSmokeTest());
        }

        if (authSessionEmailCodeRequestCount >= configurationService.getCodeMaxRetries()) {
            blockAndResetForEmail(
                    permissionContext.emailAddress(),
                    notificationType,
                    journeyType,
                    updatedSession.resetCodeRequestCount(notificationType, journeyType));
        }

        return Result.success(null);
    }

    private void blockAndResetForEmail(
            String email,
            NotificationType notificationType,
            JourneyType journeyType,
            AuthSessionItem resetSession) {
        var codeRequestType = CodeRequestType.getCodeRequestType(notificationType, journeyType);
        LOG.info("Setting block for email as user has requested too many OTPs");
        getCodeStorageService()
                .saveBlockedForEmail(
                        email,
                        CODE_REQUEST_BLOCKED_KEY_PREFIX + codeRequestType,
                        configurationService.getLockoutDuration());
        getAuthSessionService().updateSession(resetSession);
    }

    public Result<TrackingError, Void> incorrectEmailOtpReceived() {
        return Result.success(null);
    }

    public Result<TrackingError, Void> correctEmailOtpReceived() {
        return Result.success(null);
    }

    public Result<TrackingError, Void> incorrectPasswordReceived(
            JourneyType journeyType, PermissionContext permissionContext) {
        var metricDimensions =
                Map.ofEntries(
                        environmentDimension(configurationService.getEnvironment()),
                        CloudwatchMetricDimensions.journeyTypeDimension(journeyType));
        getCloudwatchMetricsService()
                .incrementCounter(CloudwatchMetrics.INCORRECT_PASSWORD_ENTERED, metricDimensions);
        if (journeyType.equals(JourneyType.REAUTHENTICATION)) {
            getAuthenticationAttemptsService()
                    .createOrIncrementCount(
                            permissionContext.internalSubjectId(),
                            NowHelper.nowPlus(
                                            configurationService.getReauthEnterPasswordCountTTL(),
                                            ChronoUnit.SECONDS)
                                    .toInstant()
                                    .getEpochSecond(),
                            journeyType,
                            CountType.ENTER_PASSWORD);
        } else {
            var updatedCount =
                    getCodeStorageService()
                            .increaseIncorrectPasswordCount(permissionContext.emailAddress());
            if (updatedCount >= configurationService.getMaxPasswordRetries()) {
                LOG.info("User has now exceeded max password retries, setting block");
                getCodeStorageService()
                        .saveBlockedForEmail(
                                permissionContext.emailAddress(),
                                CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX
                                        + JourneyType.PASSWORD_RESET,
                                configurationService.getLockoutDuration());

                getCodeStorageService()
                        .deleteIncorrectPasswordCount(permissionContext.emailAddress());

                getCloudwatchMetricsService()
                        .incrementCounter(
                                CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_PASSWORDS,
                                metricDimensions);
            }
        }

        return Result.success(null);
    }

    public Result<TrackingError, Void> createdPassword(PermissionContext permissionContext) {
        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithPassword(true);
        getAuthSessionService().updateSession(updatedSession);
        getCloudwatchMetricsService()
                .incrementCounter(
                        CloudwatchMetrics.ACCOUNT_PARTIALLY_CREATED,
                        Map.ofEntries(environmentDimension(configurationService.getEnvironment())));
        return Result.success(null);
    }

    public Result<TrackingError, Void> correctPasswordReceived(
            PermissionContext permissionContext, JourneyType journeyType) {
        var metricDimensions =
                Map.ofEntries(
                        environmentDimension(configurationService.getEnvironment()),
                        journeyTypeDimension(journeyType));
        getCloudwatchMetricsService()
                .incrementCounter(CloudwatchMetrics.CORRECT_PASSWORD_ENTERED, metricDimensions);
        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithPassword(true);
        getAuthSessionService().updateSession(updatedSession);
        return Result.success(null);
    }

    public Result<TrackingError, Void> passwordReset(
            JourneyType journeyType, PermissionContext permissionContext) {
        getCodeStorageService().deleteIncorrectPasswordCount(permissionContext.emailAddress());

        String codeBlockedKeyPrefix = CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX + journeyType;
        getCodeStorageService()
                .deleteBlockForEmail(permissionContext.emailAddress(), codeBlockedKeyPrefix);

        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithPassword(true);
        getAuthSessionService().updateSession(updatedSession);

        getCloudwatchMetricsService()
                .incrementCounter(
                        CloudwatchMetrics.PASSWORD_RESET_SUCCESSFULLY,
                        Map.ofEntries(
                                environmentDimension(configurationService.getEnvironment()),
                                journeyTypeDimension(journeyType)));

        return Result.success(null);
    }

    public Result<TrackingError, Void> sentSmsOtpNotification(
            JourneyType journeyType, PermissionContext permissionContext) {
        return sentSmsOtpNotification(journeyType, permissionContext, null);
    }

    public Result<TrackingError, Void> sentSmsOtpNotification(
            JourneyType journeyType,
            PermissionContext permissionContext,
            InMemoryLockoutStateHolder lockoutStateHolder) {
        var codeRequestType =
                CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
        var updatedSession =
                permissionContext.authSessionItem().incrementCodeRequestCount(codeRequestType);
        getAuthSessionService().updateSession(updatedSession);

        var authSessionCodeRequestCount = updatedSession.getCodeRequestCount(codeRequestType);

        if (authSessionCodeRequestCount > 1) {
            var dimensions =
                    Map.ofEntries(
                            environmentDimension(configurationService.getEnvironment()),
                            CloudwatchMetricDimensions.journeyTypeDimension(journeyType),
                            Map.entry("SendCount", String.valueOf(authSessionCodeRequestCount)));
            getCloudwatchMetricsService()
                    .incrementCounter(CloudwatchMetrics.SMS_RESEND_REQUESTED, dimensions);
        }

        incrementCodeRequestCountInAuthenticationAttempts(
                permissionContext, journeyType, CountType.REQUEST_SMS_CODE);
        var authenticationAttemptsCodeRequestCount =
                getCodeRequestCountFromAuthenticationAttempts(
                        permissionContext, journeyType, CountType.REQUEST_SMS_CODE);

        if (authenticationAttemptsCodeRequestCount.isPresent()) {
            LOG.info(
                    "SMS Code request count consistency: journey type: {}, auth session count: {}, authentication attempts count: {}, match: {}, is_smoke_test: {}",
                    journeyType,
                    authSessionCodeRequestCount,
                    authenticationAttemptsCodeRequestCount.get(),
                    authSessionCodeRequestCount == authenticationAttemptsCodeRequestCount.get(),
                    permissionContext.authSessionItem().getIsSmokeTest());
        }

        if (authSessionCodeRequestCount >= configurationService.getCodeMaxRetries()) {
            var blockPrefix = CODE_REQUEST_BLOCKED_KEY_PREFIX + codeRequestType;

            boolean shouldRecordBlock = journeyType != JourneyType.REAUTHENTICATION;

            if (shouldRecordBlock) {
                LOG.info("Setting block for email as user has requested too many SMS OTPs");
                getCodeStorageService()
                        .saveBlockedForEmail(
                                permissionContext.emailAddress(),
                                blockPrefix,
                                configurationService.getLockoutDuration());
            } else if (lockoutStateHolder != null) {
                lockoutStateHolder.setReauthSmsOtpLimitExceeded();
            }

            getAuthSessionService()
                    .updateSession(updatedSession.resetCodeRequestCount(codeRequestType));
        }

        return Result.success(null);
    }

    private void incrementCodeRequestCountInAuthenticationAttempts(
            PermissionContext permissionContext, JourneyType journeyType, CountType countType) {
        try {
            var authenticationAttemptsService = getAuthenticationAttemptsService();
            authenticationAttemptsService.createOrIncrementCount(
                    permissionContext.emailAddress(),
                    NowHelper.nowPlus(
                                    configurationService.getCodeRequestCountTTL(),
                                    ChronoUnit.SECONDS)
                            .toInstant()
                            .getEpochSecond(),
                    journeyType,
                    countType);
        } catch (RuntimeException e) {
            LOG.error(
                    "Failed to store incremented request count in AuthenticationAttemptsService",
                    e);
        }
    }

    private Optional<Integer> getCodeRequestCountFromAuthenticationAttempts(
            PermissionContext permissionContext, JourneyType journeyType, CountType countType) {
        try {
            var authenticationAttemptsService = getAuthenticationAttemptsService();
            var count =
                    authenticationAttemptsService.getCount(
                            permissionContext.emailAddress(), journeyType, countType);
            LOG.info(
                    "Retrieved code request count from AuthenticationAttemptsService: {} journey type: {} count type: {}",
                    count,
                    journeyType,
                    countType.getValue());
            return Optional.of(count);
        } catch (RuntimeException e) {
            LOG.error(
                    "Failed to retrieve code request count from AuthenticationAttemptsService", e);
        }
        return Optional.empty();
    }

    public Result<TrackingError, Void> incorrectSmsOtpReceived(
            JourneyType journeyType, PermissionContext permissionContext) {
        return Result.success(null);
    }

    public Result<TrackingError, Void> correctSmsOtpReceived(
            PermissionContext permissionContext, JourneyType journeyType) {
        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithMfa(true);
        getAuthSessionService().updateSession(updatedSession);
        emitCorrectMfaCodeMetric(MFAMethodType.SMS, journeyType);
        return Result.success(null);
    }

    public Result<TrackingError, Void> incorrectAuthAppOtpReceived() {
        return Result.success(null);
    }

    public Result<TrackingError, Void> correctAuthAppOtpReceived(
            PermissionContext permissionContext, JourneyType journeyType) {
        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithMfa(true);
        getAuthSessionService().updateSession(updatedSession);
        emitCorrectMfaCodeMetric(MFAMethodType.AUTH_APP, journeyType);
        return Result.success(null);
    }

    private void emitCorrectMfaCodeMetric(MFAMethodType mfaMethodType, JourneyType journeyType) {
        var metricDimensions =
                Map.ofEntries(
                        environmentDimension(configurationService.getEnvironment()),
                        journeyTypeDimension(journeyType),
                        Map.entry(
                                CloudwatchMetricDimensions.MFA_METHOD_TYPE.getValue(),
                                mfaMethodType.getValue()));
        getCloudwatchMetricsService()
                .incrementCounter(CloudwatchMetrics.CORRECT_MFA_CODE_ENTERED, metricDimensions);
    }

    public Result<TrackingError, Void> correctPasskeyReceived(PermissionContext permissionContext) {
        var updatedSession =
                permissionContext
                        .authSessionItem()
                        .withHasVerifiedWithPasskey(true)
                        .withAchievedCredentialStrength(CredentialTrustLevel.MEDIUM_LEVEL);
        getAuthSessionService().updateSession(updatedSession);
        return Result.success(null);
    }

    public Result<TrackingError, Void> incorrectPasskeyReceived(
            PermissionContext permissionContext) {
        var updatedSession = permissionContext.authSessionItem().withHasVerifiedWithPasskey(false);
        getAuthSessionService().updateSession(updatedSession);
        return Result.success(null);
    }

    public Result<TrackingError, Void> correctEmailOtpEnteredForPasswordReset(
            PermissionContext permissionContext, String email) {
        var updatedSession =
                permissionContext.authSessionItem().withResetPasswordEmailCodeVerified(email);
        getAuthSessionService().updateSession(updatedSession);
        var metricDimensions =
                Map.ofEntries(
                        environmentDimension(configurationService.getEnvironment()),
                        journeyTypeDimension(JourneyType.PASSWORD_RESET));
        getCloudwatchMetricsService()
                .incrementCounter(CloudwatchMetrics.CORRECT_EMAIL_CODE_ENTERED, metricDimensions);
        return Result.emptySuccess();
    }

    public Result<TrackingError, Void> successfulIdentityVerification(
            PermissionContext permissionContext, String email) {
        var updatedSession =
                permissionContext.authSessionItem().withRecordedEmailForIdentityVerification(email);
        getAuthSessionService().updateSession(updatedSession);
        return Result.emptySuccess();
    }

    public Result<TrackingError, Void> unsuccessfulIdentityVerification(
            PermissionContext permissionContext) {
        var updatedSession =
                permissionContext.authSessionItem().withRecordedEmailForIdentityVerification(null);
        getAuthSessionService().updateSession(updatedSession);
        return Result.emptySuccess();
    }

    public Result<TrackingError, Void> incorrectEmailOtpEnteredForPasswordReset(
            PermissionContext permissionContext) {
        var updatedSession =
                permissionContext.authSessionItem().withResetPasswordEmailCodeVerified(null);
        getAuthSessionService().updateSession(updatedSession);
        var metricDimensions =
                Map.ofEntries(
                        environmentDimension(configurationService.getEnvironment()),
                        journeyTypeDimension(JourneyType.PASSWORD_RESET));
        getCloudwatchMetricsService()
                .incrementCounter(CloudwatchMetrics.INCORRECT_EMAIL_CODE_ENTERED, metricDimensions);
        return Result.emptySuccess();
    }

    private AuthenticationAttemptsService getAuthenticationAttemptsService() {
        if (authenticationAttemptsService == null) {
            authenticationAttemptsService = new AuthenticationAttemptsService(configurationService);
        }
        return authenticationAttemptsService;
    }

    private CodeStorageService getCodeStorageService() {
        if (codeStorageService == null) {
            codeStorageService = new CodeStorageService(configurationService);
        }
        return codeStorageService;
    }

    private AuthSessionService getAuthSessionService() {
        if (authSessionService == null) {
            authSessionService = new AuthSessionService(configurationService);
        }
        return authSessionService;
    }

    private CloudwatchMetricsService getCloudwatchMetricsService() {
        if (cloudwatchMetricsService == null) {
            cloudwatchMetricsService = new CloudwatchMetricsService(configurationService);
        }
        return cloudwatchMetricsService;
    }
}
