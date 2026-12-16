package uk.gov.di.authentication.frontendapi.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import uk.gov.di.audit.AuditContext;
import uk.gov.di.authentication.auditevents.entity.AuthCodeVerified;
import uk.gov.di.authentication.auditevents.entity.ComponentId;
import uk.gov.di.authentication.auditevents.services.StructuredAuditService;
import uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent;
import uk.gov.di.authentication.frontendapi.entity.ReauthFailureReasons;
import uk.gov.di.authentication.frontendapi.entity.VerifyCodeRequest;
import uk.gov.di.authentication.frontendapi.helpers.ForcedMfaResetHelper;
import uk.gov.di.authentication.frontendapi.helpers.ReauthMetadataBuilder;
import uk.gov.di.authentication.frontendapi.helpers.SessionHelper;
import uk.gov.di.authentication.shared.domain.AuditableEvent;
import uk.gov.di.authentication.shared.domain.CloudwatchMetrics;
import uk.gov.di.authentication.shared.entity.AuthSessionItem;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.NotificationType;
import uk.gov.di.authentication.shared.entity.PriorityIdentifier;
import uk.gov.di.authentication.shared.entity.UserProfile;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.IpAddressHelper;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.helpers.PhoneNumberHelper;
import uk.gov.di.authentication.shared.helpers.ReauthAuthenticationAttemptsHelper;
import uk.gov.di.authentication.shared.helpers.TestUserHelper;
import uk.gov.di.authentication.shared.helpers.ValidationHelper;
import uk.gov.di.authentication.shared.lambda.BaseFrontendHandler;
import uk.gov.di.authentication.shared.services.AuditService;
import uk.gov.di.authentication.shared.services.AuthSessionService;
import uk.gov.di.authentication.shared.services.AuthenticationAttemptsService;
import uk.gov.di.authentication.shared.services.AuthenticationService;
import uk.gov.di.authentication.shared.services.CloudwatchMetricsService;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.shared.services.DynamoAccountModifiersService;
import uk.gov.di.authentication.shared.services.RedisConnectionService;
import uk.gov.di.authentication.shared.services.mfa.MFAMethodsService;
import uk.gov.di.authentication.shared.state.UserContext;
import uk.gov.di.authentication.userpermissions.UserActionsManager;
import uk.gov.di.authentication.userpermissions.entity.PermissionContext;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.util.Map.entry;
import static uk.gov.di.audit.AuditContext.auditContextFromUserContext;
import static uk.gov.di.authentication.frontendapi.helpers.ReauthMetadataBuilder.getReauthFailureReasonFromCountTypes;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_JOURNEY_TYPE;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_MFA_METHOD;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.ENVIRONMENT;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.FAILURE_REASON;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.MFA_METHOD_TYPE;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.environmentDimension;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.journeyTypeDimension;
import static uk.gov.di.authentication.shared.entity.CredentialTrustLevel.MEDIUM_LEVEL;
import static uk.gov.di.authentication.shared.entity.ErrorResponse.PHONE_NUMBER_NOT_REGISTERED;
import static uk.gov.di.authentication.shared.entity.JourneyType.PASSWORD_RESET_MFA;
import static uk.gov.di.authentication.shared.entity.JourneyType.REAUTHENTICATION;
import static uk.gov.di.authentication.shared.entity.JourneyType.SIGN_IN;
import static uk.gov.di.authentication.shared.entity.LevelOfConfidence.NONE;
import static uk.gov.di.authentication.shared.entity.NotificationType.MFA_SMS;
import static uk.gov.di.authentication.shared.entity.NotificationType.RESET_PASSWORD_WITH_CODE;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_CHANGE_HOW_GET_SECURITY_CODES;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_EMAIL;
import static uk.gov.di.authentication.shared.helpers.ApiGatewayResponseHelper.generateApiGatewayProxyErrorResponse;
import static uk.gov.di.authentication.shared.helpers.ApiGatewayResponseHelper.generateEmptySuccessApiGatewayResponse;
import static uk.gov.di.authentication.shared.helpers.PersistentIdHelper.extractPersistentIdFromHeaders;
import static uk.gov.di.authentication.shared.services.AuditService.MetadataPair.pair;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_REQUEST_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.shared.services.mfa.MFAMethodsService.getMfaMethodOrDefaultMfaMethod;
import static uk.gov.di.authentication.shared.services.mfa.MfaRetrieveFailureReason.UNEXPECTED_ERROR_CREATING_MFA_IDENTIFIER_FOR_NON_MIGRATED_AUTH_APP;
import static uk.gov.di.authentication.shared.services.mfa.MfaRetrieveFailureReason.USER_DOES_NOT_HAVE_ACCOUNT;

public class VerifyCodeHandler extends BaseFrontendHandler<VerifyCodeRequest>
        implements RequestHandler<APIGatewayProxyRequestEvent, APIGatewayProxyResponseEvent> {

    private static final Logger LOG = LogManager.getLogger(VerifyCodeHandler.class);

    private final CodeStorageService codeStorageService;
    private final AuditService auditService;
    private final CloudwatchMetricsService cloudwatchMetricsService;
    private final DynamoAccountModifiersService accountModifiersService;
    private final AuthenticationAttemptsService authenticationAttemptsService;
    private final MFAMethodsService mfaMethodsService;
    private final UserActionsManager userActionsManager;
    private final TestUserHelper testUserHelper;
    private final StructuredAuditService structuredAuditService;

    protected VerifyCodeHandler(
            ConfigurationService configurationService,
            AuthenticationService authenticationService,
            CodeStorageService codeStorageService,
            AuditService auditService,
            CloudwatchMetricsService cloudwatchMetricsService,
            DynamoAccountModifiersService accountModifiersService,
            AuthenticationAttemptsService authenticationAttemptsService,
            AuthSessionService authSessionService,
            MFAMethodsService mfaMethodsService,
            UserActionsManager userActionsManager,
            TestUserHelper testUserHelper,
            StructuredAuditService structuredAuditService) {
        super(
                VerifyCodeRequest.class,
                configurationService,
                authenticationService,
                authSessionService);
        this.codeStorageService = codeStorageService;
        this.auditService = auditService;
        this.cloudwatchMetricsService = cloudwatchMetricsService;
        this.accountModifiersService = accountModifiersService;
        this.authenticationAttemptsService = authenticationAttemptsService;
        this.mfaMethodsService = mfaMethodsService;
        this.userActionsManager = userActionsManager;
        this.testUserHelper = testUserHelper;
        this.structuredAuditService = structuredAuditService;
    }

    public VerifyCodeHandler() {
        this(ConfigurationService.getInstance());
    }

    public VerifyCodeHandler(ConfigurationService configurationService) {
        super(VerifyCodeRequest.class, configurationService);
        this.codeStorageService = new CodeStorageService(configurationService);
        this.auditService = new AuditService(configurationService);
        this.cloudwatchMetricsService = new CloudwatchMetricsService();
        this.accountModifiersService = new DynamoAccountModifiersService(configurationService);
        this.authenticationAttemptsService =
                new AuthenticationAttemptsService(configurationService);
        this.mfaMethodsService = new MFAMethodsService(configurationService);
        this.userActionsManager = new UserActionsManager(configurationService);
        this.testUserHelper = new TestUserHelper(configurationService);
        this.structuredAuditService = new StructuredAuditService(configurationService);
    }

    public VerifyCodeHandler(
            ConfigurationService configurationService, RedisConnectionService redis) {
        super(VerifyCodeRequest.class, configurationService);
        this.codeStorageService = new CodeStorageService(configurationService, redis);
        this.auditService = new AuditService(configurationService);
        this.cloudwatchMetricsService = new CloudwatchMetricsService();
        this.accountModifiersService = new DynamoAccountModifiersService(configurationService);
        this.authenticationAttemptsService =
                new AuthenticationAttemptsService(configurationService);
        this.mfaMethodsService = new MFAMethodsService(configurationService);
        this.userActionsManager = new UserActionsManager(configurationService);
        this.testUserHelper = new TestUserHelper(configurationService);
        this.structuredAuditService = new StructuredAuditService(configurationService);
    }

    @Override
    public APIGatewayProxyResponseEvent handleRequest(
            APIGatewayProxyRequestEvent input, Context context) {
        return super.handleRequest(input, context);
    }

    @Override
    public APIGatewayProxyResponseEvent handleRequestWithUserContext(
            APIGatewayProxyRequestEvent input,
            Context context,
            VerifyCodeRequest codeRequest,
            UserContext userContext) {
        LOG.info("VerifyCodeHandler called");

        AuthSessionItem authSession = userContext.authSessionItem();

        var notificationType = codeRequest.notificationType();
        var journeyType = getJourneyType(codeRequest, notificationType);
        var codeRequestType = CodeRequestType.getCodeRequestType(notificationType, journeyType);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
        var auditContext =
                auditContextFromUserContext(
                        userContext,
                        authSession.getInternalCommonSubjectId(),
                        authSession.getEmailAddress(),
                        IpAddressHelper.extractIpAddress(input),
                        AuditService.UNKNOWN,
                        extractPersistentIdFromHeaders(input.getHeaders()));

        Optional<UserProfile> userProfileMaybe = userContext.userProfile();
        UserProfile userProfile = userProfileMaybe.orElse(null);
        Optional<String> maybeRpPairwiseId = getRpPairwiseId(userProfile, authSession);

        String subjectId = userProfile != null ? userProfile.getSubjectID() : null;

        if (journeyType == REAUTHENTICATION && (userProfile == null || subjectId == null)) {
            return generateApiGatewayProxyErrorResponse(
                    400, ErrorResponse.EMAIL_HAS_NO_USER_PROFILE);
        }

        if (checkReauthErrorCountsAndEmitReauthFailedAuditEvent(
                journeyType, subjectId, auditContext, maybeRpPairwiseId))
            return generateApiGatewayProxyErrorResponse(
                    400, ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS);

        if (isCodeBlockedForSession(authSession, codeBlockedKeyPrefix)) {
            ErrorResponse errorResponse = blockedCodeBehaviour(codeRequest);
            return generateApiGatewayProxyErrorResponse(400, errorResponse);
        }

        // TODO remove temporary ZDD measure to reference existing deprecated keys when expired
        var deprecatedCodeRequestType =
                CodeRequestType.getDeprecatedCodeRequestTypeString(
                        notificationType.getMfaMethodType(), journeyType);
        if (deprecatedCodeRequestType != null
                && isCodeBlockedForSession(
                        authSession, CODE_BLOCKED_KEY_PREFIX + deprecatedCodeRequestType)) {
            ErrorResponse errorResponse = blockedCodeBehaviour(codeRequest);
            return generateApiGatewayProxyErrorResponse(400, errorResponse);
        }

        var retrieveMfaMethods = mfaMethodsService.getMfaMethods(authSession.getEmailAddress());
        List<MFAMethod> retrievedMfaMethods = new ArrayList<>();
        if (retrieveMfaMethods.isFailure()) {
            var failure = retrieveMfaMethods.getFailure();
            if (failure == USER_DOES_NOT_HAVE_ACCOUNT) {
                LOG.info(
                        "User does not have account associated with email address, using empty list of MFA methods");
            } else if (failure
                    == UNEXPECTED_ERROR_CREATING_MFA_IDENTIFIER_FOR_NON_MIGRATED_AUTH_APP) {
                return generateApiGatewayProxyErrorResponse(
                        500, ErrorResponse.AUTH_APP_MFA_ID_ERROR);
            } else {
                String message =
                        String.format(
                                "Unexpected error occurred while retrieving mfa methods: %s",
                                failure);
                LOG.error(message);
                return generateApiGatewayProxyErrorResponse(
                        500, ErrorResponse.MFA_METHODS_RETRIEVAL_ERROR);
            }
        } else {
            retrievedMfaMethods = retrieveMfaMethods.getSuccess();
        }

        var maybeRequestedSmsMfaMethod =
                getMfaMethodOrDefaultMfaMethod(
                        retrievedMfaMethods, codeRequest.mfaMethodId(), MFAMethodType.SMS);

        if (notificationType.isForPhoneNumber() && maybeRequestedSmsMfaMethod.isEmpty()) {
            return generateApiGatewayProxyErrorResponse(400, PHONE_NUMBER_NOT_REGISTERED);
        }

        var code = getCode(notificationType, authSession, userContext, maybeRequestedSmsMfaMethod);

        var errorResponse =
                ValidationHelper.validateVerificationCode(
                        notificationType,
                        journeyType,
                        code,
                        codeRequest.code(),
                        codeStorageService,
                        authSession.getEmailAddress(),
                        configurationService);

        if (errorResponse.stream().anyMatch(ErrorResponse.INVALID_NOTIFICATION_TYPE::equals)) {
            return generateApiGatewayProxyErrorResponse(400, errorResponse.get());
        }

        authSessionService.updateSession(authSession);

        if (errorResponse.isPresent()) {
            handleInvalidVerificationCode(
                    codeRequest,
                    journeyType,
                    notificationType,
                    subjectId,
                    errorResponse.get(),
                    authSession,
                    auditContext,
                    maybeRequestedSmsMfaMethod);

            if (userHasExceededAllowedAttemptsForReauthenticationJourney(
                    journeyType, subjectId, auditContext, maybeRpPairwiseId)) {
                return generateApiGatewayProxyErrorResponse(
                        400, ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS);
            }
            return generateApiGatewayProxyErrorResponse(400, errorResponse.get());
        }

        if (codeRequestType.equals(CodeRequestType.MFA_PW_RESET_MFA)) {
            SessionHelper.updateSessionWithSubject(
                    userContext, authSessionService, authenticationService, configurationService);
        }

        if (notificationType.equals(RESET_PASSWORD_WITH_CODE)) {
            var mfaCodeRequestType =
                    CodeRequestType.getCodeRequestType(
                            CodeRequestType.SupportedCodeType.MFA, PASSWORD_RESET_MFA);
            // TODO remove temporary ZDD measure to reference existing deprecated keys when
            //  expired
            var deprecatedMfaCodeRequestType =
                    CodeRequestType.getDeprecatedCodeRequestTypeString(
                            MFAMethodType.SMS, PASSWORD_RESET_MFA);

            if (isCodeBlockedForSession(
                    authSession, CODE_REQUEST_BLOCKED_KEY_PREFIX + mfaCodeRequestType)) {
                return generateApiGatewayProxyErrorResponse(
                        400, ErrorResponse.BLOCKED_FOR_SENDING_MFA_OTPS);
            }
            if (deprecatedMfaCodeRequestType != null
                    && isCodeBlockedForSession(
                            authSession,
                            CODE_REQUEST_BLOCKED_KEY_PREFIX + deprecatedMfaCodeRequestType)) {
                return generateApiGatewayProxyErrorResponse(
                        400, ErrorResponse.BLOCKED_FOR_SENDING_MFA_OTPS);
            }

            if (isCodeBlockedForSession(
                    authSession, CODE_BLOCKED_KEY_PREFIX + mfaCodeRequestType)) {
                return generateApiGatewayProxyErrorResponse(
                        400, ErrorResponse.TOO_MANY_INVALID_MFA_OTPS_ENTERED);
            }
            if (deprecatedMfaCodeRequestType != null
                    && isCodeBlockedForSession(
                            authSession, CODE_BLOCKED_KEY_PREFIX + deprecatedMfaCodeRequestType)) {
                return generateApiGatewayProxyErrorResponse(
                        400, ErrorResponse.TOO_MANY_INVALID_MFA_OTPS_ENTERED);
            }
        }

        processSuccessfulCodeRequest(
                codeRequest,
                userContext,
                subjectId,
                journeyType,
                auditContext,
                maybeRpPairwiseId,
                maybeRequestedSmsMfaMethod,
                retrievedMfaMethods);

        return generateEmptySuccessApiGatewayResponse();
    }

    private boolean userHasExceededAllowedAttemptsForReauthenticationJourney(
            JourneyType journeyType,
            String subjectId,
            AuditContext auditContext,
            Optional<String> maybeRpPairwiseId) {
        return journeyType == REAUTHENTICATION
                && checkReauthErrorCountsAndEmitReauthFailedAuditEvent(
                        journeyType, subjectId, auditContext, maybeRpPairwiseId);
    }

    private Optional<String> getCode(
            NotificationType notificationType,
            AuthSessionItem authSession,
            UserContext userContext,
            Optional<MFAMethod> shouldBeRequestedSmsMfaMethod) {
        if (testUserHelper.isTestJourney(userContext)) {
            return getOtpCodeForTestClient(notificationType);
        }

        String emailAddress = authSession.getEmailAddress();
        String identifier = emailAddress;
        if (notificationType.isForPhoneNumber()) {
            var requestedMfaMethod = shouldBeRequestedSmsMfaMethod.orElseThrow();
            String formattedPhoneNumber =
                    PhoneNumberHelper.formatPhoneNumber(requestedMfaMethod.getDestination());
            identifier = emailAddress.concat(formattedPhoneNumber);
        }
        return codeStorageService.getOtpCode(identifier, notificationType);
    }

    private void handleInvalidVerificationCode(
            VerifyCodeRequest codeRequest,
            JourneyType journeyType,
            NotificationType notificationType,
            String subjectId,
            ErrorResponse errorResponse,
            AuthSessionItem authSession,
            AuditContext auditContext,
            Optional<MFAMethod> maybeRequestedSmsMfaMethod) {
        if (errorResponse == ErrorResponse.INVALID_MFA_CODE_ENTERED) {
            cloudwatchMetricsService.incrementCounter(
                    CloudwatchMetrics.INCORRECT_MFA_CODE_ENTERED,
                    Map.ofEntries(
                            environmentDimension(configurationService.getEnvironment()),
                            journeyTypeDimension(journeyType),
                            Map.entry(MFA_METHOD_TYPE.getValue(), MFAMethodType.SMS.getValue())));
        }
        if (notificationType.equals(RESET_PASSWORD_WITH_CODE)) {
            var permissionContext =
                    PermissionContext.builder().withAuthSessionItem(authSession).build();
            userActionsManager.incorrectEmailOtpEnteredForPasswordReset(permissionContext);
        }
        if (journeyType == REAUTHENTICATION && notificationType == MFA_SMS) {
            authenticationAttemptsService.createOrIncrementCount(
                    subjectId,
                    NowHelper.nowPlus(
                                    configurationService.getReauthEnterSMSCodeCountTTL(),
                                    ChronoUnit.SECONDS)
                            .toInstant()
                            .getEpochSecond(),
                    REAUTHENTICATION,
                    CountType.ENTER_MFA_CODE);
        } else {
            processBlockedCodeSession(
                    errorResponse,
                    authSession,
                    codeRequest,
                    journeyType,
                    auditContext,
                    maybeRequestedSmsMfaMethod);
        }
    }

    private boolean checkReauthErrorCountsAndEmitReauthFailedAuditEvent(
            JourneyType journeyType,
            String subjectId,
            AuditContext auditContext,
            Optional<String> maybeRpPairwiseId) {
        if (journeyType == REAUTHENTICATION) {
            var countsByJourney =
                    maybeRpPairwiseId.isEmpty()
                            ? authenticationAttemptsService.getCountsByJourney(
                                    subjectId, REAUTHENTICATION)
                            : authenticationAttemptsService
                                    .getCountsByJourneyForSubjectIdAndRpPairwiseId(
                                            subjectId, maybeRpPairwiseId.get(), REAUTHENTICATION);

            var countTypesWhereBlocked =
                    ReauthAuthenticationAttemptsHelper.countTypesWhereUserIsBlockedForReauth(
                            countsByJourney, configurationService);

            if (!countTypesWhereBlocked.isEmpty()) {
                ReauthFailureReasons failureReason =
                        getReauthFailureReasonFromCountTypes(countTypesWhereBlocked);
                auditService.submitAuditEvent(
                        FrontendAuditableEvent.AUTH_REAUTH_FAILED,
                        auditContext,
                        ReauthMetadataBuilder.builder(
                                        maybeRpPairwiseId.orElse(AuditService.UNKNOWN))
                                .withAllIncorrectAttemptCounts(countsByJourney)
                                .withFailureReason(failureReason)
                                .build());
                cloudwatchMetricsService.incrementCounter(
                        CloudwatchMetrics.REAUTH_FAILED.getValue(),
                        Map.of(
                                ENVIRONMENT.getValue(),
                                configurationService.getEnvironment(),
                                FAILURE_REASON.getValue(),
                                failureReason == null ? "unknown" : failureReason.getValue()));
                LOG.info(
                        "Re-authentication locked due to {} counts exceeded.",
                        countTypesWhereBlocked);
                return true;
            }
        }

        return false;
    }

    private ErrorResponse blockedCodeBehaviour(VerifyCodeRequest codeRequest) {
        return Map.ofEntries(
                        entry(
                                VERIFY_CHANGE_HOW_GET_SECURITY_CODES,
                                ErrorResponse.TOO_MANY_EMAIL_CODES_FOR_MFA_RESET_ENTERED),
                        entry(VERIFY_EMAIL, ErrorResponse.TOO_MANY_EMAIL_CODES_ENTERED),
                        entry(
                                RESET_PASSWORD_WITH_CODE,
                                ErrorResponse.TOO_MANY_INVALID_PW_RESET_CODES_ENTERED),
                        entry(MFA_SMS, ErrorResponse.TOO_MANY_INVALID_MFA_OTPS_ENTERED))
                .get(codeRequest.notificationType());
    }

    private boolean isCodeBlockedForSession(
            AuthSessionItem authSession, String codeBlockedKeyPrefix) {
        return codeStorageService.isBlockedForEmail(
                authSession.getEmailAddress(), codeBlockedKeyPrefix);
    }

    private void blockCodeForSession(AuthSessionItem authSession, String codeBlockPrefix) {
        codeStorageService.saveBlockedForEmail(
                authSession.getEmailAddress(),
                codeBlockPrefix,
                configurationService.getLockoutDuration());
        LOG.info("Email is blocked");
    }

    private void resetIncorrectMfaCodeAttemptsCount(AuthSessionItem authSession) {
        codeStorageService.deleteIncorrectMfaCodeAttemptsCount(authSession.getEmailAddress());
        LOG.info("IncorrectMfaCodeAttemptsCount reset");
    }

    private void processSuccessfulCodeRequest(
            VerifyCodeRequest codeRequest,
            UserContext userContext,
            String subjectId,
            JourneyType journeyType,
            AuditContext auditContext,
            Optional<String> maybeRpPairwiseId,
            Optional<MFAMethod> maybeRequestedSmsMfaMethod,
            List<MFAMethod> retrievedMfaMethods) {
        var authSession = userContext.authSessionItem();
        var notificationType = codeRequest.notificationType();
        int loginFailureCount =
                codeStorageService.getIncorrectMfaCodeAttemptsCount(authSession.getEmailAddress());
        var clientId = authSession.getClientId();
        var levelOfConfidence =
                Optional.ofNullable(authSession.getRequestedLevelOfConfidence()).orElse(NONE);

        if (ForcedMfaResetHelper.isMfaResetRequired(configurationService, retrievedMfaMethods)
                && ForcedMfaResetHelper.isInitiatedJourney(journeyType)) {
            ForcedMfaResetHelper.emitRequestedAuditEventAndMetric(
                    configurationService,
                    auditService,
                    cloudwatchMetricsService,
                    journeyType,
                    maybeRequestedSmsMfaMethod,
                    auditContext);
        }

        String emailAddress = authSession.getEmailAddress();
        String otpCodeIdentifier = emailAddress;
        MFAMethod smsMfaMethod = null;
        List<AuditService.MetadataPair> initialMetadataPairs = List.of();
        if (notificationType.isForPhoneNumber()) {
            smsMfaMethod = maybeRequestedSmsMfaMethod.orElseThrow();
            String formattedPhoneNumber =
                    PhoneNumberHelper.formatPhoneNumber(smsMfaMethod.getDestination());
            otpCodeIdentifier = emailAddress.concat(formattedPhoneNumber);
            var priority = smsMfaMethod.getPriority().toLowerCase();
            initialMetadataPairs = List.of(pair(AUDIT_EVENT_EXTENSIONS_MFA_METHOD, priority));
        }

        if (notificationType.equals(MFA_SMS)) {
            String countryCode =
                    Optional.ofNullable(smsMfaMethod)
                            .flatMap(
                                    method ->
                                            PhoneNumberHelper.maybeGetCountry(
                                                    method.getDestination()))
                            .orElse("unknown");
            LOG.info(
                    "MFA code has been successfully verified for MFA type: {}. JourneyType: {}. CountryCode: {}",
                    MFAMethodType.SMS.getValue(),
                    journeyType,
                    countryCode);

            LOG.info("Setting hasVerifiedWithMfa to true");
            var permissionContext =
                    PermissionContext.builder().withAuthSessionItem(authSession).build();
            userActionsManager.correctSmsOtpReceived(permissionContext, journeyType);

            authSessionService.updateSession(
                    authSession
                            .withVerifiedMfaMethodType(MFAMethodType.SMS)
                            .withAchievedCredentialStrength(MEDIUM_LEVEL));
            clearAccountRecoveryBlockIfPresent(
                    authSession, auditContext, initialMetadataPairs.stream().toList());
            cloudwatchMetricsService.incrementAuthenticationSuccessWithMfa(
                    authSession.getIsNewAccount(),
                    clientId,
                    authSession.getClientName(),
                    levelOfConfidence.getValue(),
                    testUserHelper.isTestJourney(authSession.getEmailAddress()),
                    journeyType,
                    smsMfaMethod != null
                            ? MFAMethodType.valueOf(smsMfaMethod.getMfaMethodType())
                            : null,
                    smsMfaMethod != null
                            ? PriorityIdentifier.valueOf(smsMfaMethod.getPriority())
                            : null);
        }

        if (notificationType.equals(RESET_PASSWORD_WITH_CODE)) {
            var permissionContext =
                    PermissionContext.builder().withAuthSessionItem(authSession).build();
            userActionsManager.correctEmailOtpEnteredForPasswordReset(
                    permissionContext, emailAddress);
        }

        if (subjectId != null) {
            preserveReauthCountsForAuditIfJourneyIsReauth(
                    journeyType, subjectId, authSession, maybeRpPairwiseId);
            clearReauthErrorCountsForSuccessfullyAuthenticatedUser(subjectId);
            maybeRpPairwiseId.ifPresentOrElse(
                    this::clearReauthErrorCountsForSuccessfullyAuthenticatedUser,
                    () -> LOG.warn("Unable to clear rp pairwise id reauth counts"));
        }

        codeStorageService.deleteOtpCode(otpCodeIdentifier, notificationType);

        auditSuccess(
                notificationType,
                journeyType,
                codeRequest,
                loginFailureCount,
                initialMetadataPairs,
                auditContext,
                userContext);
    }

    private void auditSuccess(
            NotificationType notificationType,
            JourneyType journeyType,
            VerifyCodeRequest codeRequest,
            int loginFailureCount,
            List<AuditService.MetadataPair> initialMetadataPairs,
            AuditContext auditContext,
            UserContext userContext) {
        String mfaType = null;
        Integer failureCount = null;
        String mfaCodeEntered = null;
        String mfaMethod =
                initialMetadataPairs.stream()
                        .filter(p -> p.key().equals(AUDIT_EVENT_EXTENSIONS_MFA_METHOD))
                        .map(p -> (String) p.value())
                        .findFirst()
                        .orElse(null);

        if (notificationType == MFA_SMS) {
            mfaType = MFAMethodType.SMS.getValue();
            failureCount = loginFailureCount;
            mfaCodeEntered = codeRequest.code();
        }

        var extensions =
                new AuthCodeVerified.Extensions(
                        notificationType.name(),
                        failureCount,
                        journeyType == JourneyType.ACCOUNT_RECOVERY,
                        String.valueOf(journeyType),
                        mfaCodeEntered,
                        mfaType,
                        mfaMethod);

        var publicSubjectId =
                userContext.userProfile().map(UserProfile::getPublicSubjectID).orElse(null);

        var event =
                AuthCodeVerified.create(
                        auditContext,
                        publicSubjectId,
                        ComponentId.AUTH,
                        extensions,
                        Clock.systemUTC());
        structuredAuditService.submitAuditEvent(event);
    }

    void preserveReauthCountsForAuditIfJourneyIsReauth(
            JourneyType journeyType,
            String subjectId,
            AuthSessionItem authSession,
            Optional<String> maybeRpPairwiseId) {
        if (journeyType == REAUTHENTICATION) {
            var counts =
                    maybeRpPairwiseId.isPresent()
                            ? authenticationAttemptsService
                                    .getCountsByJourneyForSubjectIdAndRpPairwiseId(
                                            subjectId, maybeRpPairwiseId.get(), REAUTHENTICATION)
                            : authenticationAttemptsService.getCountsByJourney(
                                    subjectId, REAUTHENTICATION);
            var updatedAuthSession = authSession.withPreservedReauthCountsForAuditMap(counts);
            authSessionService.updateSession(updatedAuthSession);
        }
    }

    void clearReauthErrorCountsForSuccessfullyAuthenticatedUser(String identifier) {
        Arrays.stream(CountType.values())
                .forEach(
                        countType ->
                                authenticationAttemptsService.deleteCount(
                                        identifier, REAUTHENTICATION, countType));
    }

    private AuditService.MetadataPair[] metadataPairs(
            NotificationType notificationType,
            JourneyType journeyType,
            VerifyCodeRequest codeRequest,
            Integer loginFailureCount,
            boolean isBlockedRequest,
            List<AuditService.MetadataPair> initialPairs) {
        var pairs = new ArrayList<>(initialPairs);
        pairs.add(pair("notification-type", notificationType.name()));
        pairs.add(pair("account-recovery", journeyType == JourneyType.ACCOUNT_RECOVERY));
        pairs.add(pair(AUDIT_EVENT_EXTENSIONS_JOURNEY_TYPE, String.valueOf(journeyType)));
        if (notificationType == MFA_SMS) {
            pairs.add(pair("mfa-type", MFAMethodType.SMS.getValue()));
            pairs.add(pair("loginFailureCount", loginFailureCount));
            pairs.add(pair("MFACodeEntered", codeRequest.code()));
        }
        if (notificationType == MFA_SMS && isBlockedRequest) {
            pairs.add(pair("MaxSmsCount", configurationService.getCodeMaxRetries()));
        }
        return pairs.toArray(AuditService.MetadataPair[]::new);
    }

    private void processBlockedCodeSession(
            ErrorResponse errorResponse,
            AuthSessionItem authSession,
            VerifyCodeRequest codeRequest,
            JourneyType journeyType,
            AuditContext auditContext,
            Optional<MFAMethod> maybeRequestedSmsMfaMethod) {
        var notificationType = codeRequest.notificationType();
        var codeRequestType = CodeRequestType.getCodeRequestType(notificationType, journeyType);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
        AuditableEvent auditableEvent;
        switch (errorResponse) {
            case TOO_MANY_INVALID_MFA_OTPS_ENTERED,
                    TOO_MANY_INVALID_PW_RESET_CODES_ENTERED,
                    TOO_MANY_EMAIL_CODES_FOR_MFA_RESET_ENTERED:
                if (journeyType != REAUTHENTICATION) {
                    blockCodeForSession(authSession, codeBlockedKeyPrefix);
                    if (errorResponse == ErrorResponse.TOO_MANY_INVALID_MFA_OTPS_ENTERED) {
                        cloudwatchMetricsService.incrementCounter(
                                CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_MFA_CODES,
                                Map.ofEntries(
                                        environmentDimension(configurationService.getEnvironment()),
                                        journeyTypeDimension(journeyType),
                                        Map.entry(
                                                MFA_METHOD_TYPE.getValue(),
                                                MFAMethodType.SMS.getValue())));
                    }
                }
                resetIncorrectMfaCodeAttemptsCount(authSession);
                auditableEvent = FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED;
                break;
            case TOO_MANY_EMAIL_CODES_ENTERED:
                resetIncorrectMfaCodeAttemptsCount(authSession);
                auditableEvent = FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED;
                break;
            default:
                auditableEvent = FrontendAuditableEvent.AUTH_INVALID_CODE_SENT;
                break;
        }
        var loginFailureCount =
                codeStorageService.getIncorrectMfaCodeAttemptsCount(authSession.getEmailAddress());
        var initialMetadataPairs =
                maybeRequestedSmsMfaMethod
                        .map(
                                mfaMethod -> {
                                    var priority = mfaMethod.getPriority().toLowerCase();
                                    return List.of(
                                            pair(AUDIT_EVENT_EXTENSIONS_MFA_METHOD, priority));
                                })
                        .orElseGet(List::of);

        var metadataPairArray =
                metadataPairs(
                        notificationType,
                        journeyType,
                        codeRequest,
                        loginFailureCount,
                        true,
                        initialMetadataPairs);

        auditService.submitAuditEvent(auditableEvent, auditContext, metadataPairArray);
    }

    private Optional<String> getOtpCodeForTestClient(NotificationType notificationType) {
        LOG.info("Using TestClient with NotificationType {}", notificationType);
        return switch (notificationType) {
            case VERIFY_EMAIL,
                    VERIFY_CHANGE_HOW_GET_SECURITY_CODES,
                    RESET_PASSWORD_WITH_CODE -> configurationService.getTestClientVerifyEmailOTP();
            case MFA_SMS -> configurationService.getTestClientVerifyPhoneNumberOTP();
            default -> {
                LOG.error(
                        "Invalid NotificationType: {} configured for TestClient", notificationType);
                throw new RuntimeException("Invalid NotificationType for use with TestClient");
            }
        };
    }

    private void clearAccountRecoveryBlockIfPresent(
            AuthSessionItem authSession,
            AuditContext auditContext,
            List<AuditService.MetadataPair> initialMetadataPairs) {
        var pairs = new ArrayList<>(initialMetadataPairs);
        var accountRecoveryBlockPresent =
                accountModifiersService.isAccountRecoveryBlockPresent(
                        authSession.getInternalCommonSubjectId());
        if (accountRecoveryBlockPresent) {
            LOG.info("AccountRecovery block is present. Removing block");
            accountModifiersService.removeAccountRecoveryBlockIfPresent(
                    authSession.getInternalCommonSubjectId());
            pairs.add(pair("mfa-type", MFAMethodType.SMS.getValue()));
            auditService.submitAuditEvent(
                    FrontendAuditableEvent.AUTH_ACCOUNT_RECOVERY_BLOCK_REMOVED,
                    auditContext,
                    pairs.toArray(AuditService.MetadataPair[]::new));
        }
    }

    private JourneyType getJourneyType(
            VerifyCodeRequest codeRequest, NotificationType notificationType) {
        JourneyType journeyType;
        if (codeRequest.journeyType() != null) {
            journeyType = codeRequest.journeyType();
        } else {
            journeyType =
                    switch (notificationType) {
                        case VERIFY_CHANGE_HOW_GET_SECURITY_CODES -> JourneyType.ACCOUNT_RECOVERY;
                        case MFA_SMS -> SIGN_IN;
                        case RESET_PASSWORD_WITH_CODE -> JourneyType.PASSWORD_RESET;
                        default -> JourneyType.REGISTRATION;
                    };
        }
        return journeyType;
    }

    private Optional<String> getRpPairwiseId(UserProfile userProfile, AuthSessionItem authSession) {
        try {
            var rpPairwiseId =
                    ClientSubjectHelper.getSubject(userProfile, authSession, authenticationService);
            return Optional.of(rpPairwiseId.getValue());
        } catch (RuntimeException e) {
            LOG.warn(e.getMessage(), e);
            LOG.warn("Failed to derive Internal Common Subject Identifier. Defaulting to UNKNOWN.");
            return Optional.empty();
        }
    }
}
