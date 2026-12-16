package uk.gov.di.authentication.frontendapi.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import uk.gov.di.audit.AuditContext;
import uk.gov.di.authentication.auditevents.entity.AuthCodeVerified;
import uk.gov.di.authentication.auditevents.services.StructuredAuditService;
import uk.gov.di.authentication.entity.CodeRequest;
import uk.gov.di.authentication.entity.VerifyMfaCodeRequest;
import uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent;
import uk.gov.di.authentication.frontendapi.entity.MfaResetType;
import uk.gov.di.authentication.frontendapi.entity.ReauthFailureReasons;
import uk.gov.di.authentication.frontendapi.validation.AuthAppCodeProcessor;
import uk.gov.di.authentication.frontendapi.validation.MfaCodeProcessorFactory;
import uk.gov.di.authentication.frontendapi.validation.PhoneNumberCodeProcessor;
import uk.gov.di.authentication.shared.domain.AuditableEvent;
import uk.gov.di.authentication.shared.domain.CloudwatchMetrics;
import uk.gov.di.authentication.shared.entity.AuthSessionItem;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.PriorityIdentifier;
import uk.gov.di.authentication.shared.entity.Result;
import uk.gov.di.authentication.shared.entity.UserProfile;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.helpers.SaltHelper;
import uk.gov.di.authentication.shared.helpers.TestUserHelper;
import uk.gov.di.authentication.shared.serialization.Json;
import uk.gov.di.authentication.shared.services.AuditService;
import uk.gov.di.authentication.shared.services.AuthSessionService;
import uk.gov.di.authentication.shared.services.AuthenticationAttemptsService;
import uk.gov.di.authentication.shared.services.AuthenticationService;
import uk.gov.di.authentication.shared.services.CloudwatchMetricsService;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.shared.services.SerializationService;
import uk.gov.di.authentication.shared.services.mfa.MFAMethodsService;
import uk.gov.di.authentication.shared.services.mfa.MfaRetrieveFailureReason;
import uk.gov.di.authentication.sharedtest.logging.CaptureLoggingExtension;
import uk.gov.di.authentication.userpermissions.PermissionDecisionManager;
import uk.gov.di.authentication.userpermissions.UserActionsManager;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static uk.gov.di.authentication.frontendapi.helpers.ApiGatewayProxyRequestHelper.apiRequestEventWithHeadersAndBody;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_JOURNEY_TYPE;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_MFA_METHOD;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_MFA_RESET_TYPE;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_NOTIFICATION_TYPE;
import static uk.gov.di.authentication.shared.domain.AuditableEvent.AUDIT_EVENT_EXTENSIONS_PHONE_NUMBER_COUNTRY_CODE;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.ENVIRONMENT;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.FAILURE_REASON;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.MFA_METHOD_TYPE;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetricDimensions.MFA_RESET_TYPE;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetrics.FORCED_MFA_RESET_COMPLETED;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetrics.FORCED_MFA_RESET_INITIATED;
import static uk.gov.di.authentication.shared.entity.CountType.ENTER_EMAIL;
import static uk.gov.di.authentication.shared.entity.CountType.ENTER_MFA_CODE;
import static uk.gov.di.authentication.shared.entity.CountType.ENTER_PASSWORD;
import static uk.gov.di.authentication.shared.entity.CredentialTrustLevel.MEDIUM_LEVEL;
import static uk.gov.di.authentication.shared.entity.JourneyType.ACCOUNT_RECOVERY;
import static uk.gov.di.authentication.shared.entity.JourneyType.REAUTHENTICATION;
import static uk.gov.di.authentication.shared.entity.JourneyType.REGISTRATION;
import static uk.gov.di.authentication.shared.entity.NotificationType.MFA_SMS;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_PHONE_NUMBER;
import static uk.gov.di.authentication.shared.services.AuditService.MetadataPair.pair;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.BACKUP_AUTH_APP_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.BACKUP_SMS_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.CLIENT_SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.DEFAULT_AUTH_APP_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.DEFAULT_SMS_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.DI_PERSISTENT_SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.EMAIL;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.ENCODED_DEVICE_DETAILS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.INTERNAL_COMMON_SUBJECT_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.IP_ADDRESS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.UK_MOBILE_NUMBER;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.VALID_HEADERS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.VALID_HEADERS_WITHOUT_AUDIT_ENCODED;
import static uk.gov.di.authentication.sharedtest.logging.LogEventMatcher.withExceptionMessage;
import static uk.gov.di.authentication.sharedtest.logging.LogEventMatcher.withMessageContaining;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

class VerifyMfaCodeHandlerTest {

    private static final String CODE = "123456";
    private static final String CLIENT_ID = "client-id";
    private static final String CLIENT_NAME = "client-name";
    private static final String TEST_CLIENT_CODE = "654321";
    private static final String SUBJECT_ID = "test-subject-id";
    private static final String AUTH_APP_SECRET =
            "JZ5PYIOWNZDAOBA65S5T77FEEKYCCIT2VE4RQDAJD7SO73T3LODA";
    private static final String SECTOR_HOST = "test.account.gov.uk";
    private static final String CLIENT_SECTOR_HOST = "client.test.account.gov.uk";
    private static final byte[] SALT = SaltHelper.generateNewSalt();
    private static final String TEST_SUBJECT_ID = "test-subject-id";
    private static final int MAX_RETRIES = 6;

    private final String expectedRpPairwiseSubjectId =
            ClientSubjectHelper.calculatePairwiseIdentifier(
                    TEST_SUBJECT_ID, CLIENT_SECTOR_HOST, SALT);
    private final AuthSessionItem authSession =
            new AuthSessionItem()
                    .withSessionId(SESSION_ID)
                    .withEmailAddress(EMAIL)
                    .withRecordedEmailForIdentityVerification(EMAIL)
                    .withInternalCommonSubjectId(INTERNAL_COMMON_SUBJECT_ID)
                    .withClientId(CLIENT_ID)
                    .withClientName(CLIENT_NAME)
                    .withRpSectorIdentifierHost(CLIENT_SECTOR_HOST)
                    .withHasVerifiedWithPassword(true);
    private final Json objectMapper = SerializationService.getInstance();
    public VerifyMfaCodeHandler handler;

    private final Context context = mock(Context.class);
    private final CodeStorageService codeStorageService = mock(CodeStorageService.class);
    private final ConfigurationService configurationService = mock(ConfigurationService.class);
    private final MfaCodeProcessorFactory mfaCodeProcessorFactory =
            mock(MfaCodeProcessorFactory.class);
    private final AuthAppCodeProcessor authAppCodeProcessor = mock(AuthAppCodeProcessor.class);
    private final PhoneNumberCodeProcessor phoneNumberCodeProcessor =
            mock(PhoneNumberCodeProcessor.class);
    private final UserProfile userProfile = mock(UserProfile.class);
    private final AuthenticationService authenticationService = mock(AuthenticationService.class);
    private final AuditService auditService = mock(AuditService.class);
    private final StructuredAuditService structuredAuditService =
            mock(StructuredAuditService.class);
    private final CloudwatchMetricsService cloudwatchMetricsService =
            mock(CloudwatchMetricsService.class);
    private final AuthenticationAttemptsService authenticationAttemptsService =
            mock(AuthenticationAttemptsService.class);
    private final PermissionDecisionManager permissionDecisionManager =
            mock(PermissionDecisionManager.class);
    private final AuthSessionService authSessionService = mock(AuthSessionService.class);
    private final MFAMethodsService mfaMethodsService = mock(MFAMethodsService.class);
    private final UserActionsManager userActionsManager = mock(UserActionsManager.class);
    private final TestUserHelper testUserHelper = mock(TestUserHelper.class);

    @RegisterExtension
    private final CaptureLoggingExtension logging =
            new CaptureLoggingExtension(VerifyMfaCodeHandler.class);

    private final AuditContext AUDIT_CONTEXT =
            new AuditContext(
                    CLIENT_ID,
                    CLIENT_SESSION_ID,
                    SESSION_ID,
                    INTERNAL_COMMON_SUBJECT_ID,
                    EMAIL,
                    IP_ADDRESS,
                    AuditService.UNKNOWN,
                    DI_PERSISTENT_SESSION_ID,
                    ENCODED_DEVICE_DETAILS);

    @BeforeEach
    void setUp() {
        when(authenticationService.getUserProfileByEmailMaybe(EMAIL))
                .thenReturn(Optional.of(userProfile));
        when(userProfile.getSubjectID()).thenReturn(TEST_SUBJECT_ID);

        when(userProfile.getSubjectID()).thenReturn(SUBJECT_ID);
        when(configurationService.getEnvironment()).thenReturn("test");
        when(configurationService.getLockoutDuration()).thenReturn(900L);
        when(configurationService.getReducedLockoutDuration()).thenReturn(300L);
        when(configurationService.getCodeMaxRetries()).thenReturn(MAX_RETRIES);
        when(configurationService.getMaxPasswordRetries()).thenReturn(MAX_RETRIES);
        when(configurationService.getMaxEmailReAuthRetries()).thenReturn(MAX_RETRIES);
        when(authSessionService.getSessionFromRequestHeaders(any()))
                .thenReturn(Optional.of(authSession));
        when(mfaMethodsService.getMfaMethods(EMAIL)).thenReturn(Result.success(List.of()));
        when(permissionDecisionManager.canResetMfaCode(any(), anyBoolean())).thenReturn(true);

        handler =
                new VerifyMfaCodeHandler(
                        configurationService,
                        authenticationService,
                        codeStorageService,
                        auditService,
                        mfaCodeProcessorFactory,
                        cloudwatchMetricsService,
                        authenticationAttemptsService,
                        authSessionService,
                        mfaMethodsService,
                        userActionsManager,
                        testUserHelper,
                        structuredAuditService,
                        permissionDecisionManager);
    }

    @AfterEach
    void tearDown() {
        assertThat(
                logging.events(),
                not(
                        hasItem(
                                withMessageContaining(
                                        CLIENT_ID,
                                        TEST_CLIENT_CODE,
                                        SESSION_ID,
                                        CLIENT_SESSION_ID))));
    }

    @Nested
    class SuccessfulRequest {
        @Test
        void shouldReturn204WhenSuccessfulAuthAppCodeRegistrationRequest()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            authSession.setIsNewAccount(AuthSessionItem.AccountState.NEW);
            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP, CODE, REGISTRATION, AUTH_APP_SECRET));

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.AUTH_APP));
            assertEquals(MEDIUM_LEVEL, authSession.getAchievedCredentialStrength());
            verify(authAppCodeProcessor)
                    .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            null,
                            null,
                            false,
                            String.valueOf(REGISTRATION),
                            CODE,
                            MFAMethodType.AUTH_APP.getValue(),
                            "default");
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.NEW,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            JourneyType.REGISTRATION,
                            MFAMethodType.AUTH_APP,
                            PriorityIdentifier.DEFAULT);
        }

        @Test
        void checkAuditEventStillEmittedWhenTICFHeaderNotProvided() throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());

            var mfaCodeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, REGISTRATION, AUTH_APP_SECRET);

            var body = objectMapper.writeValueAsString(mfaCodeRequest);
            var event =
                    apiRequestEventWithHeadersAndBody(VALID_HEADERS_WITHOUT_AUDIT_ENCODED, body);

            var result = handler.handleRequest(event, context);

            assertThat(result, hasStatus(204));
            verify(structuredAuditService).submitAuditEvent(any(AuthCodeVerified.class));
        }

        @Test
        void shouldReturn204WhenSuccessfulAuthAppCodePasswordResetRequest()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(configurationService.getInternalSectorUri()).thenReturn("http://" + SECTOR_HOST);
            when(authenticationService.getOrGenerateSalt(userProfile)).thenReturn(SALT);
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_AUTH_APP_METHOD)));

            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP,
                                    CODE,
                                    JourneyType.PASSWORD_RESET_MFA,
                                    AUTH_APP_SECRET));

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.AUTH_APP));
            assertEquals(MEDIUM_LEVEL, authSession.getAchievedCredentialStrength());
            verify(authAppCodeProcessor)
                    .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            null,
                            null,
                            false,
                            String.valueOf(JourneyType.PASSWORD_RESET_MFA),
                            CODE,
                            MFAMethodType.AUTH_APP.getValue(),
                            "default");
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.EXISTING,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            JourneyType.PASSWORD_RESET_MFA,
                            MFAMethodType.AUTH_APP,
                            PriorityIdentifier.DEFAULT);
        }

        @Test
        void shouldReturn204WhenSuccessfulPhoneCodeRegistrationRequest() throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
            authSession.setIsNewAccount(AuthSessionItem.AccountState.NEW);
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.SMS,
                                    CODE,
                                    REGISTRATION,
                                    DEFAULT_SMS_METHOD.getDestination()));

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.SMS));
            assertEquals(MEDIUM_LEVEL, authSession.getAchievedCredentialStrength());
            verify(phoneNumberCodeProcessor)
                    .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            VERIFY_PHONE_NUMBER.name(),
                            null,
                            false,
                            String.valueOf(REGISTRATION),
                            CODE,
                            MFAMethodType.SMS.getValue(),
                            "default");
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.NEW,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            JourneyType.REGISTRATION,
                            MFAMethodType.SMS,
                            PriorityIdentifier.DEFAULT);
        }

        @Test
        void shouldReturn204WhenSuccessfulAuthAppCodeForAccountRecovery()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP,
                                    CODE,
                                    JourneyType.ACCOUNT_RECOVERY,
                                    AUTH_APP_SECRET));

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.AUTH_APP));
            verify(authAppCodeProcessor)
                    .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            null,
                            null,
                            true,
                            String.valueOf(JourneyType.ACCOUNT_RECOVERY),
                            CODE,
                            MFAMethodType.AUTH_APP.getValue(),
                            "default");
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.EXISTING,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            JourneyType.ACCOUNT_RECOVERY,
                            MFAMethodType.AUTH_APP,
                            PriorityIdentifier.DEFAULT);
            verify(authSessionService, times(3))
                    .updateSession(
                            argThat(
                                    state ->
                                            state.getResetMfaState()
                                                    .equals(
                                                            AuthSessionItem.ResetMfaState
                                                                    .SUCCEEDED)));
        }

        private static Stream<Arguments> smsJourneyTypes() {
            return Stream.of(
                    Arguments.of(JourneyType.SIGN_IN, false, MFA_SMS.name()),
                    Arguments.of(ACCOUNT_RECOVERY, true, VERIFY_PHONE_NUMBER.name()));
        }

        @ParameterizedTest
        @MethodSource("smsJourneyTypes")
        void shouldReturn204WhenSuccessfulSMSCode(
                JourneyType journeyType, boolean isAccountRecovery, String notificationType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.SMS,
                                    CODE,
                                    journeyType,
                                    DEFAULT_SMS_METHOD.getDestination()));

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.SMS));
            assertEquals(MEDIUM_LEVEL, authSession.getAchievedCredentialStrength());
            verify(phoneNumberCodeProcessor)
                    .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            notificationType,
                            null,
                            isAccountRecovery,
                            String.valueOf(journeyType),
                            CODE,
                            MFAMethodType.SMS.getValue(),
                            "default");
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.EXISTING,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            journeyType,
                            MFAMethodType.SMS,
                            PriorityIdentifier.DEFAULT);
            assertThat(
                    logging.events(),
                    hasItem(
                            withMessageContaining(
                                    "MFA code has been successfully verified for MFA type: SMS. JourneyType: "
                                            + journeyType
                                            + ". CountryCode: 44")));
        }

        private static Stream existingUserAuthAppJourneyTypes() {
            return Stream.of(
                    Arguments.of(JourneyType.SIGN_IN, List.of(DEFAULT_AUTH_APP_METHOD), "default"),
                    Arguments.of(
                            JourneyType.PASSWORD_RESET_MFA,
                            List.of(DEFAULT_AUTH_APP_METHOD),
                            "default"),
                    Arguments.of(REAUTHENTICATION, List.of(DEFAULT_AUTH_APP_METHOD), "default"),
                    Arguments.of(
                            JourneyType.SIGN_IN,
                            List.of(DEFAULT_SMS_METHOD, BACKUP_AUTH_APP_METHOD),
                            "backup"),
                    Arguments.of(
                            JourneyType.PASSWORD_RESET_MFA,
                            List.of(DEFAULT_SMS_METHOD, BACKUP_AUTH_APP_METHOD),
                            "backup"),
                    Arguments.of(
                            REAUTHENTICATION,
                            List.of(DEFAULT_SMS_METHOD, BACKUP_AUTH_APP_METHOD),
                            "backup"));
        }

        @ParameterizedTest
        @MethodSource("existingUserAuthAppJourneyTypes")
        void shouldReturn204WhenExistingUserSuccessfulAuthAppCodeRequest(
                JourneyType journeyType, List<MFAMethod> mfaMethods, String expectedMethodPriority)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(mfaMethodsService.getMfaMethods(EMAIL)).thenReturn(Result.success(mfaMethods));
            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);
            var codeRequest = new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, CODE, journeyType);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(204));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.AUTH_APP));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

            var expectedExtensions =
                    new AuthCodeVerified.Extensions(
                            null,
                            null,
                            false,
                            String.valueOf(journeyType),
                            CODE,
                            MFAMethodType.AUTH_APP.getValue(),
                            expectedMethodPriority);
            var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
            assertEquals(expectedExtensions, authCodeVerifiedEvent.extensions());

            verify(cloudwatchMetricsService)
                    .incrementAuthenticationSuccessWithMfa(
                            AuthSessionItem.AccountState.EXISTING,
                            CLIENT_ID,
                            CLIENT_NAME,
                            "P0",
                            false,
                            journeyType,
                            MFAMethodType.AUTH_APP,
                            PriorityIdentifier.DEFAULT);
        }
    }

    @Nested
    class ForcedMfaResetEvents {

        private static final MFAMethod DEFAULT_INTERNATIONAL_SMS_METHOD =
                new MFAMethod(DEFAULT_SMS_METHOD).withDestination(INTERNATIONAL_MOBILE_NUMBER);
        private static final MFAMethod BACKUP_INTERNATIONAL_SMS_METHOD =
                new MFAMethod(BACKUP_SMS_METHOD).withDestination(INTERNATIONAL_MOBILE_NUMBER);

        @BeforeEach
        void setUp() {
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_INTERNATIONAL_SMS_METHOD)));
            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);
        }

        @Test
        void shouldNotEmitAnyMfaResetAuditEventOrMetricWhenFeatureFlagDisabled()
                throws Json.JsonException {
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(false);

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            CODE,
                            JourneyType.SIGN_IN,
                            INTERNATIONAL_MOBILE_NUMBER));

            verifyNoMfaResetAuditEventsOrMetricsEmitted();
        }

        @Test
        void shouldNotEmitAnyMfaResetAuditEventOrMetricForDomesticNumber()
                throws Json.JsonException {
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            CODE,
                            JourneyType.SIGN_IN,
                            DEFAULT_SMS_METHOD.getDestination()));

            verifyNoMfaResetAuditEventsOrMetricsEmitted();
        }

        @Test
        void shouldNotEmitAnyMfaResetAuditEventOrMetricWhenMfaMethodsRetrievalFails()
                throws Json.JsonException {
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(
                            Result.failure(MfaRetrieveFailureReason.USER_DOES_NOT_HAVE_ACCOUNT));

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.SMS,
                                    CODE,
                                    JourneyType.SIGN_IN,
                                    INTERNATIONAL_MOBILE_NUMBER));

            assertThat(result, hasStatus(204));
            verifyNoMfaResetAuditEventsOrMetricsEmitted();
        }

        @ParameterizedTest
        @EnumSource(
                value = JourneyType.class,
                names = {"SIGN_IN", "REAUTHENTICATION", "PASSWORD_RESET_MFA"})
        void
                shouldEmitRequestedAuditEventAndMetricButNotCompletedMetricForSmsUserWithInternationalNumber(
                        JourneyType journeyType) throws Json.JsonException {
            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS, CODE, journeyType, INTERNATIONAL_MOBILE_NUMBER));

            verify(auditService)
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED),
                            eq(AUDIT_CONTEXT.withPhoneNumber(INTERNATIONAL_MOBILE_NUMBER)),
                            eq(pair(AUDIT_EVENT_EXTENSIONS_PHONE_NUMBER_COUNTRY_CODE, "7")),
                            eq(
                                    pair(
                                            AUDIT_EVENT_EXTENSIONS_MFA_RESET_TYPE,
                                            MfaResetType.FORCED_INTERNATIONAL_NUMBERS)),
                            eq(
                                    pair(
                                            AUDIT_EVENT_EXTENSIONS_JOURNEY_TYPE,
                                            JourneyType.ACCOUNT_RECOVERY)));
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            FORCED_MFA_RESET_INITIATED.getValue(),
                            Map.of(
                                    ENVIRONMENT.getValue(),
                                    configurationService.getEnvironment(),
                                    MFA_RESET_TYPE.getValue(),
                                    MfaResetType.FORCED_INTERNATIONAL_NUMBERS.toString()));
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_COMPLETED.getValue()), any());
        }

        @Test
        void
                shouldEmitRequestedAuditEventAndMetricButNotCompletedMetricForAuthAppUserWithUnknownPhone()
                        throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(
                            Result.success(
                                    List.of(
                                            DEFAULT_AUTH_APP_METHOD,
                                            BACKUP_INTERNATIONAL_SMS_METHOD)));

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, JourneyType.SIGN_IN, AUTH_APP_SECRET));

            verify(auditService)
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED),
                            eq(AUDIT_CONTEXT.withPhoneNumber(AuditService.UNKNOWN)),
                            eq(
                                    pair(
                                            AUDIT_EVENT_EXTENSIONS_PHONE_NUMBER_COUNTRY_CODE,
                                            AuditService.UNKNOWN)),
                            eq(
                                    pair(
                                            AUDIT_EVENT_EXTENSIONS_MFA_RESET_TYPE,
                                            MfaResetType.FORCED_INTERNATIONAL_NUMBERS)),
                            eq(
                                    pair(
                                            AUDIT_EVENT_EXTENSIONS_JOURNEY_TYPE,
                                            JourneyType.ACCOUNT_RECOVERY)));
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            FORCED_MFA_RESET_INITIATED.getValue(),
                            Map.of(
                                    ENVIRONMENT.getValue(),
                                    configurationService.getEnvironment(),
                                    MFA_RESET_TYPE.getValue(),
                                    MfaResetType.FORCED_INTERNATIONAL_NUMBERS.toString()));
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_COMPLETED.getValue()), any());
        }

        @Test
        void
                shouldEmitCompletedMetricButNotRequestedAuditEventOrMetricForAccountRecoveryWithInternationalNumber()
                        throws Json.JsonException {
            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            CODE,
                            ACCOUNT_RECOVERY,
                            INTERNATIONAL_MOBILE_NUMBER));

            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            FORCED_MFA_RESET_COMPLETED.getValue(),
                            Map.of(
                                    ENVIRONMENT.getValue(),
                                    configurationService.getEnvironment(),
                                    MFA_RESET_TYPE.getValue(),
                                    MfaResetType.FORCED_INTERNATIONAL_NUMBERS.toString(),
                                    MFA_METHOD_TYPE.getValue(),
                                    MFAMethodType.SMS.getValue()));
            verify(auditService, never())
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED),
                            any(AuditContext.class),
                            any(AuditService.MetadataPair[].class));
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_INITIATED.getValue()), any());
        }

        @Test
        void shouldEmitCompletedMetricForAuthAppAccountRecoveryWithInternationalSmsBackup()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(
                            Result.success(
                                    List.of(
                                            DEFAULT_AUTH_APP_METHOD,
                                            BACKUP_INTERNATIONAL_SMS_METHOD)));

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, ACCOUNT_RECOVERY, AUTH_APP_SECRET));

            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            FORCED_MFA_RESET_COMPLETED.getValue(),
                            Map.of(
                                    ENVIRONMENT.getValue(),
                                    configurationService.getEnvironment(),
                                    MFA_RESET_TYPE.getValue(),
                                    MfaResetType.FORCED_INTERNATIONAL_NUMBERS.toString(),
                                    MFA_METHOD_TYPE.getValue(),
                                    MFAMethodType.AUTH_APP.getValue()));
            verify(auditService, never())
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED),
                            any(AuditContext.class),
                            any(AuditService.MetadataPair[].class));
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_INITIATED.getValue()), any());
        }

        @Test
        void shouldNotEmitAnyMfaResetAuditEventOrMetricForAuthAppUserWithNoSmsMethod()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_AUTH_APP_METHOD)));

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, JourneyType.SIGN_IN, AUTH_APP_SECRET));

            verifyNoMfaResetAuditEventsOrMetricsEmitted();
        }

        @Test
        void shouldNotEmitCompletedAuditEventOrMetricForDomesticNumberOnAccountRecovery()
                throws Json.JsonException {
            when(mfaMethodsService.getMfaMethods(EMAIL))
                    .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));

            makeCallWithCode(
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            CODE,
                            ACCOUNT_RECOVERY,
                            DEFAULT_SMS_METHOD.getDestination()));

            verifyNoMfaResetAuditEventsOrMetricsEmitted();
        }

        private void verifyNoMfaResetAuditEventsOrMetricsEmitted() {
            verify(auditService, never())
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED),
                            any(AuditContext.class),
                            any(AuditService.MetadataPair[].class));
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_INITIATED.getValue()), any());
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(eq(FORCED_MFA_RESET_COMPLETED.getValue()), any());
        }
    }

    @Nested
    class ClientErrors {
        @ParameterizedTest
        @EnumSource(JourneyType.class)
        void shouldReturn400IfMfaCodeProcessorCannotBeFound(JourneyType journeyType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.empty());
            var authAppSecret =
                    List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA, REAUTHENTICATION)
                                    .contains(journeyType)
                            ? null
                            : AUTH_APP_SECRET;
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, journeyType, authAppSecret);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.INVALID_NOTIFICATION_TYPE));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verifyNoInteractions(auditService);
            verifyNoInteractions(authAppCodeProcessor);
            verifyNoInteractions(codeStorageService);
            verifyNoInteractions(cloudwatchMetricsService);
        }

        @ParameterizedTest
        @EnumSource(JourneyType.class)
        void shouldReturn400IfPhoneCodeProcessorCannotBeFound(JourneyType journeyType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.empty());
            var phoneNumber =
                    List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA)
                                    .contains(journeyType)
                            ? null
                            : UK_MOBILE_NUMBER;
            var codeRequest =
                    new VerifyMfaCodeRequest(MFAMethodType.SMS, CODE, journeyType, phoneNumber);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.INVALID_NOTIFICATION_TYPE));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verifyNoInteractions(auditService);
            verifyNoInteractions(authAppCodeProcessor);
            verifyNoInteractions(codeStorageService);
            verifyNoInteractions(cloudwatchMetricsService);
        }

        private static Stream<Arguments> allJourneyTypesForEachMfaMethodType() {
            return Arrays.stream(JourneyType.values())
                    .flatMap(
                            journeyType ->
                                    Stream.of(
                                            Arguments.of(
                                                    journeyType,
                                                    MFAMethodType.AUTH_APP,
                                                    AUTH_APP_SECRET),
                                            Arguments.of(
                                                    journeyType,
                                                    MFAMethodType.SMS,
                                                    UK_MOBILE_NUMBER)));
        }

        @ParameterizedTest
        @MethodSource("allJourneyTypesForEachMfaMethodType")
        void shouldReturn400AndNotVerifyCodeWhenUserProfileIsMissing(
                JourneyType journeyType, MFAMethodType mfaMethodType, String profileInformation)
                throws Json.JsonException {
            when(authenticationService.getUserProfileByEmailMaybe(EMAIL))
                    .thenReturn(Optional.empty());

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    mfaMethodType, CODE, journeyType, profileInformation));

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.EMAIL_HAS_NO_USER_PROFILE));
            assertThat(
                    logging.events(),
                    hasItem(
                            withMessageContaining(
                                    "No user profile found for journey type " + journeyType)));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(authSessionService, never()).updateSession(any());
            verifyNoInteractions(mfaCodeProcessorFactory);
            verifyNoInteractions(mfaMethodsService);
            verifyNoInteractions(codeStorageService);
            verifyNoInteractions(authenticationAttemptsService);
            verifyNoInteractions(auditService);
            verifyNoInteractions(structuredAuditService);
            verifyNoInteractions(cloudwatchMetricsService);
        }

        private static Stream<Arguments> blockedCodeForAuthAppOTPEnteredTooManyTimes() {
            return Stream.of(
                    Arguments.of(
                            JourneyType.ACCOUNT_RECOVERY, CodeRequestType.MFA_ACCOUNT_RECOVERY),
                    Arguments.of(REGISTRATION, CodeRequestType.MFA_REGISTRATION),
                    Arguments.of(JourneyType.SIGN_IN, CodeRequestType.MFA_SIGN_IN),
                    Arguments.of(JourneyType.PASSWORD_RESET_MFA, CodeRequestType.MFA_PW_RESET_MFA),
                    Arguments.of(REAUTHENTICATION, CodeRequestType.MFA_REAUTHENTICATION));
        }

        @ParameterizedTest
        @MethodSource("blockedCodeForAuthAppOTPEnteredTooManyTimes")
        void shouldReturn400AndBlockCodeWhenUserEnteredInvalidAuthAppCodeTooManyTimes(
                JourneyType journeyType, CodeRequestType codeRequestType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED));
            when(mfaMethodsService.getMfaMethods(any()))
                    .thenReturn(
                            Result.success(
                                    List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)
                                            ? List.of()
                                            : List.of(DEFAULT_AUTH_APP_METHOD)));
            var authAppSecret =
                    List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA)
                                    .contains(journeyType)
                            ? null
                            : AUTH_APP_SECRET;
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, journeyType, authAppSecret);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            if (journeyType.equals(REAUTHENTICATION)) {
                verify(codeStorageService, never())
                        .saveBlockedForEmail(
                                eq(EMAIL),
                                eq(CODE_BLOCKED_KEY_PREFIX + codeRequestType),
                                anyLong());
            } else {
                long expectedCodeBlockedTime =
                        (journeyType.equals(REGISTRATION) || journeyType.equals(ACCOUNT_RECOVERY))
                                ? 300L
                                : 900L;
                verify(codeStorageService)
                        .saveBlockedForEmail(
                                EMAIL,
                                CODE_BLOCKED_KEY_PREFIX + codeRequestType,
                                expectedCodeBlockedTime);
                verifyNoInteractions(authenticationAttemptsService);
            }
            verify(codeStorageService).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            if (journeyType.equals(REAUTHENTICATION)) {
                verifyNoInteractions(cloudwatchMetricsService);
            } else {
                verify(cloudwatchMetricsService)
                        .incrementCounter(
                                CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_MFA_CODES,
                                Map.ofEntries(
                                        Map.entry("Environment", "test"),
                                        Map.entry("JourneyType", journeyType.getValue()),
                                        Map.entry("MfaMethodType", "AUTH_APP")));
                verifyNoMoreInteractions(cloudwatchMetricsService);
            }
            assertAuditEventSubmittedWithMetadata(
                    FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED,
                    pair("mfa-type", MFAMethodType.AUTH_APP.getValue()),
                    pair("account-recovery", journeyType.equals(JourneyType.ACCOUNT_RECOVERY)),
                    pair("journey-type", journeyType),
                    pair("attemptNoFailedAt", configurationService.getCodeMaxRetries()),
                    pair("mfa-method", "default"));
        }

        @ParameterizedTest
        @EnumSource(JourneyType.class)
        void shouldReturn400AndNotBlockCodeWhenUserEnteredInvalidAuthAppCodeAndBlockAlreadyExists(
                JourneyType journeyType) throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED));
            when(mfaMethodsService.getMfaMethods(any()))
                    .thenReturn(
                            Result.success(
                                    List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)
                                            ? List.of()
                                            : List.of(DEFAULT_AUTH_APP_METHOD)));
            var authAppSecret =
                    List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA)
                                    .contains(journeyType)
                            ? null
                            : AUTH_APP_SECRET;
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, journeyType, authAppSecret);

            if (!CodeRequestType.isValidCodeRequestType(
                    CodeRequestType.SupportedCodeType.getFromMfaMethodType(
                            codeRequest.getMfaMethodType()),
                    codeRequest.getJourneyType())) {
                return;
            }

            var codeBlockedPrefix =
                    CODE_BLOCKED_KEY_PREFIX
                            + CodeRequestType.getCodeRequestType(
                                    MFAMethodType.AUTH_APP, journeyType);
            when(codeStorageService.isBlockedForEmail(EMAIL, codeBlockedPrefix)).thenReturn(true);

            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verifyNoInteractions(cloudwatchMetricsService);
            assertAuditEventSubmittedWithMetadata(
                    FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED,
                    pair("mfa-type", MFAMethodType.AUTH_APP.getValue()),
                    pair("account-recovery", journeyType.equals(JourneyType.ACCOUNT_RECOVERY)),
                    pair("journey-type", journeyType),
                    pair("attemptNoFailedAt", configurationService.getCodeMaxRetries()),
                    pair("mfa-method", "default"));
        }

        @ParameterizedTest
        @EnumSource(JourneyType.class)
        void shouldReturn400WhenUserEnteredInvalidAuthAppOtpCode(JourneyType journeyType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            var profileInformation =
                    List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA, REAUTHENTICATION)
                                    .contains(journeyType)
                            ? null
                            : AUTH_APP_SECRET;
            when(authAppCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
            when(codeStorageService.getIncorrectMfaCodeAttemptsCount(EMAIL)).thenReturn(3);

            if (!List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)) {
                when(mfaMethodsService.getMfaMethods(EMAIL))
                        .thenReturn(Result.success(List.of(DEFAULT_AUTH_APP_METHOD)));
            }

            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.AUTH_APP, CODE, journeyType, profileInformation);
            if (!CodeRequestType.isValidCodeRequestType(
                    CodeRequestType.SupportedCodeType.getFromMfaMethodType(
                            codeRequest.getMfaMethodType()),
                    codeRequest.getJourneyType())) {
                return;
            }
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_MFA_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", "test"),
                                    Map.entry("JourneyType", journeyType.getValue()),
                                    Map.entry("MfaMethodType", "AUTH_APP")));
            verifyNoMoreInteractions(cloudwatchMetricsService);

            ArgumentCaptor<AuditService.MetadataPair[]> metadataCaptor =
                    ArgumentCaptor.forClass(AuditService.MetadataPair[].class);

            verify(auditService)
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_INVALID_CODE_SENT),
                            eq(AUDIT_CONTEXT),
                            metadataCaptor.capture());

            boolean accountRecovery = journeyType.equals(ACCOUNT_RECOVERY);

            List<AuditService.MetadataPair> expected =
                    List.of(
                            pair("MFACodeEntered", CODE),
                            pair("account-recovery", accountRecovery),
                            pair("journey-type", journeyType),
                            pair("loginFailureCount", 3),
                            pair(AUDIT_EVENT_EXTENSIONS_MFA_METHOD, "default"),
                            pair("mfa-type", MFAMethodType.AUTH_APP.getValue()));

            List<AuditService.MetadataPair> actual = Arrays.asList(metadataCaptor.getValue());

            assertTrue(expected.containsAll(actual));
            assertTrue(actual.containsAll(expected));
        }

        private static Stream<Arguments> blockedCodeForInvalidPhoneNumberTooManyTimes() {
            return Stream.of(
                    Arguments.of(
                            JourneyType.ACCOUNT_RECOVERY, CodeRequestType.MFA_ACCOUNT_RECOVERY),
                    Arguments.of(JourneyType.PASSWORD_RESET_MFA, CodeRequestType.MFA_PW_RESET_MFA),
                    Arguments.of(REGISTRATION, CodeRequestType.MFA_REGISTRATION),
                    Arguments.of(REAUTHENTICATION, CodeRequestType.MFA_REAUTHENTICATION));
        }

        @ParameterizedTest
        @MethodSource("blockedCodeForInvalidPhoneNumberTooManyTimes")
        void shouldReturn400AndBlockCodeWhenUserEnteredInvalidPhoneNumberCodeTooManyTimes(
                JourneyType journeyType, CodeRequestType codeRequestType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            when(mfaMethodsService.getMfaMethods(any()))
                    .thenReturn(
                            Result.success(
                                    List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)
                                            ? List.of()
                                            : List.of(DEFAULT_SMS_METHOD)));
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS, CODE, journeyType, UK_MOBILE_NUMBER);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            long blockTime = 900L;
            if (List.of(CodeRequestType.MFA_REGISTRATION, CodeRequestType.MFA_ACCOUNT_RECOVERY)
                    .contains(codeRequestType)) {
                blockTime = 300L;
            }
            if (journeyType != REAUTHENTICATION) {
                verify(codeStorageService)
                        .saveBlockedForEmail(
                                EMAIL, CODE_BLOCKED_KEY_PREFIX + codeRequestType, blockTime);
            }
            verify(codeStorageService).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            if (journeyType == REAUTHENTICATION) {
                verifyNoInteractions(cloudwatchMetricsService);
            } else {
                verify(cloudwatchMetricsService)
                        .incrementCounter(
                                CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_MFA_CODES,
                                Map.ofEntries(
                                        Map.entry("Environment", "test"),
                                        Map.entry("JourneyType", journeyType.getValue()),
                                        Map.entry("MfaMethodType", "SMS")));
                verifyNoMoreInteractions(cloudwatchMetricsService);
            }
            assertAuditEventSubmittedWithMetadata(
                    FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED,
                    pair("mfa-type", MFAMethodType.SMS.getValue()),
                    pair("account-recovery", journeyType.equals(JourneyType.ACCOUNT_RECOVERY)),
                    pair("journey-type", journeyType),
                    pair("attemptNoFailedAt", configurationService.getCodeMaxRetries()),
                    pair("mfa-method", "default"));
        }

        @ParameterizedTest
        @MethodSource("blockedCodeForInvalidPhoneNumberTooManyTimes")
        void shouldReturn400AndNotBlockCodeWhenInvalidPhoneNumberCodeEnteredAndBlockAlreadyExists(
                JourneyType journeyType, CodeRequestType codeRequestType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            var codeBlockedPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
            when(codeStorageService.isBlockedForEmail(EMAIL, codeBlockedPrefix)).thenReturn(true);
            when(mfaMethodsService.getMfaMethods(any()))
                    .thenReturn(
                            Result.success(
                                    List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)
                                            ? List.of()
                                            : List.of(DEFAULT_SMS_METHOD)));
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS, CODE, journeyType, UK_MOBILE_NUMBER);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(codeStorageService, never()).saveBlockedForEmail(EMAIL, codeBlockedPrefix, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            verifyNoInteractions(cloudwatchMetricsService);
            assertAuditEventSubmittedWithMetadata(
                    FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED,
                    pair("mfa-type", MFAMethodType.SMS.getValue()),
                    pair("account-recovery", journeyType.equals(JourneyType.ACCOUNT_RECOVERY)),
                    pair("journey-type", journeyType),
                    pair("attemptNoFailedAt", configurationService.getCodeMaxRetries()),
                    pair("mfa-method", "default"));
        }

        // TODO remove temporary ZDD measure to reference existing deprecated keys when expired
        @Test
        void
                shouldReturn400AndNotBlockCodeWhenInvalidPhoneNumberCodeEnteredAndBlockAlreadyExistsWithDeprecatedPrefix()
                        throws Json.JsonException {
            JourneyType journeyType = JourneyType.PASSWORD_RESET_MFA;
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            var codeBlockedPrefix =
                    CODE_BLOCKED_KEY_PREFIX
                            + CodeRequestType.getDeprecatedCodeRequestTypeString(
                                    MFAMethodType.SMS, journeyType);
            when(codeStorageService.isBlockedForEmail(EMAIL, codeBlockedPrefix)).thenReturn(true);
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS, CODE, journeyType, UK_MOBILE_NUMBER);
            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(codeStorageService, never()).saveBlockedForEmail(EMAIL, codeBlockedPrefix, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
        }

        private static Stream<Arguments> invalidOtpSmsJourneyTypesWithMfaNotificationType() {
            return Stream.of(
                    Arguments.of(JourneyType.SIGN_IN, MFA_SMS.name()),
                    Arguments.of(JourneyType.PASSWORD_RESET_MFA, MFA_SMS.name()),
                    Arguments.of(REAUTHENTICATION, MFA_SMS.name()),
                    Arguments.of(ACCOUNT_RECOVERY, VERIFY_PHONE_NUMBER.name()),
                    Arguments.of(REGISTRATION, VERIFY_PHONE_NUMBER.name()));
        }

        @ParameterizedTest
        @MethodSource("invalidOtpSmsJourneyTypesWithMfaNotificationType")
        void shouldReturn400WhenUserEnteredInvalidPhoneNumberOtpCode(
                JourneyType journeyType, String expectedNotificationType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.INVALID_PHONE_CODE_ENTERED));
            when(codeStorageService.getIncorrectMfaCodeAttemptsCount(EMAIL)).thenReturn(3);

            if (!List.of(ACCOUNT_RECOVERY, REGISTRATION).contains(journeyType)) {
                when(mfaMethodsService.getMfaMethods(EMAIL))
                        .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));
            }

            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            CODE,
                            journeyType,
                            DEFAULT_SMS_METHOD.getDestination());

            if (!CodeRequestType.isValidCodeRequestType(
                    CodeRequestType.SupportedCodeType.getFromMfaMethodType(
                            codeRequest.getMfaMethodType()),
                    codeRequest.getJourneyType())) {
                return;
            }

            var result = makeCallWithCode(codeRequest);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.INVALID_PHONE_CODE_ENTERED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_MFA_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", "test"),
                                    Map.entry("JourneyType", journeyType.getValue()),
                                    Map.entry("MfaMethodType", "SMS")));
            verifyNoMoreInteractions(cloudwatchMetricsService);

            ArgumentCaptor<AuditService.MetadataPair[]> metadataCaptor =
                    ArgumentCaptor.forClass(AuditService.MetadataPair[].class);

            verify(auditService)
                    .submitAuditEvent(
                            eq(FrontendAuditableEvent.AUTH_INVALID_CODE_SENT),
                            any(AuditContext.class),
                            metadataCaptor.capture());

            boolean accountRecovery = journeyType.equals(ACCOUNT_RECOVERY);

            List<AuditService.MetadataPair> expected =
                    List.of(
                            pair("MFACodeEntered", CODE),
                            pair("account-recovery", accountRecovery),
                            pair("journey-type", journeyType),
                            pair("loginFailureCount", 3),
                            pair("mfa-type", MFAMethodType.SMS.getValue()),
                            pair(AUDIT_EVENT_EXTENSIONS_MFA_METHOD, "default"),
                            pair(
                                    AUDIT_EVENT_EXTENSIONS_NOTIFICATION_TYPE,
                                    expectedNotificationType));

            List<AuditService.MetadataPair> actual = Arrays.asList(metadataCaptor.getValue());

            assertTrue(expected.containsAll(actual));
            assertTrue(actual.containsAll(expected));
        }

        @ParameterizedTest
        @EnumSource(
                value = JourneyType.class,
                names = {"SIGN_IN"},
                mode = EnumSource.Mode.EXCLUDE)
        void shouldReturn400WhenAuthAppSecretIsInvalid(JourneyType journeyType)
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode())
                    .thenReturn(Optional.of(ErrorResponse.INVALID_AUTH_APP_SECRET));

            if (!CodeRequestType.isValidCodeRequestType(
                    CodeRequestType.SupportedCodeType.getFromMfaMethodType(MFAMethodType.AUTH_APP),
                    journeyType)) {
                return;
            }
            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP,
                                    CODE,
                                    journeyType,
                                    "not-base-32-encoded-secret"));

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_SECRET));
            verify(codeStorageService, never())
                    .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
            verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);
            verifyNoInteractions(auditService);
            verifyNoInteractions(cloudwatchMetricsService);
        }

        @Test
        void shouldReturn400ForAccountRecoveryWhenMfaResetIsNotPermitted()
                throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(phoneNumberCodeProcessor));
            when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(permissionDecisionManager.canResetMfaCode(any(), anyBoolean())).thenReturn(false);

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.SMS, CODE, ACCOUNT_RECOVERY, UK_MOBILE_NUMBER));

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED));
            assertThat(authSession.getVerifiedMfaMethodType(), equalTo(null));
            verify(phoneNumberCodeProcessor, never())
                    .processSuccessfulCodeRequest(anyString(), anyString(), any());
            verifyNoInteractions(cloudwatchMetricsService);
        }

        @ParameterizedTest
        @EnumSource(
                value = JourneyType.class,
                names = {"ACCOUNT_RECOVERY"},
                mode = EnumSource.Mode.EXCLUDE)
        void shouldNotApplyIdentityVerificationEmailCheckForNonAccountRecoveryJourneys(
                JourneyType journeyType) throws Json.JsonException {
            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
            when(authenticationAttemptsService.getCountsByJourney(anyString(), any()))
                    .thenReturn(Map.of());
            when(authenticationAttemptsService.getCountsByJourneyForSubjectIdAndRpPairwiseId(
                            anyString(), anyString(), any()))
                    .thenReturn(Map.of());

            authSession.withRecordedEmailForIdentityVerification("different-email@example.com");

            var result =
                    makeCallWithCode(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP, CODE, journeyType, AUTH_APP_SECRET));

            assertThat(result, not(hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED)));
        }
    }

    @Test
    void shouldIncrementMFAAuthenticationAttemptsCountIfIncorrectCodeEntered()
            throws Json.JsonException {
        long ttl = 3600L;
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(authAppCodeProcessor));
        when(authAppCodeProcessor.validateCode())
                .thenReturn(Optional.of(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
        when(configurationService.getReauthEnterAuthAppCodeCountTTL()).thenReturn(ttl);
        MockedStatic<NowHelper> mockedNowHelperClass = mockStatic(NowHelper.class);
        mockedNowHelperClass
                .when(() -> NowHelper.nowPlus(ttl, ChronoUnit.SECONDS))
                .thenReturn(Date.from(Instant.parse("2024-01-01T00:00:00.00Z")));

        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, CODE, REAUTHENTICATION, null);
        makeCallWithCode(codeRequest);

        verify(authenticationAttemptsService, times(1))
                .createOrIncrementCount(
                        TEST_SUBJECT_ID, 1704067200L, REAUTHENTICATION, ENTER_MFA_CODE);

        mockedNowHelperClass.close();
    }

    @Test
    void shouldIncrementReauthAttemptsCountWhenSmsCodeIncorrect() throws Json.JsonException {
        long ttl = 3600L;
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(phoneNumberCodeProcessor));
        when(phoneNumberCodeProcessor.validateCode())
                .thenReturn(Optional.of(ErrorResponse.INVALID_MFA_CODE_ENTERED));
        when(configurationService.getReauthEnterSMSCodeCountTTL()).thenReturn(ttl);
        MockedStatic<NowHelper> mockedNowHelperClass = mockStatic(NowHelper.class);
        mockedNowHelperClass
                .when(() -> NowHelper.nowPlus(ttl, ChronoUnit.SECONDS))
                .thenReturn(Date.from(Instant.parse("2024-01-01T00:00:00.00Z")));

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        CODE,
                        REAUTHENTICATION,
                        DEFAULT_SMS_METHOD.getDestination());
        var result = makeCallWithCode(codeRequest);

        assertThat(result, hasJsonBody(ErrorResponse.INVALID_MFA_CODE_ENTERED));
        verify(authenticationAttemptsService, times(1))
                .createOrIncrementCount(
                        TEST_SUBJECT_ID, 1704067200L, REAUTHENTICATION, ENTER_MFA_CODE);

        mockedNowHelperClass.close();
    }

    @Test
    void
            shouldDeleteAuthAppAuthenticationAttemptsCountAndStoreCountsInSessionIfCorrectCodeEnteredForReauthJourney()
                    throws Json.JsonException {
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(authAppCodeProcessor));
        when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());

        var existingCounts = Map.of(CountType.ENTER_PASSWORD, 5, ENTER_MFA_CODE, 4);
        when(authenticationAttemptsService.getCountsByJourneyForSubjectIdAndRpPairwiseId(
                        eq(SUBJECT_ID), any(), eq(JourneyType.REAUTHENTICATION)))
                .thenReturn(existingCounts);
        when(authenticationService.getOrGenerateSalt(userProfile)).thenReturn(SALT);

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, CODE, JourneyType.REAUTHENTICATION, null);
        makeCallWithCode(codeRequest);

        List.of(TEST_SUBJECT_ID, expectedRpPairwiseSubjectId)
                .forEach(
                        identifier ->
                                verify(
                                                authenticationAttemptsService,
                                                times(CountType.values().length))
                                        .deleteCount(
                                                eq(identifier),
                                                eq(JourneyType.REAUTHENTICATION),
                                                any()));

        verify(authSessionService, atLeastOnce())
                .updateSession(
                        argThat(
                                s ->
                                        s.getPreservedReauthCountsForAuditMap()
                                                .equals(existingCounts)));
    }

    @Test
    void
            shouldDeleteAuthAppAuthenticationAttemptsCountAndNotStoreCountsInSessionIfCorrectCodeEnteredForSigninJourney()
                    throws Json.JsonException {
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(authAppCodeProcessor));
        when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());

        var existingCounts = Map.of(CountType.ENTER_PASSWORD, 5, ENTER_MFA_CODE, 4);
        when(authenticationAttemptsService.getCountsByJourneyForSubjectIdAndRpPairwiseId(
                        eq(SUBJECT_ID), any(), eq(JourneyType.REAUTHENTICATION)))
                .thenReturn(existingCounts);

        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, CODE, JourneyType.SIGN_IN, null);
        makeCallWithCode(codeRequest);

        verify(authenticationAttemptsService, times(1))
                .deleteCount(TEST_SUBJECT_ID, JourneyType.REAUTHENTICATION, ENTER_MFA_CODE);

        verify(authSessionService, never())
                .updateSession(
                        argThat(
                                s ->
                                        Objects.equals(
                                                s.getPreservedReauthCountsForAuditMap(),
                                                existingCounts)));
    }

    private static Stream<Arguments> reauthCountTypesAndMetadata() {
        return Stream.of(
                Arguments.arguments(
                        ENTER_EMAIL,
                        MAX_RETRIES,
                        0,
                        0,
                        ReauthFailureReasons.INCORRECT_EMAIL.getValue()),
                Arguments.arguments(
                        ENTER_PASSWORD,
                        0,
                        MAX_RETRIES,
                        0,
                        ReauthFailureReasons.INCORRECT_PASSWORD.getValue()),
                Arguments.arguments(
                        ENTER_MFA_CODE,
                        0,
                        0,
                        MAX_RETRIES,
                        ReauthFailureReasons.INCORRECT_OTP.getValue()));
    }

    @ParameterizedTest
    @MethodSource("reauthCountTypesAndMetadata")
    void shouldReturnErrorIfUserHasTooManyReauthAttemptCountsOfAnyType(
            CountType countType,
            int expectedEmailAttemptCount,
            int expectedPasswordAttemptCount,
            int expectedOtpAttemptCount,
            String expectedFailureReason)
            throws Json.JsonException {
        try (MockedStatic<ClientSubjectHelper> mockedClientSubjectHelperClass =
                Mockito.mockStatic(ClientSubjectHelper.class, Mockito.CALLS_REAL_METHODS)) {
            when(authenticationAttemptsService.getCountsByJourneyForSubjectIdAndRpPairwiseId(
                            any(), any(), eq(REAUTHENTICATION)))
                    .thenReturn(Map.of(countType, MAX_RETRIES));
            when(configurationService.getInternalSectorUri())
                    .thenReturn("https://test.account.gov.uk");
            Subject subject = new Subject(TEST_SUBJECT_ID);
            mockedClientSubjectHelperClass
                    .when(
                            () ->
                                    ClientSubjectHelper.getSubject(
                                            eq(userProfile),
                                            any(AuthSessionItem.class),
                                            any(AuthenticationService.class)))
                    .thenReturn(subject);

            var codeRequest =
                    new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, CODE, REAUTHENTICATION, null);
            var result = makeCallWithCode(codeRequest);

            verify(auditService, times(1))
                    .submitAuditEvent(
                            FrontendAuditableEvent.AUTH_REAUTH_FAILED,
                            AUDIT_CONTEXT,
                            pair("rpPairwiseId", subject.getValue()),
                            pair("incorrect_email_attempt_count", expectedEmailAttemptCount),
                            pair("incorrect_password_attempt_count", expectedPasswordAttemptCount),
                            pair("incorrect_otp_code_attempt_count", expectedOtpAttemptCount),
                            pair("failure-reason", expectedFailureReason));
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.REAUTH_FAILED.getValue(),
                            Map.of(
                                    ENVIRONMENT.getValue(),
                                    configurationService.getEnvironment(),
                                    FAILURE_REASON.getValue(),
                                    expectedFailureReason));

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS));
        }
    }

    private APIGatewayProxyResponseEvent makeCallWithCode(CodeRequest mfaCodeRequest)
            throws Json.JsonException {
        var body = objectMapper.writeValueAsString(mfaCodeRequest);
        var event = apiRequestEventWithHeadersAndBody(VALID_HEADERS, body);
        return handler.handleRequest(event, context);
    }

    private void assertAuditEventSubmittedWithMetadata(
            AuditableEvent event, AuditService.MetadataPair... pairs) {
        verify(auditService).submitAuditEvent(event, AUDIT_CONTEXT, pairs);
    }

    @Test
    void shouldLogExceptionWhenClientSubjectHelperThrowsException() throws Json.JsonException {
        try (MockedStatic<ClientSubjectHelper> mockedClientSubjectHelper =
                mockStatic(ClientSubjectHelper.class)) {
            RuntimeException testException = new RuntimeException("Test exception");
            mockedClientSubjectHelper
                    .when(() -> ClientSubjectHelper.getSubject(any(), any(), any()))
                    .thenThrow(testException);

            when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                    .thenReturn(Optional.of(authAppCodeProcessor));
            when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());

            var body =
                    objectMapper.writeValueAsString(
                            new VerifyMfaCodeRequest(
                                    MFAMethodType.AUTH_APP, CODE, REGISTRATION, AUTH_APP_SECRET));
            var event =
                    apiRequestEventWithHeadersAndBody(VALID_HEADERS_WITHOUT_AUDIT_ENCODED, body);

            handler.handleRequest(event, context);

            assertThat(logging.events(), hasItem(withExceptionMessage("Test exception")));
            assertThat(
                    logging.events(),
                    hasItem(
                            withMessageContaining(
                                    "Failed to derive Internal Common Subject Identifier. Defaulting to UNKNOWN.")));
        }
    }

    private static Stream<Arguments> validSmsOtpJourneyTypesWithMfaNotificationType() {
        return Stream.of(
                Arguments.of(JourneyType.SIGN_IN, MFA_SMS.name()),
                Arguments.of(JourneyType.PASSWORD_RESET_MFA, MFA_SMS.name()),
                Arguments.of(REAUTHENTICATION, MFA_SMS.name()),
                Arguments.of(ACCOUNT_RECOVERY, VERIFY_PHONE_NUMBER.name()),
                Arguments.of(REGISTRATION, VERIFY_PHONE_NUMBER.name()));
    }

    @ParameterizedTest
    @MethodSource("validSmsOtpJourneyTypesWithMfaNotificationType")
    void shouldIncludeCorrectNotificationTypeForSmsMfaJourneyTypes(
            JourneyType journeyType, String expectedNotificationType) throws Json.JsonException {
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(phoneNumberCodeProcessor));
        when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
        when(mfaMethodsService.getMfaMethods(EMAIL))
                .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));

        if (List.of(JourneyType.ACCOUNT_RECOVERY, JourneyType.REGISTRATION).contains(journeyType)) {
            authSession.setIsNewAccount(AuthSessionItem.AccountState.NEW);
        } else {
            authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);
        }

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, CODE, journeyType, DEFAULT_SMS_METHOD.getDestination());

        if (!CodeRequestType.isValidCodeRequestType(
                CodeRequestType.SupportedCodeType.getFromMfaMethodType(
                        codeRequest.getMfaMethodType()),
                codeRequest.getJourneyType())) {
            return;
        }

        var result = makeCallWithCode(codeRequest);

        assertThat(result, hasStatus(204));
        assertThat(authSession.getVerifiedMfaMethodType(), equalTo(MFAMethodType.SMS));
        assertEquals(MEDIUM_LEVEL, authSession.getAchievedCredentialStrength());
        verify(phoneNumberCodeProcessor)
                .processSuccessfulCodeRequest(anyString(), anyString(), eq(userProfile));
        verify(codeStorageService, never())
                .saveBlockedForEmail(EMAIL, CODE_BLOCKED_KEY_PREFIX, 900L);
        verify(codeStorageService, never()).deleteIncorrectMfaCodeAttemptsCount(EMAIL);

        boolean isAccountRecoveryJourney = journeyType.equals(ACCOUNT_RECOVERY);

        var authCodeVerifiedEvent = captureAuthCodeVerifiedEvent();
        assertEquals(MFAMethodType.SMS.getValue(), authCodeVerifiedEvent.extensions().mfaType());
        assertEquals(
                isAccountRecoveryJourney, authCodeVerifiedEvent.extensions().accountRecovery());
        assertEquals(String.valueOf(journeyType), authCodeVerifiedEvent.extensions().journeyType());
        assertEquals(CODE, authCodeVerifiedEvent.extensions().mfaCodeEntered());
        assertEquals("default", authCodeVerifiedEvent.extensions().mfaMethod());
        assertEquals(
                expectedNotificationType, authCodeVerifiedEvent.extensions().notificationType());
    }

    @Test
    void shouldCallCorrectSmsOtpReceivedWhenSmsCodeIsValid() throws Json.JsonException {
        // Arrange
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(phoneNumberCodeProcessor));
        when(phoneNumberCodeProcessor.validateCode()).thenReturn(Optional.empty());
        when(mfaMethodsService.getMfaMethods(EMAIL))
                .thenReturn(Result.success(List.of(DEFAULT_SMS_METHOD)));
        authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        CODE,
                        JourneyType.SIGN_IN,
                        DEFAULT_SMS_METHOD.getDestination());

        // Act
        var result = makeCallWithCode(codeRequest);

        // Assert
        assertThat(result, hasStatus(204));
        verify(userActionsManager)
                .correctSmsOtpReceived(
                        argThat(pc -> pc.authSessionItem() != null), eq(JourneyType.SIGN_IN));
    }

    @Test
    void shouldCallCorrectAuthAppOtpReceivedWhenAuthAppCodeIsValid() throws Json.JsonException {
        // Arrange
        when(mfaCodeProcessorFactory.getMfaCodeProcessor(any(), any(CodeRequest.class), any()))
                .thenReturn(Optional.of(authAppCodeProcessor));
        when(authAppCodeProcessor.validateCode()).thenReturn(Optional.empty());
        authSession.setIsNewAccount(AuthSessionItem.AccountState.EXISTING);

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, CODE, JourneyType.SIGN_IN, AUTH_APP_SECRET);

        // Act
        var result = makeCallWithCode(codeRequest);

        // Assert
        assertThat(result, hasStatus(204));
        verify(userActionsManager)
                .correctAuthAppOtpReceived(
                        argThat(pc -> pc.authSessionItem() != null), eq(JourneyType.SIGN_IN));
    }

    private AuthCodeVerified captureAuthCodeVerifiedEvent() {
        var argCaptor = ArgumentCaptor.forClass(AuthCodeVerified.class);
        verify(structuredAuditService).submitAuditEvent(argCaptor.capture());
        return argCaptor.getValue();
    }
}
