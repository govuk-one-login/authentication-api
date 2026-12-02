package uk.gov.di.authentication.frontendapi.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.google.gson.JsonParser;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import uk.gov.di.audit.AuditContext;
import uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent;
import uk.gov.di.authentication.frontendapi.entity.CheckUserExistsResponse;
import uk.gov.di.authentication.frontendapi.entity.passkeys.PasskeyRetrieveError;
import uk.gov.di.authentication.frontendapi.services.passkeys.PasskeysService;
import uk.gov.di.authentication.shared.entity.AuthSessionItem;
import uk.gov.di.authentication.shared.entity.CredentialTrustLevel;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.PriorityIdentifier;
import uk.gov.di.authentication.shared.entity.Result;
import uk.gov.di.authentication.shared.entity.TermsAndConditions;
import uk.gov.di.authentication.shared.entity.UserCredentials;
import uk.gov.di.authentication.shared.entity.UserProfile;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.serialization.Json;
import uk.gov.di.authentication.shared.services.AuditService;
import uk.gov.di.authentication.shared.services.AuthSessionService;
import uk.gov.di.authentication.shared.services.AuthenticationService;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.shared.services.SerializationService;
import uk.gov.di.authentication.shared.services.mfa.MFAMethodsService;
import uk.gov.di.authentication.sharedtest.helper.CommonTestVariables;
import uk.gov.di.authentication.sharedtest.logging.CaptureLoggingExtension;
import uk.gov.di.authentication.userpermissions.PermissionDecisionManager;
import uk.gov.di.authentication.userpermissions.entity.Decision;
import uk.gov.di.authentication.userpermissions.entity.DecisionError;
import uk.gov.di.authentication.userpermissions.entity.LockoutInformation;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static java.lang.String.format;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_ACCOUNT_TEMPORARILY_LOCKED;
import static uk.gov.di.authentication.shared.services.AuditService.MetadataPair.pair;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.CLIENT_SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.DI_PERSISTENT_SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.ENCODED_DEVICE_DETAILS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.INTERNAL_COMMON_SUBJECT_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.IP_ADDRESS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.PUBLIC_SUBJECT_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.SESSION_ID;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.VALID_HEADERS;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.VALID_HEADERS_WITHOUT_AUDIT_ENCODED;
import static uk.gov.di.authentication.sharedtest.helper.RequestEventHelper.contextWithSourceIp;
import static uk.gov.di.authentication.sharedtest.logging.LogEventMatcher.withMessageContaining;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

class CheckUserExistsHandlerTest {

    private final Context context = mock(Context.class);
    private final AuthenticationService authenticationService = mock(AuthenticationService.class);
    private final AuditService auditService = mock(AuditService.class);
    private final AuthSessionService authSessionService = mock(AuthSessionService.class);
    private final ConfigurationService configurationService = mock(ConfigurationService.class);
    private final CodeStorageService codeStorageService = mock(CodeStorageService.class);
    private final PermissionDecisionManager permissionDecisionManager =
            mock(PermissionDecisionManager.class);
    private final MFAMethodsService mfaMethodsService = mock(MFAMethodsService.class);
    private final PasskeysService passkeysService = mock(PasskeysService.class);
    private CheckUserExistsHandler handler;
    private static final Json objectMapper = SerializationService.getInstance();
    private static final String CLIENT_ID = "test-client-id";
    private static final String SECTOR_HOST = "sector-identifier";
    private final AuthSessionItem authSession =
            new AuthSessionItem()
                    .withSessionId(SESSION_ID)
                    .withRequestedCredentialStrength(CredentialTrustLevel.MEDIUM_LEVEL)
                    .withClientId(CLIENT_ID)
                    .withRpSectorIdentifierHost(SECTOR_HOST)
                    .withInternalCommonSubjectId(INTERNAL_COMMON_SUBJECT_ID);
    private static final Subject SUBJECT = new Subject();
    private static final String EMAIL_ADDRESS = "joe.bloggs@digital.cabinet-office.gov.uk";
    private static final ByteBuffer SALT =
            ByteBuffer.wrap("a-test-salt".getBytes(StandardCharsets.UTF_8));
    private static final BearerAccessToken ADAPI_BEARER_ACCESS_TOKEN =
            new BearerAccessToken("adapi_bearer");
    private static final String YESTERDAY = LocalDateTime.now().minusDays(1).toString();
    private static final String ONE_HOUR_AGO = LocalDateTime.now().minusHours(1).toString();
    private static final String TWO_WEEKS_AGO = LocalDateTime.now().minusWeeks(2).toString();

    private static final AuditContext AUDIT_CONTEXT =
            new AuditContext(
                    CLIENT_ID,
                    CLIENT_SESSION_ID,
                    SESSION_ID,
                    AuditService.UNKNOWN,
                    EMAIL_ADDRESS,
                    IP_ADDRESS,
                    AuditService.UNKNOWN,
                    DI_PERSISTENT_SESSION_ID,
                    ENCODED_DEVICE_DETAILS);

    @RegisterExtension
    public final CaptureLoggingExtension logging =
            new CaptureLoggingExtension(CheckUserExistsHandler.class);

    @AfterEach
    void tearDown() {
        assertThat(logging.events(), not(hasItem(withMessageContaining(SESSION_ID))));
    }

    @BeforeEach
    void setup() {
        when(context.getAwsRequestId()).thenReturn("aws-session-id");
        when(configurationService.getMaxPasswordRetries()).thenReturn(5);
        when(codeStorageService.isBlockedForEmail(any(), any())).thenReturn(false);
        when(configurationService.getInternalSectorUri()).thenReturn("https://test.account.gov.uk");
        when(passkeysService.hasActivePasskey(PUBLIC_SUBJECT_ID, SESSION_ID))
                .thenReturn(Result.success(false));

        handler =
                new CheckUserExistsHandler(
                        configurationService,
                        authSessionService,
                        authenticationService,
                        auditService,
                        permissionDecisionManager,
                        mfaMethodsService,
                        passkeysService);
        reset(authenticationService);
        reset(permissionDecisionManager);

        // Setup default PermissionDecisionManager behavior after reset
        when(permissionDecisionManager.canReceivePassword(any(), any()))
                .thenReturn(Result.success(new Decision.Permitted(0)));
        when(permissionDecisionManager.canVerifyMfaOtp(any(), any()))
                .thenReturn(Result.success(new Decision.Permitted(0)));
    }

    @Nested
    class WhenUserExists {
        private UserProfile userProfile;

        @BeforeEach
        void setup() {
            authSessionExists();
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(false);
            userProfile =
                    generateUserProfile().withPhoneNumber(CommonTestVariables.UK_MOBILE_NUMBER);
            setupUserProfileAndClient(Optional.of(userProfile));
        }

        @Test
        void shouldReturn200WithRelevantMfaMethod() {
            MFAMethod mfaMethod1 = verifiedMfaMethod(MFAMethodType.AUTH_APP, false);
            MFAMethod mfaMethod2 = verifiedMfaMethod(MFAMethodType.SMS, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(
                            new UserCredentials().withMfaMethods(List.of(mfaMethod1, mfaMethod2)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);
            var phoneNumber = CommonTestVariables.UK_MOBILE_NUMBER;

            assertThat(result, hasStatus(200));
            var expectedResponse =
                    format(
                            """
                    {"email":%s,
                    "doesUserExist":true,
                    "mfaMethodType":"SMS",
                    "phoneNumberLastThree":"%s",
                    "lockoutInformation":[],
                    "hasActivePasskey":false,
                    "needsForcedMFAResetAfterMFACheck":false,
                    "shouldSuppressPasskeyRegistrationPrompt":false}
                    """,
                            EMAIL_ADDRESS, phoneNumber.substring(phoneNumber.length() - 3));
            assertEquals(
                    JsonParser.parseString(result.getBody()),
                    JsonParser.parseString(expectedResponse));
            verify(authSessionService)
                    .updateSessionAttribute(
                            SESSION_ID,
                            AuthSessionItem.ATTRIBUTE_INTERNAL_COMMON_SUBJECT_ID,
                            getExpectedInternalPairwiseId());
        }

        private static Stream<Arguments> mfaMethodsToExpectedResponseFields() {
            var phoneNumber = CommonTestVariables.UK_MOBILE_NUMBER;
            var defaultSmsMethod =
                    MFAMethod.smsMfaMethod(
                            true, true, phoneNumber, PriorityIdentifier.DEFAULT, "some-identifier");
            var defaultAuthAppMethod =
                    MFAMethod.authAppMfaMethod(
                            "some-credential",
                            true,
                            true,
                            PriorityIdentifier.DEFAULT,
                            "auth-app-mfa-id");
            return Stream.of(
                    Arguments.of(
                            defaultSmsMethod,
                            MFAMethodType.SMS,
                            phoneNumber.substring(phoneNumber.length() - 3)),
                    Arguments.of(defaultAuthAppMethod, MFAMethodType.AUTH_APP, null));
        }

        @ParameterizedTest
        @MethodSource("mfaMethodsToExpectedResponseFields")
        void shouldReturn200WithRelevantMfaMethodForMigratedUser(
                MFAMethod mfaMethod,
                MFAMethodType expectedMfaMethodType,
                String expectedPhoneNumberLastThree) {
            var userProfilWithMigratedMethods = generateUserProfile().withMfaMethodsMigrated(true);
            setupUserProfileAndClient(Optional.of(userProfilWithMigratedMethods));
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(mfaMethod)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var expectedFormattedAndRedactedPhoneNumber =
                    expectedPhoneNumberLastThree == null
                            ? "null"
                            : format("\"%s\"", expectedPhoneNumberLastThree);
            var expectedResponse =
                    format(
                            """
                    {"email":%s,
                    "doesUserExist":true,
                    "mfaMethodType":"%s",
                    "phoneNumberLastThree": %s,
                    "lockoutInformation":[],
                    "hasActivePasskey":false,
                    "needsForcedMFAResetAfterMFACheck":false,
                    "shouldSuppressPasskeyRegistrationPrompt":false}
                    """,
                            EMAIL_ADDRESS,
                            expectedMfaMethodType,
                            expectedFormattedAndRedactedPhoneNumber);
            assertEquals(
                    JsonParser.parseString(expectedResponse),
                    JsonParser.parseString(result.getBody()));
            verify(authSessionService)
                    .updateSessionAttribute(
                            SESSION_ID,
                            AuthSessionItem.ATTRIBUTE_INTERNAL_COMMON_SUBJECT_ID,
                            getExpectedInternalPairwiseId());
        }

        @Test
        void shouldSubmitTheRelevantAuditEvent() {
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            verify(auditService)
                    .submitAuditEvent(
                            FrontendAuditableEvent.AUTH_CHECK_USER_KNOWN_EMAIL,
                            AUDIT_CONTEXT.withSubjectId(getExpectedInternalPairwiseId()),
                            pair("has_active_passkey", "false"),
                            pair("rpPairwiseId", getExpectedRpPairwiseId()));
        }

        @ValueSource(booleans = {true, false})
        @ParameterizedTest
        void shouldIncludeWhetherTheUserHasAnActivePasskeyOnAuthCheckUserKnownEmail(
                Boolean hasActivePasskey) {
            when(passkeysService.hasActivePasskey(userProfile.getPublicSubjectID(), SESSION_ID))
                    .thenReturn(Result.success((hasActivePasskey)));
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS, true), context);

            assertThat(result, hasStatus(200));
            verify(auditService)
                    .submitAuditEvent(
                            FrontendAuditableEvent.AUTH_CHECK_USER_KNOWN_EMAIL,
                            AUDIT_CONTEXT.withSubjectId(getExpectedInternalPairwiseId()),
                            pair("has_active_passkey", hasActivePasskey.toString()),
                            pair("rpPairwiseId", getExpectedRpPairwiseId()));
        }

        @Test
        void checkAuditEventStillEmittedWhenTICFHeaderNotProvided() {
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));
            var req = userExistsRequest(EMAIL_ADDRESS);
            req.setHeaders(VALID_HEADERS_WITHOUT_AUDIT_ENCODED);

            var result = handler.handleRequest(req, context);

            assertThat(result, hasStatus(200));
            verify(auditService)
                    .submitAuditEvent(
                            FrontendAuditableEvent.AUTH_CHECK_USER_KNOWN_EMAIL,
                            AUDIT_CONTEXT
                                    .withSubjectId(getExpectedInternalPairwiseId())
                                    .withTxmaAuditEncoded(AuditService.UNKNOWN),
                            pair("has_active_passkey", "false"),
                            pair("rpPairwiseId", getExpectedRpPairwiseId()));
        }

        @Test
        void shouldReturn200WithLockInformationIfUserExistsAndMfaIsAuthApp() {
            var lockoutExpiry = java.time.Instant.now().plusSeconds(15);
            var signInLockout =
                    new Decision.TemporarilyLockedOut(
                            uk.gov.di.authentication.userpermissions.entity.ForbiddenReason
                                    .EXCEEDED_INCORRECT_PASSWORD_SUBMISSION_LIMIT,
                            5,
                            lockoutExpiry,
                            false);
            var passwordResetLockout =
                    new Decision.TemporarilyLockedOut(
                            uk.gov.di.authentication.userpermissions.entity.ForbiddenReason
                                    .EXCEEDED_INCORRECT_PASSWORD_SUBMISSION_LIMIT,
                            5,
                            lockoutExpiry,
                            false);

            when(permissionDecisionManager.canVerifyMfaOtp(eq(JourneyType.SIGN_IN), any()))
                    .thenReturn(Result.success(signInLockout));
            when(permissionDecisionManager.canVerifyMfaOtp(
                            eq(JourneyType.PASSWORD_RESET_MFA), any()))
                    .thenReturn(Result.success(passwordResetLockout));

            MFAMethod mfaMethod1 = verifiedMfaMethod(MFAMethodType.AUTH_APP, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(mfaMethod1)));
            var event = userExistsRequest(EMAIL_ADDRESS);

            var result = handler.handleRequest(event, context);
            verify(authSessionService)
                    .updateSessionAttribute(
                            SESSION_ID, AuthSessionItem.ATTRIBUTE_EMAIL, EMAIL_ADDRESS);
            assertThat(result, hasStatus(200));

            var expectedResponse =
                    new CheckUserExistsResponse(
                            EMAIL_ADDRESS,
                            true,
                            MFAMethodType.AUTH_APP,
                            null,
                            List.of(
                                    new LockoutInformation(
                                            "codeBlock",
                                            MFAMethodType.AUTH_APP,
                                            lockoutExpiry.getEpochSecond(),
                                            JourneyType.SIGN_IN),
                                    new LockoutInformation(
                                            "codeBlock",
                                            MFAMethodType.AUTH_APP,
                                            lockoutExpiry.getEpochSecond(),
                                            JourneyType.PASSWORD_RESET_MFA)),
                            false,
                            false,
                            false);
            assertThat(result, hasJsonBody(expectedResponse));
        }

        @Test
        void shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseForNonMigratedUserWhenFlagDisabled()
                throws Json.JsonException {
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(false);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void
                shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseForNonMigratedUserWithDomesticNumber()
                        throws Json.JsonException {
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(
                            Result.success(
                                    List.of(
                                            MFAMethod.smsMfaMethod(
                                                    true,
                                                    true,
                                                    CommonTestVariables.UK_MOBILE_NUMBER,
                                                    PriorityIdentifier.DEFAULT,
                                                    "sms-id"))));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseForMigratedUserWithDomesticNumber()
                throws Json.JsonException {
            var migratedUserProfile = generateUserProfile().withMfaMethodsMigrated(true);
            setupUserProfileAndClient(Optional.of(migratedUserProfile));
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);

            var domesticSms =
                    MFAMethod.smsMfaMethod(
                            true,
                            true,
                            CommonTestVariables.UK_MOBILE_NUMBER,
                            PriorityIdentifier.DEFAULT,
                            "sms-id");
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(domesticSms)));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(Result.success(List.of(domesticSms)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void
                shouldReturnNeedsForcedMFAResetAfterMFACheckMatchingFlagForNonMigratedUserWithInternationalNumber(
                        boolean featureFlagEnabled) throws Json.JsonException {
            var phoneNumber = CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER;
            var internationalUserProfile = generateUserProfile().withPhoneNumber(phoneNumber);
            setupUserProfileAndClient(Optional.of(internationalUserProfile));
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled())
                    .thenReturn(featureFlagEnabled);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(
                            Result.success(
                                    List.of(
                                            MFAMethod.smsMfaMethod(
                                                    true,
                                                    true,
                                                    phoneNumber,
                                                    PriorityIdentifier.DEFAULT,
                                                    "sms-id"))));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(
                    featureFlagEnabled, checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void
                shouldReturnNeedsForcedMFAResetAfterMFACheckMatchingFlagForMigratedUserWithInternationalNumber(
                        boolean featureFlagEnabled) throws Json.JsonException {
            var migratedUserProfile = generateUserProfile().withMfaMethodsMigrated(true);
            setupUserProfileAndClient(Optional.of(migratedUserProfile));
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled())
                    .thenReturn(featureFlagEnabled);

            var internationalSms =
                    MFAMethod.smsMfaMethod(
                            true,
                            true,
                            CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER,
                            PriorityIdentifier.DEFAULT,
                            "sms-id");
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(internationalSms)));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(Result.success(List.of(internationalSms)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(
                    featureFlagEnabled, checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseForNonMigratedUserWithAuthApp()
                throws Json.JsonException {
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);
            MFAMethod authAppMethod = verifiedMfaMethod(MFAMethodType.AUTH_APP, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(authAppMethod)));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(
                            Result.success(
                                    List.of(
                                            MFAMethod.authAppMfaMethod(
                                                    "some-credential",
                                                    true,
                                                    true,
                                                    PriorityIdentifier.DEFAULT,
                                                    "auth-app-id"))));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseForMigratedUserWithAuthApp()
                throws Json.JsonException {
            var migratedUserProfile = generateUserProfile().withMfaMethodsMigrated(true);
            setupUserProfileAndClient(Optional.of(migratedUserProfile));
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);

            var authAppMethod =
                    MFAMethod.authAppMfaMethod(
                            "some-credential",
                            true,
                            true,
                            PriorityIdentifier.DEFAULT,
                            "auth-app-id");
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(authAppMethod)));
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(Result.success(List.of(authAppMethod)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void
                shouldReturnNeedsForcedMFAResetAfterMFACheckAsTrueForInternationalNumberRegardlessOfCredentialStrength()
                        throws Json.JsonException {
            var lowTrustAuthSession =
                    new AuthSessionItem()
                            .withSessionId(SESSION_ID)
                            .withRequestedCredentialStrength(CredentialTrustLevel.LOW_LEVEL)
                            .withClientId(CLIENT_ID)
                            .withRpSectorIdentifierHost(SECTOR_HOST);
            when(authSessionService.getSessionFromRequestHeaders(any()))
                    .thenReturn(Optional.of(lowTrustAuthSession));
            var internationalUserProfile =
                    generateUserProfile()
                            .withPhoneNumber(CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER);
            setupUserProfileAndClient(Optional.of(internationalUserProfile));
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));
            var internationalSms =
                    MFAMethod.smsMfaMethod(
                            true,
                            true,
                            CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER,
                            PriorityIdentifier.DEFAULT,
                            "sms-id");
            when(mfaMethodsService.getMfaMethods(
                            any(UserProfile.class), any(UserCredentials.class), eq(true)))
                    .thenReturn(Result.success(List.of(internationalSms)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertTrue(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void shouldReturnNeedsForcedMFAResetAfterMFACheckAsFalseWhenUserDoesNotExist()
                throws Json.JsonException {
            setupUserProfileAndClient(Optional.empty());
            when(configurationService.isForcedMFAResetAfterMFACheckEnabled()).thenReturn(true);

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());
        }

        @Test
        void shouldReturnNoRedactedPhoneNumberIfNotPresent() throws Json.JsonException {
            setupUserProfileAndClient(Optional.of(generateUserProfile()));

            MFAMethod mfaMethod = verifiedMfaMethod(MFAMethodType.SMS, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(mfaMethod)));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(EMAIL_ADDRESS, checkUserExistsResponse.email());
            assertNull(checkUserExistsResponse.phoneNumberLastThree());
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void shouldReturnResultOfHasActivePasskeysWhenSupportPasskeyUsageIsTrue(
                boolean hasActivePasskey) throws Json.JsonException {
            MFAMethod mfaMethod = verifiedMfaMethod(MFAMethodType.SMS, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(mfaMethod)));
            when(passkeysService.hasActivePasskey(userProfile.getPublicSubjectID(), SESSION_ID))
                    .thenReturn(Result.success(hasActivePasskey));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS, true), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(hasActivePasskey, checkUserExistsResponse.hasActivePasskey());
        }

        private static Stream<Arguments> dateTimesToExpectedShouldSuppressPrompts() {
            return Stream.of(Arguments.of(YESTERDAY, false), Arguments.of(ONE_HOUR_AGO, true));
        }

        @ParameterizedTest
        @MethodSource("dateTimesToExpectedShouldSuppressPrompts")
        void shouldIndicateThatPasskeyPromptShouldBeSuppressedWhenAccountIsLessThanTwoHoursOld(
                String createdAtTimestamp, boolean expectedShouldSuppressPasskeyPrompt)
                throws Json.JsonException {
            var userProfile = generateUserProfile().withCreated(createdAtTimestamp);
            setupUserProfileAndClient(Optional.of(userProfile));
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(
                    expectedShouldSuppressPasskeyPrompt,
                    checkUserExistsResponse.shouldSuppressPasskeyRegistrationPrompt());
        }

        private static Stream<Arguments> skippedDateTimesToExpectedShouldSuppressPrompts() {
            return Stream.of(Arguments.of(TWO_WEEKS_AGO, false), Arguments.of(YESTERDAY, true));
        }

        @ParameterizedTest
        @MethodSource("skippedDateTimesToExpectedShouldSuppressPrompts")
        void shouldIndicateThatPasskeyPromptShouldBeSuppressedWhenUserHasRecentlySkipped(
                String skippedAtTimestamp, boolean expectedShouldSuppressPasskeyPrompt)
                throws Json.JsonException {
            var oneWeekInMinutes = 10080L;
            when(configurationService.getPasskeyPromptSuppressionInMinutes())
                    .thenReturn(oneWeekInMinutes);

            var userProfile =
                    generateUserProfile()
                            .withCreated(TWO_WEEKS_AGO)
                            .withLastSkippedAddingPasskey(skippedAtTimestamp);
            setupUserProfileAndClient(Optional.of(userProfile));
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertEquals(
                    expectedShouldSuppressPasskeyPrompt,
                    checkUserExistsResponse.shouldSuppressPasskeyRegistrationPrompt());
        }

        @Test
        void shouldReturnNullForHasActivePasskeyIfPasskeysServiceReturnsFailure()
                throws Json.JsonException {
            MFAMethod mfaMethod = verifiedMfaMethod(MFAMethodType.SMS, true);
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of(mfaMethod)));

            when(passkeysService.hasActivePasskey(userProfile.getPublicSubjectID(), SESSION_ID))
                    .thenReturn(
                            Result.failure(
                                    PasskeyRetrieveError.ERROR_RESPONSE_FROM_PASSKEY_RETRIEVE));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS, true), context);

            assertThat(result, hasStatus(200));
            var checkUserExistsResponse =
                    objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
            assertNull(checkUserExistsResponse.hasActivePasskey());
        }

        @Test
        void shouldReturn400AndSaveEmailInUserSessionIfUserAccountIsLocked() {
            var lockedOutDecision =
                    new Decision.TemporarilyLockedOut(
                            uk.gov.di.authentication.userpermissions.entity.ForbiddenReason
                                    .EXCEEDED_INCORRECT_PASSWORD_SUBMISSION_LIMIT,
                            5,
                            java.time.Instant.now().plusSeconds(3600),
                            false);
            when(permissionDecisionManager.canReceivePassword(any(), any()))
                    .thenReturn(Result.success(lockedOutDecision));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.ACCT_TEMPORARILY_LOCKED));
            verify(authSessionService)
                    .updateSessionAttribute(
                            SESSION_ID, AuthSessionItem.ATTRIBUTE_EMAIL, EMAIL_ADDRESS);
            verify(auditService)
                    .submitAuditEvent(
                            AUTH_ACCOUNT_TEMPORARILY_LOCKED,
                            AUDIT_CONTEXT.withSubjectId(getExpectedInternalPairwiseId()),
                            pair("number_of_attempts_user_allowed_to_login", 5));
        }

        @Test
        void shouldResetVerificationInformationOnLockedAccountPathWhenEmailChanges() {
            authSessionExistsWithEmail("previous.email@example.com");
            var lockedOutDecision =
                    new Decision.TemporarilyLockedOut(
                            uk.gov.di.authentication.userpermissions.entity.ForbiddenReason
                                    .EXCEEDED_INCORRECT_PASSWORD_SUBMISSION_LIMIT,
                            5,
                            java.time.Instant.now().plusSeconds(3600),
                            false);
            when(permissionDecisionManager.canReceivePassword(any(), any()))
                    .thenReturn(Result.success(lockedOutDecision));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.ACCT_TEMPORARILY_LOCKED));
            verify(authSessionService).resetVerificationInformation(SESSION_ID);
            verify(authSessionService)
                    .updateSessionAttribute(
                            SESSION_ID, AuthSessionItem.ATTRIBUTE_EMAIL, EMAIL_ADDRESS);
        }
    }

    @Test
    void shouldLowercaseEmailFromRequestBeforeLookup() throws Json.JsonException {
        authSessionExists();
        var mixedCaseEmail = "Joe.Bloggs@Digital.Cabinet-Office.Gov.UK";
        setupUserProfileAndClient(Optional.empty());

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(
                                format(
                                        "{\"email\": \"%s\", \"supportPasskeyUsage\": false}",
                                        mixedCaseEmail))
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(200));
        var checkUserExistsResponse =
                objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
        assertThat(checkUserExistsResponse.email(), equalTo(EMAIL_ADDRESS));
        verify(authenticationService, atLeastOnce()).getUserProfileByEmailMaybe(EMAIL_ADDRESS);
    }

    @Test
    void shouldCallHasActivePasskeyWhenFeatureFlagNotInRequestBody() throws Json.JsonException {
        authSessionExists();
        var userProfile =
                generateUserProfile().withPhoneNumber(CommonTestVariables.UK_MOBILE_NUMBER);
        setupUserProfileAndClient(Optional.of(userProfile));
        when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                .thenReturn(new UserCredentials().withMfaMethods(List.of()));
        when(passkeysService.hasActivePasskey(PUBLIC_SUBJECT_ID, SESSION_ID))
                .thenReturn(Result.success(false));

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(format("{\"email\": \"%s\"}", EMAIL_ADDRESS))
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(200));
        var checkUserExistsResponse =
                objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
        assertFalse(checkUserExistsResponse.hasActivePasskey());
        verify(passkeysService).hasActivePasskey(PUBLIC_SUBJECT_ID, SESSION_ID);
    }

    private static Stream<Arguments>
            emailAddressOnSessionInRequestAndWhetherReverificationIsReset() {
        return Stream.of(
                Arguments.of("another.email@example.com", EMAIL_ADDRESS, true),
                Arguments.of(EMAIL_ADDRESS, EMAIL_ADDRESS, false),
                Arguments.of(null, EMAIL_ADDRESS, false));
    }

    @ParameterizedTest
    @MethodSource("emailAddressOnSessionInRequestAndWhetherReverificationIsReset")
    void shouldResetVerificationInformationOnSessionWhenEmailChanges(
            String emailAddressOnSession,
            String emailAddressInRequest,
            boolean verificationStateShouldBeWiped) {
        authSessionExistsWithEmail(emailAddressOnSession);
        var userProfile =
                generateUserProfile().withPhoneNumber(CommonTestVariables.UK_MOBILE_NUMBER);
        setupUserProfileAndClient(Optional.of(userProfile));
        when(authenticationService.getUserCredentialsFromEmail(emailAddressInRequest))
                .thenReturn(new UserCredentials().withMfaMethods(List.of()));

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(format("{\"email\": \"%s\"}", emailAddressInRequest))
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(200));
        if (verificationStateShouldBeWiped) {
            verify(authSessionService).resetVerificationInformation(SESSION_ID);
        } else {
            verify(authSessionService, never()).resetVerificationInformation(SESSION_ID);
        }
    }

    @Test
    void shouldReturn400WhenRequestBodyIsNull() {
        authSessionExists();

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(null)
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.REQUEST_MISSING_PARAMS));
    }

    @Test
    void shouldReturn400WhenRequestBodyIsEmptyJsonObject() {
        authSessionExists();

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody("{}")
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.REQUEST_MISSING_PARAMS));
    }

    @Test
    void shouldReturn400WhenRequestHasEmptyStringEmail() {
        authSessionExists();

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody("{\"email\": \"\"}")
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.EMAIL_ADDRESS_EMPTY));
    }

    @Test
    void shouldCallPasskeysServiceWhenSupportPasskeyUsageIsTrue() {
        authSessionExists();
        var userProfile =
                generateUserProfile().withPhoneNumber(CommonTestVariables.UK_MOBILE_NUMBER);
        setupUserProfileAndClient(Optional.of(userProfile));
        when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                .thenReturn(new UserCredentials().withMfaMethods(List.of()));
        when(passkeysService.hasActivePasskey(userProfile.getPublicSubjectID(), SESSION_ID))
                .thenReturn(Result.success(true));

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(
                                format(
                                        "{\"email\": \"%s\", \"supportPasskeyUsage\": true}",
                                        EMAIL_ADDRESS))
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(200));
        verify(passkeysService).hasActivePasskey(userProfile.getPublicSubjectID(), SESSION_ID);
    }

    @Test
    void shouldAcceptRequestWithUnknownFieldsAndProcessSuccessfully() throws Json.JsonException {
        authSessionExists();
        setupUserProfileAndClient(Optional.empty());

        var event =
                new APIGatewayProxyRequestEvent()
                        .withHeaders(VALID_HEADERS)
                        .withBody(
                                format(
                                        "{\"email\": \"%s\", \"supportPasskeyUsage\": false, \"unknownField\": \"value\"}",
                                        EMAIL_ADDRESS))
                        .withRequestContext(contextWithSourceIp(IP_ADDRESS));

        var result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(200));
        var checkUserExistsResponse =
                objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
        assertThat(checkUserExistsResponse.email(), equalTo(EMAIL_ADDRESS));
    }

    @Test
    void shouldReturn200IfUserDoesNotExist() throws Json.JsonException {
        authSessionExists();

        setupUserProfileAndClient(Optional.empty());

        var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

        assertThat(result, hasStatus(200));
        var checkUserExistsResponse =
                objectMapper.readValue(result.getBody(), CheckUserExistsResponse.class);
        assertThat(checkUserExistsResponse.email(), equalTo(EMAIL_ADDRESS));
        assertFalse(checkUserExistsResponse.doesUserExist());
        assertNull(checkUserExistsResponse.hasActivePasskey());
        verify(authSessionService)
                .updateSessionAttribute(
                        SESSION_ID, AuthSessionItem.ATTRIBUTE_INTERNAL_COMMON_SUBJECT_ID, null);
        verify(auditService)
                .submitAuditEvent(
                        FrontendAuditableEvent.AUTH_CHECK_USER_NO_ACCOUNT_WITH_EMAIL,
                        AUDIT_CONTEXT,
                        pair("rpPairwiseId", AuditService.UNKNOWN));
    }

    @Test
    void shouldReturn400IfRequestIsMissingEmail() {
        authSessionExists();

        var event = new APIGatewayProxyRequestEvent().withHeaders(VALID_HEADERS).withBody("{ }");
        APIGatewayProxyResponseEvent result = handler.handleRequest(event, context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.REQUEST_MISSING_PARAMS));
        verifyNoInteractions(auditService);
    }

    @Test
    void shouldReturn400IfRequestIsMissingSessionId() {
        var event = new APIGatewayProxyRequestEvent().withBody("{ }");

        var result = handler.handleRequest(event, context);

        assertEquals(400, result.getStatusCode());
        assertThat(result, hasJsonBody(ErrorResponse.SESSION_ID_MISSING));
        verifyNoInteractions(auditService);
    }

    @Test
    void shouldReturn400IfEmailAddressIsInvalid() {
        authSessionExists();

        var result = handler.handleRequest(userExistsRequest("joe.bloggs"), context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.INVALID_EMAIL_FORMAT));
        verify(auditService)
                .submitAuditEvent(
                        FrontendAuditableEvent.AUTH_CHECK_USER_INVALID_EMAIL,
                        AUDIT_CONTEXT.withEmail("joe.bloggs"));
    }

    @Test
    void shouldReturn400IfAuthSessionExpired() {
        authSessionMissing();

        var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

        assertThat(result, hasStatus(400));
        assertThat(result, hasJsonBody(ErrorResponse.SESSION_ID_MISSING));
    }

    private void authSessionExists() {
        when(authSessionService.getSessionFromRequestHeaders(any()))
                .thenReturn(Optional.of(authSession));
    }

    private void authSessionExistsWithEmail(String email) {
        when(authSessionService.getSessionFromRequestHeaders(any()))
                .thenReturn(Optional.of(authSession.withEmailAddress(email)));
    }

    private void authSessionMissing() {
        when(authSessionService.getSessionFromRequestHeaders(any())).thenReturn(Optional.empty());
    }

    private UserProfile generateUserProfile() {
        return new UserProfile()
                .withEmail(EMAIL_ADDRESS)
                .withEmailVerified(true)
                .withPublicSubjectID(PUBLIC_SUBJECT_ID)
                .withSubjectID(SUBJECT.getValue())
                .withCreated(YESTERDAY)
                .withTermsAndConditions(
                        new TermsAndConditions("1.0", NowHelper.now().toInstant().toString()));
    }

    private static String getExpectedRpPairwiseId() {
        return ClientSubjectHelper.calculatePairwiseIdentifier(
                SUBJECT.getValue(), "sector-identifier", SALT.array());
    }

    private static String getExpectedInternalPairwiseId() {
        return ClientSubjectHelper.calculatePairwiseIdentifier(
                SUBJECT.getValue(), "test.account.gov.uk", SALT.array());
    }

    private void setupUserProfileAndClient(Optional<UserProfile> maybeUserProfile) {
        maybeUserProfile.ifPresent(
                profile ->
                        when(authenticationService.getOrGenerateSalt(profile))
                                .thenReturn(SALT.array()));
        when(authenticationService.getUserProfileByEmailMaybe(EMAIL_ADDRESS))
                .thenReturn(maybeUserProfile);
    }

    private APIGatewayProxyRequestEvent userExistsRequest(String email) {
        return userExistsRequest(email, false);
    }

    private APIGatewayProxyRequestEvent userExistsRequest(
            String email, boolean supportPasskeyUsage) {
        return new APIGatewayProxyRequestEvent()
                .withHeaders(VALID_HEADERS)
                .withBody(
                        format(
                                "{\"email\": \"%s\", \"supportPasskeyUsage\": %s}",
                                email, supportPasskeyUsage))
                .withRequestContext(contextWithSourceIp(IP_ADDRESS));
    }

    private MFAMethod verifiedMfaMethod(MFAMethodType mfaMethodType, Boolean enabled) {
        return new MFAMethod(
                mfaMethodType.getValue(),
                "some-credential-value",
                true,
                enabled,
                NowHelper.nowMinus(50, ChronoUnit.DAYS).toString());
    }

    @Nested
    class PermissionDecisionManagerErrorHandling {
        @BeforeEach
        void setup() {
            authSessionExists();
        }

        private static Stream<Arguments> decisionErrorToExpectedStatusAndErrorResponse() {
            return Stream.of(
                    Arguments.of(
                            DecisionError.STORAGE_SERVICE_ERROR,
                            500,
                            ErrorResponse.STORAGE_LAYER_ERROR),
                    Arguments.of(
                            DecisionError.INVALID_USER_CONTEXT,
                            400,
                            ErrorResponse.REQUEST_MISSING_PARAMS));
        }

        @ParameterizedTest
        @MethodSource("decisionErrorToExpectedStatusAndErrorResponse")
        void shouldReturnCorrectErrorResponseForCanReceivePasswordFailure(
                DecisionError decisionError,
                int expectedStatusCode,
                ErrorResponse expectedErrorResponse) {
            when(permissionDecisionManager.canReceivePassword(any(), any()))
                    .thenReturn(Result.failure(decisionError));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(expectedStatusCode));
            assertThat(result, hasJsonBody(expectedErrorResponse));
        }

        private static Stream<Arguments> decisionErrorToExpectedErrorResponse() {
            return Stream.of(
                    Arguments.of(
                            DecisionError.STORAGE_SERVICE_ERROR,
                            ErrorResponse.STORAGE_LAYER_ERROR));
        }

        @ParameterizedTest
        @MethodSource("decisionErrorToExpectedErrorResponse")
        void shouldReturnCorrectErrorResponseForCanVerifyMfaOtpFailure(
                DecisionError decisionError, ErrorResponse expectedErrorResponse) {
            setupUserProfileAndClient(Optional.of(generateUserProfile()));
            when(authenticationService.getUserCredentialsFromEmail(EMAIL_ADDRESS))
                    .thenReturn(new UserCredentials().withMfaMethods(List.of()));
            when(permissionDecisionManager.canVerifyMfaOtp(eq(JourneyType.SIGN_IN), any()))
                    .thenReturn(Result.failure(decisionError));

            var result = handler.handleRequest(userExistsRequest(EMAIL_ADDRESS), context);

            assertThat(result, hasStatus(500));
            assertThat(result, hasJsonBody(ErrorResponse.STORAGE_LAYER_ERROR));
        }
    }
}
