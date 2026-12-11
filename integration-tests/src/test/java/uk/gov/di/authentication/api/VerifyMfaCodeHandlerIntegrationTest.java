package uk.gov.di.authentication.api;

import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import uk.gov.di.authentication.entity.VerifyMfaCodeRequest;
import uk.gov.di.authentication.frontendapi.lambda.VerifyMfaCodeHandler;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.NotificationType;
import uk.gov.di.authentication.shared.entity.PriorityIdentifier;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.IdGenerator;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.helpers.SaltHelper;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.sharedtest.basetest.ApiGatewayHandlerIntegrationTest;
import uk.gov.di.authentication.sharedtest.extensions.AuthSessionExtension;
import uk.gov.di.authentication.sharedtest.extensions.AuthenticationAttemptsStoreExtension;
import uk.gov.di.authentication.sharedtest.helper.AuditEventExpectation;
import uk.gov.di.authentication.sharedtest.helper.AuthAppStub;

import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;

import static org.awaitility.Awaitility.await;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_ACCOUNT_RECOVERY_BLOCK_REMOVED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CODE_VERIFIED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_INVALID_CODE_SENT;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_REAUTH_FAILED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_UPDATE_PROFILE_AUTH_APP;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_UPDATE_PROFILE_PHONE_NUMBER;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.sharedtest.helper.AuditAssertionsHelper.assertAuditEventExpectations;
import static uk.gov.di.authentication.sharedtest.helper.AuditAssertionsHelper.assertNoTxmaAuditEventsReceived;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.ATTEMPT_NO_FAILED_AT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_ACCOUNT_RECOVERY;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_JOURNEY_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_LOGIN_FAILURE_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_CODE_ENTERED;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_METHOD;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_NOTIFICATION_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.FAILURE_REASON;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_EMAIL_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_OTP_CODE_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_PASSWORD_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.RP_PAIRWISE_ID;

class VerifyMfaCodeHandlerIntegrationTest extends ApiGatewayHandlerIntegrationTest {
    private static final String EMAIL_ADDRESS = "test@test.com";
    private static final String USER_PASSWORD = "TestPassword123!";
    private static final String CLIENT_ID = "test-client-id";
    private static final String CLIENT_NAME = "test-client-name";
    private static final String SECTOR_IDENTIFIER_HOST = "test.com";
    public static final String CLIENT_SESSION_ID = "a-client-session-id";
    private static final String AUTH_APP_SECRET_BASE_32 = "ORSXG5BNORSXQ5A=";
    private static final String ALTERNATIVE_AUTH_APP_SECRET_BASE_32 =
            "JZ5PYIOWNZDAOBA65S5T77FEEKYCCIT2VE4RQDAJD7SO73T3LODA";
    private static final String PHONE_NUMBER = "+447700900000";
    private static final String ALTERNATIVE_PHONE_NUMBER = "+447316763843";
    private static final AuthAppStub AUTH_APP_STUB = new AuthAppStub();
    private static final Subject SUBJECT = new Subject();
    private static final String INTERNAl_SECTOR_HOST = "test.account.gov.uk";
    private final String internalCommonSubjectId =
            ClientSubjectHelper.calculatePairwiseIdentifier(
                    SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
    private final List<JourneyType> accountVerifiedJourneyTypes =
            List.of(
                    JourneyType.ACCOUNT_RECOVERY,
                    JourneyType.SIGN_IN,
                    JourneyType.PASSWORD_RESET_MFA,
                    JourneyType.REAUTHENTICATION);
    private String sessionId;

    @RegisterExtension
    protected static final AuthenticationAttemptsStoreExtension
            authenticationAttemptsStoreExtension = new AuthenticationAttemptsStoreExtension();

    @RegisterExtension
    protected static final AuthSessionExtension authSessionExtension = new AuthSessionExtension();

    @BeforeEach
    void beforeEachSetup() {
        handler =
                new VerifyMfaCodeHandler(
                        REAUTH_SIGNOUT_AND_TXMA_ENABLED_CONFIGUARION_SERVICE,
                        redisConnectionService);

        txmaAuditQueue.clear();

        this.sessionId = IdGenerator.generate();
        authSessionExtension.addSession(this.sessionId);
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        authSessionExtension.addClientIdToSession(this.sessionId, CLIENT_ID);
        authSessionExtension.addClientNameToSession(this.sessionId, CLIENT_NAME);
        authSessionExtension.addRpSectorIdentifierHostToSession(
                this.sessionId, SECTOR_IDENTIFIER_HOST);
        authSessionExtension.addHasVerifiedWithPasswordToSession(this.sessionId, true);
        setupUser(sessionId, EMAIL_ADDRESS, false);
    }

    private static Stream<Arguments> verifyMfaCodeRequest() {
        return Stream.of(
                Arguments.of(JourneyType.REGISTRATION, ALTERNATIVE_AUTH_APP_SECRET_BASE_32),
                Arguments.of(JourneyType.ACCOUNT_RECOVERY, ALTERNATIVE_AUTH_APP_SECRET_BASE_32),
                Arguments.of(JourneyType.PASSWORD_RESET_MFA, ALTERNATIVE_AUTH_APP_SECRET_BASE_32),
                Arguments.of(JourneyType.REAUTHENTICATION, ALTERNATIVE_AUTH_APP_SECRET_BASE_32),
                Arguments.of(JourneyType.SIGN_IN, null));
    }

    private static Stream<JourneyType> existingUserAuthAppJourneyTypes() {
        return Stream.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA);
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenValidAuthAppOtpCodeReturn204ForSignInOrPasswordReset(JourneyType journeyType) {
        setUpAuthAppRequest(journeyType);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest = new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenValidAuthAppOtpCodeReturn204ForSignInOrPasswordResetForMigratedUser(
            JourneyType journeyType) {
        var emailAddressOfMigratedUser = "migrated.user@example.com";
        setupUser(sessionId, emailAddressOfMigratedUser, true);

        userStore.setAccountVerified(emailAddressOfMigratedUser);
        userStore.addMfaMethodSupportingMultiple(
                emailAddressOfMigratedUser,
                MFAMethod.authAppMfaMethod(
                        AUTH_APP_SECRET_BASE_32,
                        true,
                        true,
                        PriorityIdentifier.DEFAULT,
                        "some-mfa-identifier"));
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest = new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenAuthAppMethodIsBackupReturns204ForMigratedUser(JourneyType journeyType) {
        var emailAddressOfMigratedUser = "migrated.user@example.com";
        setupUser(sessionId, emailAddressOfMigratedUser, true);

        userStore.setAccountVerified(emailAddressOfMigratedUser);
        userStore.addMfaMethodSupportingMultiple(
                emailAddressOfMigratedUser,
                MFAMethod.authAppMfaMethod(
                        AUTH_APP_SECRET_BASE_32,
                        true,
                        true,
                        PriorityIdentifier.BACKUP,
                        "some-mfa-identifier"));
        userStore.addMfaMethodSupportingMultiple(
                emailAddressOfMigratedUser,
                MFAMethod.smsMfaMethod(
                        true,
                        true,
                        "+447900000000",
                        PriorityIdentifier.DEFAULT,
                        "mfa-identifier-2"));
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest = new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));
    }

    @Test
    void whenValidAuthAppOtpRemovePhoneNumberWhenPresentAndSetAuthAppForAccountRecovery() {
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.setAccountVerified(EMAIL_ADDRESS);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(ALTERNATIVE_AUTH_APP_SECRET_BASE_32));
        assertThat(userStore.getPhoneNumberForUser(EMAIL_ADDRESS), equalTo(Optional.empty()));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(false));
    }

    @Test
    void whenValidOtpRemoveExistingAuthAppAndSetAuthAppWhenAccountRecovery() {
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.getMfaMethod(EMAIL_ADDRESS).size(), equalTo(1));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(ALTERNATIVE_AUTH_APP_SECRET_BASE_32));
        assertThat(userStore.getPhoneNumberForUser(EMAIL_ADDRESS), equalTo(Optional.empty()));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(false));
    }

    @Test
    void
            shouldReturn204DeleteMigratedMFAsAndCreateNewDefaultAuthAppWhenMigratedUserGoesThroughAccountRecovery() {
        userStore.setMfaMethodsMigrated(EMAIL_ADDRESS, true);
        userStore.addMfaMethodSupportingMultiple(
                EMAIL_ADDRESS,
                MFAMethod.smsMfaMethod(
                        true,
                        true,
                        PHONE_NUMBER,
                        PriorityIdentifier.DEFAULT,
                        "some-mfa-identifier"));
        userStore.setAccountVerified(EMAIL_ADDRESS);

        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));

        var retrievedMfaMethods = userStore.getMfaMethod(EMAIL_ADDRESS);
        assertEquals(1, retrievedMfaMethods.size());
        var mfaMethod = retrievedMfaMethods.get(0);

        assertEquals(AUTH_APP_SECRET_BASE_32, mfaMethod.getCredentialValue());
        assertEquals(PriorityIdentifier.DEFAULT.toString(), mfaMethod.getPriority());
        assertTrue(mfaMethod.isEnabled());
        assertTrue(mfaMethod.isMethodVerified());
        assertInstanceOf(UUID.class, UUID.fromString(mfaMethod.getMfaIdentifier()));
    }

    @Test
    void
            shouldReturn204DeleteMigratedMFAsAndCreateNewDefaultSMSWhenMigratedUserGoesThroughAccountRecovery() {
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        userStore.setMfaMethodsMigrated(EMAIL_ADDRESS, true);
        userStore.setAccountVerified(EMAIL_ADDRESS);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.ACCOUNT_RECOVERY, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));

        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));

        var retrievedMfaMethods = userStore.getMfaMethod(EMAIL_ADDRESS);
        assertEquals(1, retrievedMfaMethods.size());

        var mfaMethod = retrievedMfaMethods.get(0);
        assertEquals(PHONE_NUMBER, mfaMethod.getDestination());
        assertEquals(PriorityIdentifier.DEFAULT.toString(), mfaMethod.getPriority());
        assertTrue(mfaMethod.isEnabled());
        assertTrue(mfaMethod.isMethodVerified());
        assertInstanceOf(UUID.class, UUID.fromString(mfaMethod.getMfaIdentifier()));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
    }

    @Test
    void shouldReturn204WhenSuccessfulAuthAppOtpCodeRegistrationRequestAndSetMfaMethod() {
        var secret = "JZ5PYIOWNZDAOBA65S5T77FEEKYCCIT2VE4RQDAJD7SO73T3LODA";
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(secret);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, JourneyType.REGISTRATION, secret);
        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));

        var mfaMethod = userStore.getMfaMethod(EMAIL_ADDRESS);
        assertTrue(
                mfaMethod.stream()
                        .filter(t -> t.getMfaMethodType().equals(MFAMethodType.AUTH_APP.getValue()))
                        .anyMatch(
                                t ->
                                        t.getCredentialValue().equals(secret)
                                                && t.isMethodVerified()));
    }

    @Test
    void shouldReturn400WhenAuthAppSecretIsInvalidForRegistration() {
        var secret = "not-base-32-encoded-secret";
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(secret);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, JourneyType.REGISTRATION, secret);
        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_SECRET));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(false));
        assertTrue(Objects.isNull(userStore.getMfaMethod(EMAIL_ADDRESS)));
    }

    @Test
    void shouldReturn400AndNotAddAuthAppWhenAuthAppSecretIsInvalidForAccountRecovery() {
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        var secret = "not-base-32-encoded-secret";
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(secret);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, JourneyType.ACCOUNT_RECOVERY, secret);
        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_SECRET));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.getMfaMethod(EMAIL_ADDRESS).size(), equalTo(1));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(AUTH_APP_SECRET_BASE_32));
    }

    @Test
    void shouldReturn400WhenAccountRecoveryRequestHasNoPasswordVerification() {
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        authSessionExtension.addHasVerifiedWithPasswordToSession(sessionId, false);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED));
    }

    @Test
    void
            shouldReturn400AndNotModifyMfaWhenAccountRecoverySessionEmailDoesNotMatchIdentityVerificationEmail() {
        setUpSmsRequest(JourneyType.ACCOUNT_RECOVERY, PHONE_NUMBER);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(
                sessionId, "attacker@example.com");
        var code =
                redis.generateAndSavePhoneNumberCode(
                        EMAIL_ADDRESS.concat(ALTERNATIVE_PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED));

        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS), equalTo(Optional.of(PHONE_NUMBER)));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
    }

    @Test
    void
            shouldAllowInternationalNumberToResetMfaViaForcedResetWhenNoRecordedIdentityVerificationEmail() {
        setUpSmsRequest(JourneyType.ACCOUNT_RECOVERY, INTERNATIONAL_MOBILE_NUMBER);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(sessionId, null);
        handler =
                new VerifyMfaCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);
        var code =
                redis.generateAndSavePhoneNumberCode(
                        EMAIL_ADDRESS.concat(INTERNATIONAL_MOBILE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        INTERNATIONAL_MOBILE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertThat(response, not(hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED)));

        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS),
                equalTo(Optional.of(INTERNATIONAL_MOBILE_NUMBER)));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
    }

    @Test
    void shouldReturn400ForAccountRecoveryWhenRecordedEmailForIdentityVerificationIsNotPresent() {
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(sessionId, null);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.MFA_RESET_NOT_PERMITTED));
        assertThat(userStore.getMfaMethod(EMAIL_ADDRESS).size(), equalTo(1));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(AUTH_APP_SECRET_BASE_32));
    }

    @Test
    void
            shouldReturn204ForAccountRecoveryWhenSessionEmailMatchesIdentityVerificationEmailCaseInsensitively() {
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(
                sessionId, EMAIL_ADDRESS.toUpperCase());
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        ALTERNATIVE_AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(ALTERNATIVE_AUTH_APP_SECRET_BASE_32));
    }

    @Test
    void shouldNotApplyIdentityVerificationEmailCheckForNonAccountRecoveryJourney() {
        setUpAuthAppRequest(JourneyType.SIGN_IN);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(
                sessionId, "someone.else@example.com");
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, JourneyType.SIGN_IN);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
    }

    @Test
    void
            shouldReturn204WhenSuccessfulAuthAppOtpCodeRegistrationRequestAndOverwriteExistingMfaMethod() {
        var currentAuthAppCredential = "JZ5PYIOWNZDAOBA65S5T77FEEKYCCIT2VE4RQDAJD7SO73T3UYTS";
        var newAuthAppCredential = "JZ5PYIOWNZDAOBA65S5T77FEEKYCCIT2VE4RQDAJD7SO73T3LODA";

        userStore.addMfaMethod(
                EMAIL_ADDRESS, MFAMethodType.AUTH_APP, true, false, currentAuthAppCredential);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(newAuthAppCredential);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP,
                        code,
                        JourneyType.REGISTRATION,
                        newAuthAppCredential);
        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));

        var mfaMethod = userStore.getMfaMethod(EMAIL_ADDRESS);
        assertTrue(
                mfaMethod.stream()
                        .filter(t -> t.getMfaMethodType().equals(MFAMethodType.AUTH_APP.getValue()))
                        .noneMatch(t -> t.getCredentialValue().equals(currentAuthAppCredential)));
        assertTrue(
                mfaMethod.stream()
                        .filter(t -> t.getMfaMethodType().equals(MFAMethodType.AUTH_APP.getValue()))
                        .anyMatch(
                                t ->
                                        t.getCredentialValue().equals(newAuthAppCredential)
                                                && t.isMethodVerified()));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"SIGN_IN", "PASSWORD_RESET_MFA"})
    void whenValidAuthAppOtpReturn204AndClearAccountRecoveryBlockForSignInOrPasswordReset(
            JourneyType journeyType) {
        accountModifiersStore.setAccountRecoveryBlock(internalCommonSubjectId);
        setUpAuthAppRequest(journeyType);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest = new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_ACCOUNT_RECOVERY_BLOCK_REMOVED)));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
    }

    @ParameterizedTest
    @MethodSource("verifyMfaCodeRequest")
    void whenTwoMinuteOldValidAuthAppOtpCodeReturn204(
            JourneyType journeyType, String profileInformation) {
        setUpAuthAppRequest(journeyType);
        var nonRegistrationJourneyTypes =
                List.of(
                        JourneyType.SIGN_IN,
                        JourneyType.PASSWORD_RESET_MFA,
                        JourneyType.REAUTHENTICATION);
        var authAppSecret =
                nonRegistrationJourneyTypes.contains(journeyType)
                        ? AUTH_APP_SECRET_BASE_32
                        : profileInformation;
        long oneMinuteAgo = NowHelper.nowMinus(2, ChronoUnit.MINUTES).getTime();
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(authAppSecret, oneMinuteAgo);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, journeyType, profileInformation);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        var codeVerifiedExpectation =
                new AuditEventExpectation(AUTH_CODE_VERIFIED)
                        .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                        .withAttribute(
                                EXTENSIONS_ACCOUNT_RECOVERY, String.valueOf(isAccountRecovery))
                        .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                        .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                        .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code);
        List<AuditEventExpectation> expectedAuditableEvents =
                nonRegistrationJourneyTypes.contains(journeyType)
                        ? List.of(codeVerifiedExpectation)
                        : List.of(
                                codeVerifiedExpectation,
                                new AuditEventExpectation(AUTH_UPDATE_PROFILE_AUTH_APP));
        assertAuditEventExpectations(txmaAuditQueue, expectedAuditableEvents);
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(
                userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                equalTo(authAppSecret));
    }

    @ParameterizedTest
    @MethodSource("verifyMfaCodeRequest")
    void whenFiveMinuteOldAuthAppOtpCodeReturn400(
            JourneyType journeyType, String profileInformation) {
        setUpAuthAppRequest(journeyType);
        var authAppSecret =
                List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA).contains(journeyType)
                        ? AUTH_APP_SECRET_BASE_32
                        : profileInformation;
        long tenMinutesAgo = NowHelper.nowMinus(5, ChronoUnit.MINUTES).getTime();
        String code = AUTH_APP_STUB.getAuthAppOneTimeCode(authAppSecret, tenMinutesAgo);
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, journeyType, profileInformation);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = accountVerifiedJourneyTypes.contains(journeyType);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        assertThat(response, hasStatus(400));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        if (isAccountVerified) {
            assertThat(
                    userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                    equalTo(AUTH_APP_SECRET_BASE_32));
        }
    }

    @ParameterizedTest
    @MethodSource("verifyMfaCodeRequest")
    void whenWrongSecretUsedByAuthAppReturn400(JourneyType journeyType, String profileInformation) {
        setUpAuthAppRequest(journeyType);
        String invalidCode = AUTH_APP_STUB.getAuthAppOneTimeCode("O5ZG63THFVZWKY3SMV2A====");
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, invalidCode, journeyType, profileInformation);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = accountVerifiedJourneyTypes.contains(journeyType);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, invalidCode)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        if (isAccountVerified) {
            assertThat(
                    userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                    equalTo(AUTH_APP_SECRET_BASE_32));
        }
    }

    @Test
    void shouldIncludeLoginFailureCountInAuthInvalidCodeSentForSignIn() {
        setUpAuthAppRequest(JourneyType.SIGN_IN);
        String invalidCode = AUTH_APP_STUB.getAuthAppOneTimeCode("O5ZG63THFVZWKY3SMV2A====");
        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, invalidCode, JourneyType.SIGN_IN);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "SIGN_IN")
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 1)
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, invalidCode)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenWrongSecretUsedByAuthAppReturn400AndNotClearAccountRecoveryBlockWhenPresent(
            JourneyType journeyType) {
        accountModifiersStore.setAccountRecoveryBlock(internalCommonSubjectId);
        setUpAuthAppRequest(journeyType);
        String invalidCode = AUTH_APP_STUB.getAuthAppOneTimeCode("O5ZG63THFVZWKY3SMV2A====");
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, invalidCode, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, invalidCode)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(true));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(true));
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenAuthAppMfaMethodIsNotEnabledReturn400(JourneyType journeyType) {
        userStore.addMfaMethod(
                EMAIL_ADDRESS, MFAMethodType.AUTH_APP, true, false, AUTH_APP_SECRET_BASE_32);
        String code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, journeyType);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.AUTH_APP_METHOD_NOT_FOUND));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
    }

    @Test
    void whenParametersMissingReturn400() {
        userStore.addMfaMethod(
                EMAIL_ADDRESS, MFAMethodType.AUTH_APP, true, true, AUTH_APP_SECRET_BASE_32);
        String code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(null, code, JourneyType.REGISTRATION);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.REQUEST_MISSING_PARAMS));
    }

    @ParameterizedTest
    @MethodSource("verifyMfaCodeRequest")
    void whenUserAccountNoLongerExistsReturn400AndDoNotRecreateAccount(
            JourneyType journeyType, String profileInformation) {
        setUpAuthAppRequest(journeyType);
        userStore.deleteUserCredentials(EMAIL_ADDRESS);
        userStore.deleteUserProfile(EMAIL_ADDRESS);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, journeyType, profileInformation);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.EMAIL_HAS_NO_USER_PROFILE));
        assertNoTxmaAuditEventsReceived(txmaAuditQueue);
        assertThat(userStore.userExists(EMAIL_ADDRESS), equalTo(false));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenAuthAppSecretIsMissingReturn400AndDontSetMfaMethod(JourneyType journeyType) {
        setUpAuthAppRequest(journeyType);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(ALTERNATIVE_AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, JourneyType.REGISTRATION);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = accountVerifiedJourneyTypes.contains(journeyType);
        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.AUTH_APP_METHOD_NOT_FOUND));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        if (isAccountVerified) {
            assertThat(
                    userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                    equalTo(AUTH_APP_SECRET_BASE_32));
        }
    }

    @ParameterizedTest
    @MethodSource("verifyMfaCodeRequest")
    void whenAuthAppCodeSubmissionBlockedReturn400(
            JourneyType journeyType, String profileInformation) {
        setUpAuthAppRequest(journeyType);
        var authAppSecret =
                List.of(JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA).contains(journeyType)
                        ? AUTH_APP_SECRET_BASE_32
                        : profileInformation;
        String code = AUTH_APP_STUB.getAuthAppOneTimeCode(authAppSecret);
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, journeyType, profileInformation);

        if (journeyType == JourneyType.REAUTHENTICATION) {
            var userProfile = userStore.getUserProfileFromEmail(EMAIL_ADDRESS).orElseThrow();
            var maxRetries = ConfigurationService.getInstance().getCodeMaxRetries();
            createMfaAttempts(userProfile.getSubjectID(), maxRetries);
        } else {
            var codeRequestType =
                    CodeRequestType.getCodeRequestType(MFAMethodType.AUTH_APP, journeyType);
            var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
            redis.blockMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix);
        }

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));

        ErrorResponse expectedError;
        List<AuditEventExpectation> expectedAuditEvents;

        if (journeyType == JourneyType.REAUTHENTICATION) {
            expectedError = ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS;
            var userProfile = userStore.getUserProfileFromEmail(EMAIL_ADDRESS).orElseThrow();
            byte[] salt = userStore.getOrGenerateSalt(EMAIL_ADDRESS);
            String rpPairwiseId =
                    ClientSubjectHelper.calculatePairwiseIdentifier(
                            userProfile.getSubjectID(), SECTOR_IDENTIFIER_HOST, salt);
            expectedAuditEvents =
                    List.of(
                            new AuditEventExpectation(AUTH_REAUTH_FAILED)
                                    .withAttribute(INCORRECT_EMAIL_ATTEMPT_COUNT, "0")
                                    .withAttribute(INCORRECT_PASSWORD_ATTEMPT_COUNT, "0")
                                    .withAttribute(
                                            INCORRECT_OTP_CODE_ATTEMPT_COUNT,
                                            String.valueOf(
                                                    ConfigurationService.getInstance()
                                                            .getCodeMaxRetries()))
                                    .withAttribute(FAILURE_REASON, "incorrect_otp")
                                    .withAttribute(RP_PAIRWISE_ID, rpPairwiseId));
        } else {
            expectedError = ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED;
            expectedAuditEvents =
                    List.of(
                            new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                    .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                    .withAttribute(
                                            EXTENSIONS_ACCOUNT_RECOVERY,
                                            String.valueOf(
                                                    journeyType == JourneyType.ACCOUNT_RECOVERY))
                                    .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                    .withAttribute(
                                            ATTEMPT_NO_FAILED_AT,
                                            ConfigurationService.getInstance().getCodeMaxRetries())
                                    .withAttribute(EXTENSIONS_MFA_METHOD, "default"));
        }

        assertThat(response, hasJsonBody(expectedError));
        assertAuditEventExpectations(txmaAuditQueue, expectedAuditEvents);

        var isAccountVerified = accountVerifiedJourneyTypes.contains(journeyType);
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAuthAppVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        if (isAccountVerified) {
            assertThat(
                    userStore.getMfaMethod(EMAIL_ADDRESS).get(0).getCredentialValue(),
                    equalTo(AUTH_APP_SECRET_BASE_32));
        }
    }

    @Test
    void shouldLockOutAfterRepeatedIncorrectSmsCodesOnReauthJourney() {
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.setAccountVerified(EMAIL_ADDRESS);
        var subjectId =
                userStore.getUserProfileFromEmail(EMAIL_ADDRESS).orElseThrow().getSubjectID();
        var maxRetries = ConfigurationService.getInstance().getCodeMaxRetries();

        APIGatewayProxyResponseEvent lastResponse = null;
        for (int i = 0; i < maxRetries; i++) {
            var codeRequest =
                    new VerifyMfaCodeRequest(
                            MFAMethodType.SMS,
                            "000000",
                            JourneyType.REAUTHENTICATION,
                            PHONE_NUMBER);
            lastResponse =
                    makeRequest(
                            Optional.of(codeRequest),
                            constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                            Map.of());
        }

        assertThat(
                authenticationAttemptsStoreExtension.getAuthenticationAttempt(
                        subjectId, JourneyType.REAUTHENTICATION, CountType.ENTER_MFA_CODE),
                equalTo(maxRetries));
        assertThat(lastResponse, hasStatus(400));
        assertThat(lastResponse, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS));
    }

    @ParameterizedTest
    @MethodSource("existingUserAuthAppJourneyTypes")
    void whenAuthAppCodeRetriesLimitExceededForSignInOrPasswordResetBlockEmailAndReturn400(
            JourneyType journeyType) {
        setUpAuthAppRequest(journeyType);
        String invalidCode = AUTH_APP_STUB.getAuthAppOneTimeCode("O5ZG63THFVZWKY3SMV2A====");
        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, invalidCode, journeyType);

        for (int i = 0; i < ConfigurationService.getInstance().getCodeMaxRetries(); i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }

        assertEquals(
                ConfigurationService.getInstance().getCodeMaxRetries(),
                redis.getMfaCodeAttemptsCount(EMAIL_ADDRESS));

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        codeRequest.getMfaMethodType(), codeRequest.getJourneyType());
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_AUTH_APP_CODES_ENTERED));
        assertEquals(0, redis.getMfaCodeAttemptsCount(EMAIL_ADDRESS));
        if (journeyType != JourneyType.REAUTHENTICATION) {
            assertTrue(redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix));
        } else {
            assertFalse(redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix));
        }
        assertTrue(userStore.isAccountVerified(EMAIL_ADDRESS));
        assertTrue(userStore.isAuthAppVerified(EMAIL_ADDRESS));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenAuthAppCodeRetriesExceedFiveDontBlockAndReturn400(JourneyType journeyType) {
        for (int i = 0; i < 5; i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        setUpAuthAppRequest(journeyType);
        String invalidCode = AUTH_APP_STUB.getAuthAppOneTimeCode("some-other-secret");

        VerifyMfaCodeRequest codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, invalidCode, journeyType, AUTH_APP_SECRET_BASE_32);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        codeRequest.getMfaMethodType(), codeRequest.getJourneyType());
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_AUTH_APP_CODE_ENTERED));
        assertFalse(redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix));
    }

    @Test
    void whenValidPhoneNumberOtpCodeForRegistrationReturn204AndSetPhoneNumber() {
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.REGISTRATION, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(
                redis.getMfaCode(EMAIL_ADDRESS, NotificationType.VERIFY_PHONE_NUMBER),
                equalTo(Optional.empty()));
        assertTrue(
                userStore
                        .getPhoneNumberForUser(EMAIL_ADDRESS)
                        .filter(t -> t.equals(PHONE_NUMBER))
                        .isPresent());
        assertTrue(userStore.isPhoneNumberVerified(EMAIL_ADDRESS));
    }

    @Test
    void whenValidPhoneNumberOtpCodeForAccountRecoveryReturn204AndUpdatePhoneNumber() {
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, ALTERNATIVE_PHONE_NUMBER);
        userStore.setAccountVerified(EMAIL_ADDRESS);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.ACCOUNT_RECOVERY, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertTrue(
                userStore
                        .getPhoneNumberForUser(EMAIL_ADDRESS)
                        .filter(t -> t.equals(PHONE_NUMBER))
                        .isPresent());
        assertTrue(userStore.isPhoneNumberVerified(EMAIL_ADDRESS));
        assertThat(Objects.isNull(userStore.getMfaMethod(EMAIL_ADDRESS)), equalTo(true));
    }

    @Test
    void
            whenValidPhoneNumberOtpCodeForAccountRecoveryReturn204UpdatePhoneNumberAndRemoveAuthAppWhenPresent() {
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        setUpAuthAppRequest(JourneyType.ACCOUNT_RECOVERY);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.ACCOUNT_RECOVERY, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertTrue(
                userStore
                        .getPhoneNumberForUser(EMAIL_ADDRESS)
                        .filter(t -> t.equals(PHONE_NUMBER))
                        .isPresent());
        assertTrue(userStore.isPhoneNumberVerified(EMAIL_ADDRESS));
        assertThat(userStore.getMfaMethod(EMAIL_ADDRESS).isEmpty(), equalTo(true));
    }

    @Test
    void shouldReturn204WhenSuccessfulSMSRegistrationRequestAndOverwriteExistingPhoneNumber() {
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, "+447700900111");
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.REGISTRATION, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.getPhoneNumberForUser(EMAIL_ADDRESS).get(), equalTo(PHONE_NUMBER));
        assertTrue(userStore.isPhoneNumberVerified(EMAIL_ADDRESS));
    }

    @Test
    void whenValidPhoneNumberCodeForRegistrationReturn204AndInvalidateAuthApp() {
        userStore.addMfaMethod(
                EMAIL_ADDRESS, MFAMethodType.AUTH_APP, false, true, AUTH_APP_SECRET_BASE_32);
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.REGISTRATION, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REGISTRATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
        assertThat(userStore.isAuthAppEnabled(EMAIL_ADDRESS), equalTo(false));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(true));
        assertThat(userStore.getPhoneNumberForUser(EMAIL_ADDRESS).get(), equalTo(PHONE_NUMBER));
        assertTrue(userStore.isPhoneNumberVerified(EMAIL_ADDRESS));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenInvalidPhoneNumberCodeHasExpiredReturn400(JourneyType journeyType) {
        setUpSmsRequest(journeyType, PHONE_NUMBER);
        var code = redis.generateAndSavePhoneNumberCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 1);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, journeyType, ALTERNATIVE_PHONE_NUMBER);

        await().pollDelay(Duration.ofSeconds(2)).untilAsserted(() -> assertTrue(true));

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = journeyType.equals(JourneyType.ACCOUNT_RECOVERY);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        var expectedPhoneNumber =
                journeyType.equals(JourneyType.ACCOUNT_RECOVERY) ? PHONE_NUMBER : null;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_PHONE_CODE_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 1)
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")));

        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS).orElse(null),
                equalTo(expectedPhoneNumber));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenInvalidPhoneNumberCodeReturn400(JourneyType journeyType) {
        setUpSmsRequest(journeyType, PHONE_NUMBER);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, "123456", journeyType, ALTERNATIVE_PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = journeyType.equals(JourneyType.ACCOUNT_RECOVERY);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        var expectedPhoneNumber =
                journeyType.equals(JourneyType.ACCOUNT_RECOVERY) ? PHONE_NUMBER : null;
        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_PHONE_CODE_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, "123456")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")));
        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS).orElse(null),
                equalTo(expectedPhoneNumber));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenPhoneNumberCodeIsBlockedReturn400(JourneyType journeyType) {
        setUpSmsRequest(journeyType, PHONE_NUMBER);

        authSessionExtension.addEmailToSession(sessionId, EMAIL_ADDRESS);
        var codeRequestType = CodeRequestType.getCodeRequestType(MFAMethodType.SMS, journeyType);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
        redis.blockMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix);

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, "123456", journeyType, ALTERNATIVE_PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified = journeyType.equals(JourneyType.ACCOUNT_RECOVERY);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        var expectedPhoneNumber =
                journeyType.equals(JourneyType.ACCOUNT_RECOVERY) ? PHONE_NUMBER : null;
        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(
                                        ATTEMPT_NO_FAILED_AT,
                                        ConfigurationService.getInstance().getCodeMaxRetries())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS).orElse(null),
                equalTo(expectedPhoneNumber));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"REGISTRATION", "ACCOUNT_RECOVERY"})
    void whenPhoneNumberCodeRetriesLimitExceededBlockEmailAndReturn400(JourneyType journeyType) {
        setUpSmsRequest(journeyType, PHONE_NUMBER);
        authSessionExtension.addEmailToSession(sessionId, EMAIL_ADDRESS);

        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, "123456", journeyType, ALTERNATIVE_PHONE_NUMBER);

        for (int i = 0; i < 6; i++) {
            makeRequest(
                    Optional.of(codeRequest),
                    constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                    Map.of());
        }

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var isAccountVerified =
                List.of(JourneyType.ACCOUNT_RECOVERY, JourneyType.REAUTHENTICATION)
                        .contains(journeyType);
        var isAccountRecovery = journeyType == JourneyType.ACCOUNT_RECOVERY;
        var expectedPhoneNumber =
                List.of(JourneyType.ACCOUNT_RECOVERY, JourneyType.REAUTHENTICATION)
                                .contains(journeyType)
                        ? PHONE_NUMBER
                        : null;
        var invalidCodeExpectation =
                new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                        .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                        .withAttribute(
                                EXTENSIONS_ACCOUNT_RECOVERY, String.valueOf(isAccountRecovery))
                        .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                        .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, "123456")
                        .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                        .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER");
        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_PHONE_CODES_ENTERED));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        invalidCodeExpectation,
                        invalidCodeExpectation,
                        invalidCodeExpectation,
                        invalidCodeExpectation,
                        invalidCodeExpectation,
                        invalidCodeExpectation,
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(isAccountRecovery))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(
                userStore.getPhoneNumberForUser(EMAIL_ADDRESS).orElse(null),
                equalTo(expectedPhoneNumber));
        assertThat(userStore.isPhoneNumberVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
        assertThat(userStore.isAccountVerified(EMAIL_ADDRESS), equalTo(isAccountVerified));
    }

    @Test
    void shouldReturn400WhenInvalidMFAJourneyCombination() {
        setUpAuthAppRequest(JourneyType.PASSWORD_RESET);
        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.SMS, code, JourneyType.PASSWORD_RESET);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_NOTIFICATION_TYPE));
    }

    @Test
    void shouldEmitMfaResetAuditEventForUnmigratedSmsUserWithInternationalNumber() {
        userStore.setAccountVerified(EMAIL_ADDRESS);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, INTERNATIONAL_MOBILE_NUMBER);

        handler =
                new VerifyMfaCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code =
                redis.generateAndSaveMfaCode(
                        EMAIL_ADDRESS.concat(INTERNATIONAL_MOBILE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        code,
                        JourneyType.REAUTHENTICATION,
                        INTERNATIONAL_MOBILE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REAUTHENTICATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "MFA_SMS")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_MFA_RESET_REQUESTED)));
    }

    @Test
    void shouldEmitMfaResetAuditEventForAuthAppUserWithInternationalSmsBackup() {
        var migratedEmail = "migrated.forced.reset@example.com";
        setupUser(sessionId, migratedEmail, true);
        userStore.setAccountVerified(migratedEmail);
        userStore.addMfaMethodSupportingMultiple(
                migratedEmail,
                MFAMethod.authAppMfaMethod(
                        AUTH_APP_SECRET_BASE_32,
                        true,
                        true,
                        PriorityIdentifier.DEFAULT,
                        "mfa-id-auth-app"));
        userStore.addMfaMethodSupportingMultiple(
                migratedEmail,
                MFAMethod.smsMfaMethod(
                        true,
                        true,
                        INTERNATIONAL_MOBILE_NUMBER,
                        PriorityIdentifier.BACKUP,
                        "mfa-id-sms"));

        handler =
                new VerifyMfaCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(MFAMethodType.AUTH_APP, code, JourneyType.SIGN_IN);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "AUTH_APP")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "SIGN_IN")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_MFA_RESET_REQUESTED)));
    }

    @Test
    void shouldNotEmitMfaResetAuditEventForUnmigratedSmsUserWithDomesticNumber() {
        userStore.setAccountVerified(EMAIL_ADDRESS);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);

        handler =
                new VerifyMfaCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS, code, JourneyType.REAUTHENTICATION, PHONE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "REAUTHENTICATION")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "MFA_SMS")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
    }

    @Test
    void shouldNotEmitMfaResetRequestedAuditEventForAccountRecoveryWithInternationalNumber() {
        userStore.setAccountVerified(EMAIL_ADDRESS);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, INTERNATIONAL_MOBILE_NUMBER);

        handler =
                new VerifyMfaCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code =
                redis.generateAndSavePhoneNumberCode(
                        EMAIL_ADDRESS.concat(INTERNATIONAL_MOBILE_NUMBER), 900);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.SMS,
                        code,
                        JourneyType.ACCOUNT_RECOVERY,
                        INTERNATIONAL_MOBILE_NUMBER);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, "ACCOUNT_RECOVERY")
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, "VERIFY_PHONE_NUMBER")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_UPDATE_PROFILE_PHONE_NUMBER)));
    }

    private ConfigurationService forcedMfaResetEnabledConfigurationService() {
        return new IntegrationTestConfigurationService(
                notificationsQueue, tokenSigner, configurationParameters) {
            @Override
            public String getTxmaAuditQueueUrl() {
                return txmaAuditQueue.getQueueUrl();
            }

            @Override
            public boolean isForcedMFAResetAfterMFACheckEnabled() {
                return true;
            }
        };
    }

    @Test
    void shouldEmitAuthReauthFailedWhenOtpAttemptsExceededDuringReauthentication() {
        var userProfile = userStore.getUserProfileFromEmail(EMAIL_ADDRESS).orElseThrow();
        byte[] salt = userStore.getOrGenerateSalt(EMAIL_ADDRESS);
        String rpPairwiseId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        userProfile.getSubjectID(), SECTOR_IDENTIFIER_HOST, salt);

        userStore.setAccountVerified(EMAIL_ADDRESS);
        userStore.addMfaMethod(
                EMAIL_ADDRESS, MFAMethodType.AUTH_APP, true, true, AUTH_APP_SECRET_BASE_32);

        var maxRetries = ConfigurationService.getInstance().getCodeMaxRetries();
        createMfaAttempts(userProfile.getSubjectID(), maxRetries);

        var code = AUTH_APP_STUB.getAuthAppOneTimeCode(AUTH_APP_SECRET_BASE_32);
        var codeRequest =
                new VerifyMfaCodeRequest(
                        MFAMethodType.AUTH_APP, code, JourneyType.REAUTHENTICATION);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_REAUTH_ATTEMPTS));

        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_REAUTH_FAILED)
                                .withAttribute(INCORRECT_EMAIL_ATTEMPT_COUNT, "0")
                                .withAttribute(INCORRECT_PASSWORD_ATTEMPT_COUNT, "0")
                                .withAttribute(
                                        INCORRECT_OTP_CODE_ATTEMPT_COUNT,
                                        String.valueOf(maxRetries))
                                .withAttribute(FAILURE_REASON, "incorrect_otp")
                                .withAttribute(RP_PAIRWISE_ID, rpPairwiseId)));
    }

    private void createMfaAttempts(String identifier, int count) {
        var ttl = NowHelper.now().toInstant().plusSeconds(600).getEpochSecond();
        for (int i = 0; i < count; i++) {
            authenticationAttemptsStoreExtension.createOrIncrementCount(
                    identifier, ttl, JourneyType.REAUTHENTICATION, CountType.ENTER_MFA_CODE);
        }
    }

    private void setupUser(String sessionId, String email, boolean mfaMethodsMigrated) {
        userStore.addUnverifiedUser(email, USER_PASSWORD);
        authSessionExtension.addEmailToSession(sessionId, email);
        authSessionExtension.addRecordedEmailForIdentityVerificationToSession(sessionId, email);
        userStore.setMfaMethodsMigrated(email, mfaMethodsMigrated);
    }

    public void setUpAuthAppRequest(JourneyType journeyType) {
        if (!journeyType.equals(JourneyType.REGISTRATION)) {
            userStore.setAccountVerified(EMAIL_ADDRESS);
            userStore.addMfaMethod(
                    EMAIL_ADDRESS, MFAMethodType.AUTH_APP, true, true, AUTH_APP_SECRET_BASE_32);
        }
    }

    public void setUpSmsRequest(JourneyType journeyType, String phoneNumber) {
        if (!journeyType.equals(JourneyType.REGISTRATION)) {
            userStore.setAccountVerified(EMAIL_ADDRESS);
            userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, phoneNumber);
        }
    }
}
