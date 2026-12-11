package uk.gov.di.authentication.api;

import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import uk.gov.di.authentication.frontendapi.entity.VerifyCodeRequest;
import uk.gov.di.authentication.frontendapi.lambda.VerifyCodeHandler;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.NotificationType;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.IdGenerator;
import uk.gov.di.authentication.shared.helpers.NowHelper;
import uk.gov.di.authentication.shared.helpers.SaltHelper;
import uk.gov.di.authentication.shared.serialization.Json;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.sharedtest.basetest.ApiGatewayHandlerIntegrationTest;
import uk.gov.di.authentication.sharedtest.extensions.AuthSessionExtension;
import uk.gov.di.authentication.sharedtest.extensions.AuthenticationAttemptsStoreExtension;
import uk.gov.di.authentication.sharedtest.helper.AuditAssertionsHelper;
import uk.gov.di.authentication.sharedtest.helper.AuditEventExpectation;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_ACCOUNT_RECOVERY_BLOCK_REMOVED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CODE_MAX_RETRIES_REACHED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CODE_VERIFIED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_INVALID_CODE_SENT;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_MFA_RESET_REQUESTED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_REAUTH_FAILED;
import static uk.gov.di.authentication.shared.entity.NotificationType.MFA_SMS;
import static uk.gov.di.authentication.shared.entity.NotificationType.RESET_PASSWORD_WITH_CODE;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_CHANGE_HOW_GET_SECURITY_CODES;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_EMAIL;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.sharedtest.helper.AuditAssertionsHelper.assertAuditEventExpectations;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.BACKUP_SMS_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.DEFAULT_SMS_METHOD;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.INTERNATIONAL_MOBILE_NUMBER;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_ACCOUNT_RECOVERY;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_JOURNEY_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_LOGIN_FAILURE_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MAX_SMS_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_CODE_ENTERED;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_METHOD;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_RESET_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_MFA_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_NOTIFICATION_TYPE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.EXTENSIONS_PHONE_NUMBER_COUNTRY_CODE;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.FAILURE_REASON;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_EMAIL_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_OTP_CODE_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.INCORRECT_PASSWORD_ATTEMPT_COUNT;
import static uk.gov.di.authentication.testsupport.AuditTestConstants.RP_PAIRWISE_ID;

class VerifyCodeHandlerIntegrationTest extends ApiGatewayHandlerIntegrationTest {

    private static final String EMAIL_ADDRESS = "test@test.com";
    private static final String PHONE_NUMBER = "+447712345432";
    private static final String CLIENT_ID = "test-client-id";
    public static final String CLIENT_SESSION_ID = "a-client-session-id";
    public static final String CLIENT_NAME = "test-client-name";
    private static final Subject SUBJECT = new Subject();
    private static final String INTERNAl_SECTOR_HOST = "test.account.gov.uk";
    private static final String RP_SECTOR_HOST = "test.com";
    private String sessionId;

    @RegisterExtension
    protected static final AuthenticationAttemptsStoreExtension authCodeExtension =
            new AuthenticationAttemptsStoreExtension();

    @RegisterExtension
    protected static final AuthSessionExtension authSessionExtension = new AuthSessionExtension();

    @BeforeEach
    void setup() throws Json.JsonException {
        handler =
                new VerifyCodeHandler(
                        REAUTH_SIGNOUT_AND_TXMA_ENABLED_CONFIGUARION_SERVICE,
                        redisConnectionService);
        this.sessionId = IdGenerator.generate();
        authSessionExtension.addSession(this.sessionId);
        authSessionExtension.addClientIdToSession(this.sessionId, CLIENT_ID);
        authSessionExtension.addClientNameToSession(this.sessionId, CLIENT_NAME);
        txmaAuditQueue.clear();
    }

    private static Stream<NotificationType> emailNotificationTypes() {
        return Stream.of(VERIFY_EMAIL, VERIFY_CHANGE_HOW_GET_SECURITY_CODES);
    }

    @ParameterizedTest
    @MethodSource("emailNotificationTypes")
    void shouldCallVerifyCodeEndpointToVerifyEmailCodeAndReturn204(
            NotificationType emailNotificationType) {
        setUpTestWithoutSignUp(sessionId);
        String code = redis.generateAndSaveEmailCode(EMAIL_ADDRESS, 900, emailNotificationType);
        VerifyCodeRequest codeRequest =
                new VerifyCodeRequest(emailNotificationType, code, null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        assertThat(response, hasStatus(204));

        var expectedJourneyType =
                emailNotificationType == VERIFY_CHANGE_HOW_GET_SECURITY_CODES
                        ? JourneyType.ACCOUNT_RECOVERY
                        : JourneyType.REGISTRATION;
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, emailNotificationType.name())
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(
                                                expectedJourneyType
                                                        == JourneyType.ACCOUNT_RECOVERY))
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE, expectedJourneyType.name())));
    }

    @ParameterizedTest
    @MethodSource("emailNotificationTypes")
    void shouldResetCodeRequestCountWhenSuccessfulEmailCodeAndReturn204(
            NotificationType emailNotificationType) {
        authSessionExtension.incrementSessionCodeRequestCount(
                sessionId, emailNotificationType, JourneyType.ACCOUNT_RECOVERY);
        authSessionExtension.incrementSessionCodeRequestCount(
                sessionId, emailNotificationType, JourneyType.ACCOUNT_RECOVERY);
        authSessionExtension.incrementSessionCodeRequestCount(
                sessionId, emailNotificationType, JourneyType.ACCOUNT_RECOVERY);
        setUpTestWithoutSignUp(sessionId);
        String code = redis.generateAndSaveEmailCode(EMAIL_ADDRESS, 900, emailNotificationType);
        VerifyCodeRequest codeRequest =
                new VerifyCodeRequest(emailNotificationType, code, null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertThat(redis.getMfaCodeAttemptsCount(EMAIL_ADDRESS), equalTo(0));

        var expectedJourneyType =
                emailNotificationType == VERIFY_CHANGE_HOW_GET_SECURITY_CODES
                        ? JourneyType.ACCOUNT_RECOVERY
                        : JourneyType.REGISTRATION;
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, emailNotificationType.name())
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(
                                                expectedJourneyType
                                                        == JourneyType.ACCOUNT_RECOVERY))
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE, expectedJourneyType.name())));
    }

    @Test
    void shouldSaveVerifiedEmailCodeWhenResetPasswordEmailRequest() {
        setUpTestWithSignUp(sessionId);
        String code = redis.generateAndSaveEmailCode(EMAIL_ADDRESS, 900, RESET_PASSWORD_WITH_CODE);
        VerifyCodeRequest codeRequest =
                new VerifyCodeRequest(RESET_PASSWORD_WITH_CODE, code, null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));

        var session = authSessionExtension.getSession(sessionId).get();
        assertEquals(EMAIL_ADDRESS, session.getResetPasswordEmailCodeVerified());
    }

    @Test
    void shouldSetEmailVerifiedOnSessionToNullWhenCodeIncorrectOnResetPasswordEmailRequest() {
        setUpTestWithSignUp(sessionId);
        authSessionExtension.updateSession(
                authSessionExtension
                        .getSession(sessionId)
                        .get()
                        .withResetPasswordEmailCodeVerified(EMAIL_ADDRESS));
        var correctCode = "123456";
        var incorrectCode = "654321";
        redis.saveEmailCode(EMAIL_ADDRESS, correctCode, 900, RESET_PASSWORD_WITH_CODE);
        var codeRequest =
                new VerifyCodeRequest(RESET_PASSWORD_WITH_CODE, incorrectCode, null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));

        var session = authSessionExtension.getSession(sessionId).get();
        assertNull(session.getResetPasswordEmailCodeVerified());
    }

    @ParameterizedTest
    @MethodSource("emailNotificationTypes")
    void shouldCallVerifyCodeEndpointAndReturn400WhenEmailCodeHasExpired(
            NotificationType emailNotificationType) throws InterruptedException {
        setUpTestWithoutSignUp(sessionId);

        String code = redis.generateAndSaveEmailCode(EMAIL_ADDRESS, 2, emailNotificationType);
        VerifyCodeRequest codeRequest =
                new VerifyCodeRequest(emailNotificationType, code, null, null);

        TimeUnit.SECONDS.sleep(3);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_EMAIL_CODE_ENTERED));

        var expectedJourneyType =
                emailNotificationType == VERIFY_CHANGE_HOW_GET_SECURITY_CODES
                        ? JourneyType.ACCOUNT_RECOVERY
                        : JourneyType.REGISTRATION;
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, emailNotificationType.name())
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(
                                                expectedJourneyType
                                                        == JourneyType.ACCOUNT_RECOVERY))
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE, expectedJourneyType.name())));
    }

    @ParameterizedTest
    @MethodSource("emailNotificationTypes")
    void shouldReturn400WithErrorWhenUserTriesEmailCodeThatTheyHaveAlreadyUsed(
            NotificationType emailNotificationType) {
        setUpTestWithoutSignUp(sessionId);
        String code = redis.generateAndSaveEmailCode(EMAIL_ADDRESS, 900, emailNotificationType);
        VerifyCodeRequest codeRequest =
                new VerifyCodeRequest(emailNotificationType, code, null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));

        var response2 =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response2, hasStatus(400));
        assertThat(response2, hasJsonBody(ErrorResponse.INVALID_EMAIL_CODE_ENTERED));

        var expectedJourneyType =
                emailNotificationType == VERIFY_CHANGE_HOW_GET_SECURITY_CODES
                        ? JourneyType.ACCOUNT_RECOVERY
                        : JourneyType.REGISTRATION;
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, emailNotificationType.name())
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(
                                                expectedJourneyType
                                                        == JourneyType.ACCOUNT_RECOVERY))
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, expectedJourneyType.name()),
                        new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE, emailNotificationType.name())
                                .withAttribute(
                                        EXTENSIONS_ACCOUNT_RECOVERY,
                                        String.valueOf(
                                                expectedJourneyType
                                                        == JourneyType.ACCOUNT_RECOVERY))
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE, expectedJourneyType.name())));
    }

    @Test
    void shouldReturnMaxReachedButNotSetBlockWhenVerifyEmailCodeAttemptsExceedMaxRetryCount() {
        setUpTestWithoutSignUp(sessionId);
        for (int i = 0; i < ConfigurationService.getInstance().getCodeMaxRetries(); i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        var codeRequest = new VerifyCodeRequest(VERIFY_EMAIL, "123456", null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        codeRequest.notificationType(), JourneyType.REGISTRATION);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_EMAIL_CODES_ENTERED));
        assertThat(
                redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix),
                equalTo(false));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, VERIFY_EMAIL.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE, JourneyType.REGISTRATION.name())));
    }

    @Test
    void shouldReturnMaxCodesReachedIfAccountRecoveryEmailCodeIsBlocked() {
        setUpTestWithoutSignUp(sessionId);

        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        VERIFY_CHANGE_HOW_GET_SECURITY_CODES, JourneyType.ACCOUNT_RECOVERY);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
        redis.blockMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix);

        var codeRequest =
                new VerifyCodeRequest(VERIFY_CHANGE_HOW_GET_SECURITY_CODES, "123456", null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_EMAIL_CODES_FOR_MFA_RESET_ENTERED));

        AuditAssertionsHelper.assertNoTxmaAuditEventsReceived(txmaAuditQueue);
    }

    @Test
    void
            shouldReturnMaxReachedAndSetBlockWhenAccountRecoveryEmailCodeAttemptsExceedMaxRetryCount() {
        setUpTestWithoutSignUp(sessionId);
        for (int i = 0; i < 6; i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        var codeRequest =
                new VerifyCodeRequest(VERIFY_CHANGE_HOW_GET_SECURITY_CODES, "123456", null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        codeRequest.notificationType(), JourneyType.ACCOUNT_RECOVERY);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_EMAIL_CODES_FOR_MFA_RESET_ENTERED));
        assertThat(
                redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix),
                equalTo(true));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE,
                                        VERIFY_CHANGE_HOW_GET_SECURITY_CODES.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "true")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        JourneyType.ACCOUNT_RECOVERY.name())));
    }

    @Test
    void shouldReturnMaxReachedAndSetBlockWhenPasswordResetEmailCodeAttemptsExceedMaxRetryCount() {
        setUpTestWithSignUp(sessionId);
        for (int i = 0; i < 6; i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        var codeRequest = new VerifyCodeRequest(RESET_PASSWORD_WITH_CODE, "123456", null, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        var codeRequestType =
                CodeRequestType.getCodeRequestType(
                        codeRequest.notificationType(), JourneyType.PASSWORD_RESET);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_PW_RESET_CODES_ENTERED));
        assertThat(
                redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix),
                equalTo(true));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(
                                        EXTENSIONS_NOTIFICATION_TYPE,
                                        RESET_PASSWORD_WITH_CODE.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        JourneyType.PASSWORD_RESET.name())));
    }

    private static Stream<JourneyType> journeyTypes() {
        return Stream.of(
                JourneyType.SIGN_IN, JourneyType.PASSWORD_RESET_MFA, JourneyType.REAUTHENTICATION);
    }

    @ParameterizedTest
    @EnumSource(
            value = JourneyType.class,
            names = {"SIGN_IN", "PASSWORD_RESET_MFA"})
    void shouldReturnMaxReachedAndSetBlockWhenSignInSmsCodeAttemptsExceedMaxRetryCount(
            JourneyType journeyType) {
        setUpTestWithSignUp(sessionId);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        for (int i = 0; i < 6; i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        var codeRequest = new VerifyCodeRequest(MFA_SMS, "123456", journeyType, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());
        var codeRequestType =
                CodeRequestType.getCodeRequestType(codeRequest.notificationType(), journeyType);
        var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.TOO_MANY_INVALID_MFA_OTPS_ENTERED));
        assertThat(
                redis.isBlockedMfaCodesForEmail(EMAIL_ADDRESS, codeBlockedKeyPrefix),
                equalTo(true));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_MAX_RETRIES_REACHED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, "SMS")
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, "0")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, "123456")
                                .withAttribute(
                                        EXTENSIONS_MAX_SMS_COUNT,
                                        String.valueOf(
                                                ConfigurationService.getInstance()
                                                        .getCodeMaxRetries()))
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
    }

    @Test
    void shouldReturnMaxReachedAndSingalLogoutWhenReauthSmsCodeAttemptsExceedMaxRetryCount() {
        setUpTestWithSignUp(sessionId);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        for (int i = 0; i < 5; i++) {
            redis.increaseMfaCodeAttemptsCount(EMAIL_ADDRESS);
        }
        var codeRequest =
                new VerifyCodeRequest(MFA_SMS, "123456", JourneyType.REAUTHENTICATION, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.INVALID_MFA_CODE_ENTERED));
        assertThat(
                authSessionExtension.getSession(sessionId).get().getVerifiedMfaMethodType(),
                equalTo(null));
    }

    @Test
    void shouldEmitAuthReauthFailedWhenMfaSmsAttemptsExceededDuringReauthentication() {
        setUpTestWithSignUp(sessionId);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        var userProfile = userStore.getUserProfileFromEmail(EMAIL_ADDRESS).orElseThrow();
        byte[] salt = userStore.getOrGenerateSalt(EMAIL_ADDRESS);
        String rpPairwiseId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        userProfile.getSubjectID(), RP_SECTOR_HOST, salt);

        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        userProfile.getSubjectID(),
                        INTERNAl_SECTOR_HOST,
                        SaltHelper.generateNewSalt());
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        authSessionExtension.addRpSectorIdentifierHostToSession(this.sessionId, RP_SECTOR_HOST);

        var maxRetries = ConfigurationService.getInstance().getCodeMaxRetries();
        var ttl = NowHelper.now().toInstant().plusSeconds(600).getEpochSecond();
        for (int i = 0; i < maxRetries; i++) {
            authCodeExtension.createOrIncrementCount(
                    userProfile.getSubjectID(),
                    ttl,
                    JourneyType.REAUTHENTICATION,
                    CountType.ENTER_MFA_CODE);
        }

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest = new VerifyCodeRequest(MFA_SMS, code, JourneyType.REAUTHENTICATION, null);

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

    @ParameterizedTest
    @MethodSource("journeyTypes")
    void shouldReturn204WhenUserEntersValidMfaSmsCode(JourneyType journeyType) {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest = new VerifyCodeRequest(NotificationType.MFA_SMS, code, journeyType, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));

        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        journeyType != null
                                                ? journeyType.name()
                                                : JourneyType.SIGN_IN.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 0)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
        assertThat(
                authSessionExtension.getSession(sessionId).get().getVerifiedMfaMethodType(),
                equalTo(MFAMethodType.SMS));
    }

    private static Stream<MFAMethod> chosenMethods() {
        return Stream.of(DEFAULT_SMS_METHOD, BACKUP_SMS_METHOD);
    }

    @ParameterizedTest
    @MethodSource("chosenMethods")
    void shouldReturn204WhenUserChoosesIdentifiedMfaMethod(MFAMethod chosenMethod)
            throws Exception {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addMfaMethodSupportingMultiple(EMAIL_ADDRESS, DEFAULT_SMS_METHOD);
        userStore.addMfaMethodSupportingMultiple(EMAIL_ADDRESS, BACKUP_SMS_METHOD);
        userStore.setMfaMethodsMigrated(EMAIL_ADDRESS, true);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        var code =
                redis.generateAndSaveMfaCode(
                        EMAIL_ADDRESS.concat(chosenMethod.getDestination()), 900);
        var codeRequest =
                new VerifyCodeRequest(
                        NotificationType.MFA_SMS,
                        code,
                        JourneyType.SIGN_IN,
                        chosenMethod.getMfaIdentifier());

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
    }

    @ParameterizedTest
    @MethodSource("journeyTypes")
    void shouldReturn204WhenUserEntersValidMfaSmsCodeAndClearAccountRecoveryBlockWhenPresent(
            JourneyType journeyType) {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        accountModifiersStore.setAccountRecoveryBlock(internalCommonSubjectId);
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest = new VerifyCodeRequest(NotificationType.MFA_SMS, code, journeyType, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(false));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        journeyType != null
                                                ? journeyType.name()
                                                : JourneyType.SIGN_IN.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 0)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code),
                        new AuditEventExpectation(AUTH_ACCOUNT_RECOVERY_BLOCK_REMOVED)
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")));
        assertThat(
                authSessionExtension.getSession(sessionId).get().getVerifiedMfaMethodType(),
                equalTo(MFAMethodType.SMS));
    }

    @Test
    void shouldReturn204WhenUserEntersValidMfaSmsCodeAndSessionCommonSubjectIdNotPresent() {
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyCodeRequest(
                        NotificationType.MFA_SMS, code, JourneyType.PASSWORD_RESET_MFA, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        var authSession = authSessionExtension.getSession(sessionId).orElseThrow();
        assertThat(authSession.getInternalCommonSubjectId(), notNullValue());
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        JourneyType.PASSWORD_RESET_MFA.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 0)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
        assertThat(
                authSessionExtension.getSession(sessionId).get().getVerifiedMfaMethodType(),
                equalTo(MFAMethodType.SMS));
    }

    @ParameterizedTest
    @MethodSource("journeyTypes")
    void shouldReturn400WhenInvalidMfaSmsCodeIsEnteredAndNotClearAccountRecoveryBlockWhenPresent(
            JourneyType journeyType) {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        accountModifiersStore.setAccountRecoveryBlock(internalCommonSubjectId);
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithSignUp(sessionId);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER).concat("123123"), 900);
        var codeRequest =
                new VerifyCodeRequest(NotificationType.MFA_SMS, "123456", journeyType, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(accountModifiersStore.isBlockPresent(internalCommonSubjectId), equalTo(true));
        if (journeyType != JourneyType.REAUTHENTICATION) {
            assertAuditEventExpectations(
                    txmaAuditQueue,
                    List.of(
                            new AuditEventExpectation(AUTH_INVALID_CODE_SENT)
                                    .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                    .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                    .withAttribute(EXTENSIONS_JOURNEY_TYPE, journeyType.name())
                                    .withAttribute(
                                            EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                    .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 1)
                                    .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                    .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, "123456")));
        }
        assertThat(
                authSessionExtension.getSession(sessionId).get().getVerifiedMfaMethodType(),
                equalTo(null));
    }

    private void setUpTestWithoutSignUp(String sessionId) {
        authSessionExtension.addEmailToSession(sessionId, EMAIL_ADDRESS);
    }

    private void setUpTestWithSignUp(String sessionId) {
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password");
    }

    @Test
    void shouldEmitMfaResetAuditEventForSmsSignInWithInternationalNumber() {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, INTERNATIONAL_MOBILE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        handler =
                new VerifyCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code =
                redis.generateAndSaveMfaCode(
                        EMAIL_ADDRESS.concat(INTERNATIONAL_MOBILE_NUMBER), 900);
        var codeRequest =
                new VerifyCodeRequest(NotificationType.MFA_SMS, code, JourneyType.SIGN_IN, null);

        var response =
                makeRequest(
                        Optional.of(codeRequest),
                        constructFrontendHeaders(sessionId, CLIENT_SESSION_ID),
                        Map.of());

        assertThat(response, hasStatus(204));
        assertAuditEventExpectations(
                txmaAuditQueue,
                List.of(
                        new AuditEventExpectation(AUTH_MFA_RESET_REQUESTED)
                                .withAttribute(
                                        EXTENSIONS_JOURNEY_TYPE,
                                        JourneyType.ACCOUNT_RECOVERY.name())
                                .withAttribute(EXTENSIONS_PHONE_NUMBER_COUNTRY_CODE, "7")
                                .withAttribute(
                                        EXTENSIONS_MFA_RESET_TYPE, "FORCED_INTERNATIONAL_NUMBERS"),
                        new AuditEventExpectation(AUTH_CODE_VERIFIED)
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, JourneyType.SIGN_IN.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 0)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
    }

    @Test
    void shouldNotEmitMfaResetAuditEventForSmsWithDomesticNumber() {
        var internalCommonSubjectId =
                ClientSubjectHelper.calculatePairwiseIdentifier(
                        SUBJECT.getValue(), INTERNAl_SECTOR_HOST, SaltHelper.generateNewSalt());
        authSessionExtension.addInternalCommonSubjectIdToSession(
                this.sessionId, internalCommonSubjectId);
        setUpTestWithoutSignUp(sessionId);
        userStore.signUp(EMAIL_ADDRESS, "password", SUBJECT);
        userStore.addVerifiedPhoneNumber(EMAIL_ADDRESS, PHONE_NUMBER);
        userStore.updateTermsAndConditions(EMAIL_ADDRESS, "1.0");

        handler =
                new VerifyCodeHandler(
                        forcedMfaResetEnabledConfigurationService(), redisConnectionService);

        var code = redis.generateAndSaveMfaCode(EMAIL_ADDRESS.concat(PHONE_NUMBER), 900);
        var codeRequest =
                new VerifyCodeRequest(NotificationType.MFA_SMS, code, JourneyType.SIGN_IN, null);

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
                                .withAttribute(EXTENSIONS_NOTIFICATION_TYPE, MFA_SMS.name())
                                .withAttribute(EXTENSIONS_ACCOUNT_RECOVERY, "false")
                                .withAttribute(EXTENSIONS_JOURNEY_TYPE, JourneyType.SIGN_IN.name())
                                .withAttribute(EXTENSIONS_MFA_TYPE, MFAMethodType.SMS.getValue())
                                .withAttribute(EXTENSIONS_LOGIN_FAILURE_COUNT, 0)
                                .withAttribute(EXTENSIONS_MFA_METHOD, "default")
                                .withAttribute(EXTENSIONS_MFA_CODE_ENTERED, code)));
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
}
