package uk.gov.di.authentication.api;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import software.amazon.awssdk.services.kms.model.KeyUsageType;
import uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent;
import uk.gov.di.authentication.frontendapi.entity.CheckUserExistsRequest;
import uk.gov.di.authentication.frontendapi.entity.CheckUserExistsResponse;
import uk.gov.di.authentication.frontendapi.lambda.CheckUserExistsHandler;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CredentialTrustLevel;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.PriorityIdentifier;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethod;
import uk.gov.di.authentication.shared.entity.mfa.MFAMethodType;
import uk.gov.di.authentication.shared.helpers.ClientSubjectHelper;
import uk.gov.di.authentication.shared.helpers.IdGenerator;
import uk.gov.di.authentication.shared.serialization.Json.JsonException;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.sharedtest.basetest.ApiGatewayHandlerIntegrationTest;
import uk.gov.di.authentication.sharedtest.extensions.KmsKeyExtension;
import uk.org.webcompere.systemstubs.environment.EnvironmentVariables;
import uk.org.webcompere.systemstubs.jupiter.SystemStub;
import uk.org.webcompere.systemstubs.jupiter.SystemStubsExtension;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_ACCOUNT_TEMPORARILY_LOCKED;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CHECK_USER_KNOWN_EMAIL;
import static uk.gov.di.authentication.frontendapi.domain.FrontendAuditableEvent.AUTH_CHECK_USER_NO_ACCOUNT_WITH_EMAIL;
import static uk.gov.di.authentication.shared.helpers.TxmaAuditHelper.TXMA_AUDIT_ENCODED_HEADER;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_BLOCKED_KEY_PREFIX;
import static uk.gov.di.authentication.sharedtest.helper.AuditAssertionsHelper.assertTxmaAuditEventsReceived;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

@ExtendWith(SystemStubsExtension.class)
class CheckUserExistsHandlerIntegrationTest extends ApiGatewayHandlerIntegrationTest {

    private static WireMockServer wireMockServer;

    @SystemStub static EnvironmentVariables environment = new EnvironmentVariables();

    @RegisterExtension
    private static final KmsKeyExtension authToAccountDataSigningKey =
            new KmsKeyExtension("auth-to-account-data-signing-key", KeyUsageType.SIGN_VERIFY);

    private static final Subject SUBJECT = new Subject();
    private static final ClientID CLIENT_ID = new ClientID("test-client");
    private static final String INTERNAL_SECTOR_HOST = "test.account.gov.uk";
    private static final String SECTOR_IDENTIFIER_HOST = "test.com";
    private static final String TEST_EMAIL_1 = "joe.bloggs+1@digital.cabinet-office.gov.uk";
    private static final String TEST_EMAIL_2 = "joe.bloggs+2@digital.cabinet-office.gov.uk";
    private static final String TEST_PASSWORD = "password-1";
    private static final String TEST_PHONE_NUMBER = "+44987654321";
    private static final String TEST_INTERNATIONAL_PHONE_NUMBER = "+33612345678";
    private static final String TEST_CREDENTIAL = "credential";

    @BeforeEach
    void setUp() {
        handler = new CheckUserExistsHandler(TXMA_ENABLED_CONFIGURATION_SERVICE);
        txmaAuditQueue.clear();
    }

    @Nested
    @DisplayName("Successful user lookup")
    class SuccessfulUserLookup {

        @ParameterizedTest
        @EnumSource(
                value = MFAMethodType.class,
                names = {"SMS", "AUTH_APP"})
        @DisplayName("User can check if their account exists with MFA configured")
        void userCanCheckIfTheirAccountExistsWithMfaConfigured(MFAMethodType mfaMethodType)
                throws JsonException {
            var sessionId = setupUserAndSession(TEST_EMAIL_1, mfaMethodType);
            var salt =
                    userStore.addSalt(TEST_EMAIL_1); // returns the salt already stored in the setup
            var clientSessionId = IdGenerator.generate();
            var expectedInternalCommonSubjectId =
                    ClientSubjectHelper.calculatePairwiseIdentifier(
                            SUBJECT.getValue(), INTERNAL_SECTOR_HOST, salt);

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertThat(checkUserExistsResponse.email(), equalTo(TEST_EMAIL_1));
            assertThat(
                    checkUserExistsResponse.internalCommonSubjectId(),
                    equalTo(expectedInternalCommonSubjectId));
            assertThat(checkUserExistsResponse.mfaMethodType(), equalTo(mfaMethodType));
            assertTrue(checkUserExistsResponse.doesUserExist());
            assertTrue(checkUserExistsResponse.shouldSuppressPasskeyRegistrationPrompt());

            if (MFAMethodType.SMS.equals(mfaMethodType)) {
                assertThat(checkUserExistsResponse.phoneNumberLastThree(), equalTo("321"));
            } else {
                assertNull(checkUserExistsResponse.phoneNumberLastThree());
            }
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName("User can check account status when MFA is temporarily locked")
        void userCanCheckAccountStatusWhenMfaIsTemporarilyLocked() throws JsonException {
            var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.AUTH_APP);
            var salt =
                    userStore.addSalt(TEST_EMAIL_1); // returns the salt already stored in the setup
            var clientSessionId = IdGenerator.generate();
            var expectedInternalCommonSubjectId =
                    ClientSubjectHelper.calculatePairwiseIdentifier(
                            SUBJECT.getValue(), INTERNAL_SECTOR_HOST, salt);

            var codeRequestType =
                    CodeRequestType.getCodeRequestType(MFAMethodType.AUTH_APP, JourneyType.SIGN_IN);
            var codeBlockedKeyPrefix = CODE_BLOCKED_KEY_PREFIX + codeRequestType;
            redis.blockMfaCodesForEmail(TEST_EMAIL_1, codeBlockedKeyPrefix);

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertThat(checkUserExistsResponse.email(), equalTo(TEST_EMAIL_1));
            assertThat(
                    checkUserExistsResponse.internalCommonSubjectId(),
                    equalTo(expectedInternalCommonSubjectId));
            assertThat(checkUserExistsResponse.mfaMethodType(), equalTo(MFAMethodType.AUTH_APP));
            assertTrue(checkUserExistsResponse.doesUserExist());

            var lockoutInformation = checkUserExistsResponse.lockoutInformation();
            assertNotNull(lockoutInformation);
            assertThat(lockoutInformation.get(0).lockTTL() > 0, is(true));
            assertThat(lockoutInformation.get(0).journeyType(), is(JourneyType.SIGN_IN));
            assertThat(lockoutInformation.get(0).mfaMethodType(), is(MFAMethodType.AUTH_APP));

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName("User can check if account does not exist")
        void userCanCheckIfAccountDoesNotExist() throws JsonException {
            var sessionId = IdGenerator.generate();
            authSessionStore.addSession(sessionId);
            var clientSessionId = IdGenerator.generate();
            setupClient(sessionId);

            var request = new CheckUserExistsRequest(TEST_EMAIL_2);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertThat(checkUserExistsResponse.email(), equalTo(TEST_EMAIL_2));
            assertNull(checkUserExistsResponse.internalCommonSubjectId());
            assertThat(checkUserExistsResponse.mfaMethodType(), equalTo(MFAMethodType.NONE));
            assertFalse(checkUserExistsResponse.doesUserExist());
            assertNull(checkUserExistsResponse.phoneNumberLastThree());
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_NO_ACCOUNT_WITH_EMAIL);
        }
    }

    @Test
    @DisplayName("User cannot check account when temporarily locked")
    void userCannotCheckAccountWhenTemporarilyLocked() {
        var sessionId = IdGenerator.generate();
        authSessionStore.addSession(sessionId);
        redis.blockMfaCodesForEmail(
                TEST_EMAIL_2,
                CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX + JourneyType.PASSWORD_RESET);

        var headers = new HashMap<String, String>();
        headers.put("Session-Id", sessionId);
        headers.put("X-API-Key", FRONTEND_API_KEY);
        headers.put(TXMA_AUDIT_ENCODED_HEADER, ENCODED_DEVICE_INFORMATION);

        var request = new CheckUserExistsRequest(TEST_EMAIL_2);
        var response = makeRequest(Optional.of(request), headers, Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.ACCT_TEMPORARILY_LOCKED));

        assertExpectedAuditEvents(AUTH_ACCOUNT_TEMPORARILY_LOCKED);
    }

    @Test
    @DisplayName("Existing user cannot check account when password locked")
    void existingUserCannotCheckAccountWhenPasswordLocked() {
        var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.SMS);
        var clientSessionId = IdGenerator.generate();
        redis.blockMfaCodesForEmail(
                TEST_EMAIL_1,
                CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX + JourneyType.PASSWORD_RESET);

        var request = new CheckUserExistsRequest(TEST_EMAIL_1);
        var response =
                makeRequest(
                        Optional.of(request),
                        constructFrontendHeaders(sessionId, clientSessionId),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.ACCT_TEMPORARILY_LOCKED));

        assertExpectedAuditEvents(AUTH_ACCOUNT_TEMPORARILY_LOCKED);
    }

    @Test
    @DisplayName("User with both password and auth app lockouts returns password lockout")
    void userWithMultipleLockoutTypesReturnsPasswordLockout() {
        var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.AUTH_APP);
        var clientSessionId = IdGenerator.generate();

        // Block both password and auth app
        redis.blockMfaCodesForEmail(
                TEST_EMAIL_1,
                CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX + JourneyType.PASSWORD_RESET);
        var codeRequestType =
                CodeRequestType.getCodeRequestType(MFAMethodType.AUTH_APP, JourneyType.SIGN_IN);
        redis.blockMfaCodesForEmail(TEST_EMAIL_1, CODE_BLOCKED_KEY_PREFIX + codeRequestType);

        var request = new CheckUserExistsRequest(TEST_EMAIL_1);
        var response =
                makeRequest(
                        Optional.of(request),
                        constructFrontendHeaders(sessionId, clientSessionId),
                        Map.of());

        assertThat(response, hasStatus(400));
        assertThat(response, hasJsonBody(ErrorResponse.ACCT_TEMPORARILY_LOCKED));

        assertExpectedAuditEvents(AUTH_ACCOUNT_TEMPORARILY_LOCKED);
    }

    @Test
    @DisplayName("User with no active lockouts returns empty lockout information")
    void userWithNoActiveLockoutsReturnsEmptyLockoutInformation() throws JsonException {
        var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.AUTH_APP);
        var clientSessionId = IdGenerator.generate();

        var request = new CheckUserExistsRequest(TEST_EMAIL_1);
        var response =
                makeRequest(
                        Optional.of(request),
                        constructFrontendHeaders(sessionId, clientSessionId),
                        Map.of());

        assertThat(response, hasStatus(200));
        CheckUserExistsResponse checkUserExistsResponse =
                objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
        assertThat(checkUserExistsResponse.lockoutInformation().size(), equalTo(0));

        assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
    }

    @Test
    void userVerificationInformationWipedOnSessionWhenEmailChanges() {
        var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.AUTH_APP);

        var session = authSessionStore.getSession(sessionId).get();
        authSessionStore.updateSession(
                session.withEmailAddress(TEST_EMAIL_1)
                        .withHasVerifiedWithMfa(true)
                        .withHasVerifiedWithPassword(true)
                        .withResetPasswordEmailCodeVerified(TEST_EMAIL_1)
                        .withRecordedEmailForIdentityVerification(TEST_EMAIL_1));

        var clientSessionId = IdGenerator.generate();

        var request = new CheckUserExistsRequest(TEST_EMAIL_2);
        var response =
                makeRequest(
                        Optional.of(request),
                        constructFrontendHeaders(session.getSessionId(), clientSessionId),
                        Map.of());

        assertThat(response, hasStatus(200));

        var sessionAfterUpdate = authSessionStore.getSession(sessionId).get();
        assertFalse(sessionAfterUpdate.getHasVerifiedWithPasskey());
        assertFalse(sessionAfterUpdate.getHasVerifiedWithMfa());
        assertFalse(sessionAfterUpdate.getHasVerifiedWithPassword());
        assertNull(sessionAfterUpdate.getResetPasswordEmailCodeVerified());
        assertNull(sessionAfterUpdate.getRecordedEmailForIdentityVerification());
    }

    @Nested
    @DisplayName("Forced MFA reset after MFA check")
    class ForcedMFAResetAfterMFACheck {
        @BeforeEach
        void setUp() {
            txmaAuditQueue.clear();
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is false for non-migrated user with domestic number when feature flag disabled")
        void shouldReturnFalseForNonMigratedUserWithDomesticNumberWhenFeatureFlagDisabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return false;
                                }
                            });

            var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.SMS);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is false for non-migrated user with domestic number when feature flag enabled")
        void shouldReturnFalseForNonMigratedUserWithDomesticNumberWhenFeatureFlagEnabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return true;
                                }
                            });

            var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.SMS);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is false for migrated user with domestic number when feature flag enabled")
        void shouldReturnFalseForMigratedUserWithDomesticNumberWhenFeatureFlagEnabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return true;
                                }
                            });

            var sessionId =
                    setupMigratedUserAndSession(TEST_EMAIL_1, MFAMethodType.SMS, TEST_PHONE_NUMBER);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is false for non-migrated user with international number when feature flag disabled")
        void shouldReturnFalseForNonMigratedUserWithInternationalNumberWhenFeatureFlagDisabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return false;
                                }
                            });

            var sessionId =
                    setupUserAndSessionWithPhoneNumber(
                            TEST_EMAIL_1, MFAMethodType.SMS, TEST_INTERNATIONAL_PHONE_NUMBER);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertFalse(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is true for non-migrated user with international number when feature flag enabled")
        void shouldReturnTrueForNonMigratedUserWithInternationalNumberWhenFeatureFlagEnabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return true;
                                }
                            });

            var sessionId =
                    setupUserAndSessionWithPhoneNumber(
                            TEST_EMAIL_1, MFAMethodType.SMS, TEST_INTERNATIONAL_PHONE_NUMBER);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertTrue(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is true for migrated user with international number when feature flag enabled")
        void shouldReturnTrueForMigratedUserWithInternationalNumberWhenFeatureFlagEnabled()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return true;
                                }
                            });

            var sessionId =
                    setupMigratedUserAndSession(
                            TEST_EMAIL_1, MFAMethodType.SMS, TEST_INTERNATIONAL_PHONE_NUMBER);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertTrue(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }

        @Test
        @DisplayName(
                "Response needsForcedMFAResetAfterMFACheck is true when user has international number regardless of credential strength")
        void shouldReturnTrueWhenMfaNotRequired() throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            new IntegrationTestConfigurationService(
                                    notificationsQueue, tokenSigner, configurationParameters) {
                                @Override
                                public String getTxmaAuditQueueUrl() {
                                    return txmaAuditQueue.getQueueUrl();
                                }

                                @Override
                                public boolean isForcedMFAResetAfterMFACheckEnabled() {
                                    return true;
                                }
                            });

            var sessionId =
                    setupUserAndSessionWithPhoneNumber(
                            TEST_EMAIL_1, MFAMethodType.SMS, TEST_INTERNATIONAL_PHONE_NUMBER);
            authSessionStore.addRequestedCredentialStrengthToSession(
                    sessionId, CredentialTrustLevel.LOW_LEVEL);
            var clientSessionId = IdGenerator.generate();

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertTrue(checkUserExistsResponse.needsForcedMFAResetAfterMFACheck());

            assertExpectedAuditEvents(AUTH_CHECK_USER_KNOWN_EMAIL);
        }
    }

    @Nested
    class Passkeys {
        String accountDataApiBaseUri;

        @BeforeAll
        static void setupEnvironment() {
            environment.set(
                    "AUTH_TO_ACCOUNT_DATA_API_AUDIENCE", "https://example.com/ADAPIAudience");
            environment.set("AUTH_ISSUER_CLAIM", "https://signin.account.gov.uk/");
            environment.set("AMC_CLIENT_ID", "amc-client-id");
            environment.set(
                    "AUTH_TO_ACCOUNT_DATA_SIGNING_KEY", authToAccountDataSigningKey.getKeyId());
        }

        @BeforeEach
        void setUp() {
            wireMockServer =
                    new WireMockServer(WireMockConfiguration.wireMockConfig().dynamicPort());
            wireMockServer.start();

            accountDataApiBaseUri = "http://localhost:" + wireMockServer.port();

            txmaAuditQueue.clear();
        }

        @AfterAll
        static void afterAll() {
            if (wireMockServer != null) {
                wireMockServer.stop();
            }
        }

        @Test
        void shouldReturnTheResultOfThePasskeysRetrieveServiceForHasActivePasskey()
                throws JsonException {
            handler =
                    new CheckUserExistsHandler(
                            txmaEnabledConfigurationService(accountDataApiBaseUri));

            var sessionId = setupUserAndSession(TEST_EMAIL_1, MFAMethodType.SMS);
            var publicSubjectId = userStore.getPublicSubjectIdForEmail(TEST_EMAIL_1);
            var clientSessionId = IdGenerator.generate();

            var passkeysResponseWithActivePasskey =
                    """
                    {
                      "passkeys": [
                        {
                          "id": "123456",
                          "credential": "credential1",
                          "aaguid": "some-aaguid",
                          "isAttested": true,
                          "signCount": 1,
                          "transports": [],
                          "isBackupEligible": true,
                          "isBackedUp": true,
                          "createdAt": "some-timestamp",
                          "lastUsedAt": "another-timestamp"
                        }
                      ]
                    }
                    """;
            wireMockServer.stubFor(
                    get(urlPathMatching(
                                    "/accounts/" + publicSubjectId + "/authenticators/passkeys"))
                            .willReturn(
                                    aResponse()
                                            .withStatus(200)
                                            .withBody(passkeysResponseWithActivePasskey)));

            var request = new CheckUserExistsRequest(TEST_EMAIL_1);
            var response =
                    makeRequest(
                            Optional.of(request),
                            constructFrontendHeaders(sessionId, clientSessionId),
                            Map.of());

            assertThat(response, hasStatus(200));
            CheckUserExistsResponse checkUserExistsResponse =
                    objectMapper.readValue(response.getBody(), CheckUserExistsResponse.class);
            assertTrue(checkUserExistsResponse.hasActivePasskey());
        }
    }

    private String setupUserAndSession(String emailAddress, MFAMethodType mfaMethodType) {
        return setupUserAndSessionWithPhoneNumber(emailAddress, mfaMethodType, TEST_PHONE_NUMBER);
    }

    private String setupUserAndSessionWithPhoneNumber(
            String emailAddress, MFAMethodType mfaMethodType, String phoneNumber) {
        var sessionId = IdGenerator.generate();
        authSessionStore.addSession(sessionId);
        authSessionStore.addClientIdToSession(sessionId, CLIENT_ID.getValue());

        userStore.signUp(emailAddress, TEST_PASSWORD, SUBJECT);

        if (MFAMethodType.SMS == mfaMethodType) {
            userStore.addMfaMethod(emailAddress, mfaMethodType, false, true, TEST_CREDENTIAL);
            userStore.addVerifiedPhoneNumber(emailAddress, phoneNumber);
        } else {
            userStore.addMfaMethod(emailAddress, mfaMethodType, true, true, TEST_CREDENTIAL);
        }

        setupClient(sessionId);

        return sessionId;
    }

    private String setupMigratedUserAndSession(
            String emailAddress, MFAMethodType mfaMethodType, String phoneNumber) {
        var sessionId = IdGenerator.generate();
        authSessionStore.addSession(sessionId);
        authSessionStore.addClientIdToSession(sessionId, CLIENT_ID.getValue());

        userStore.signUp(emailAddress, TEST_PASSWORD);
        userStore.addSalt(emailAddress);
        userStore.addMfaMethodSupportingMultiple(
                emailAddress,
                MFAMethod.smsMfaMethod(
                        true, true, phoneNumber, PriorityIdentifier.DEFAULT, "mfa-id"));
        userStore.setMfaMethodsMigrated(emailAddress, true);

        setupClient(sessionId);
        return sessionId;
    }

    private void setupClient(String sessionId) {
        authSessionStore.addRpSectorIdentifierHostToSession(sessionId, SECTOR_IDENTIFIER_HOST);
    }

    private void assertExpectedAuditEvents(FrontendAuditableEvent... events) {
        assertTxmaAuditEventsReceived(txmaAuditQueue, List.of(events));
    }
}
