package uk.gov.di.authentication.userpermissions;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import uk.gov.di.authentication.shared.domain.CloudwatchMetrics;
import uk.gov.di.authentication.shared.entity.AuthSessionItem;
import uk.gov.di.authentication.shared.entity.CodeRequestType;
import uk.gov.di.authentication.shared.entity.CodeRequestType.SupportedCodeType;
import uk.gov.di.authentication.shared.entity.CountType;
import uk.gov.di.authentication.shared.entity.CredentialTrustLevel;
import uk.gov.di.authentication.shared.entity.JourneyType;
import uk.gov.di.authentication.shared.entity.NotificationType;
import uk.gov.di.authentication.shared.services.AuthSessionService;
import uk.gov.di.authentication.shared.services.AuthenticationAttemptsService;
import uk.gov.di.authentication.shared.services.CloudwatchMetricsService;
import uk.gov.di.authentication.shared.services.CodeStorageService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.userpermissions.entity.InMemoryLockoutStateHolder;
import uk.gov.di.authentication.userpermissions.entity.PermissionContext;
import uk.gov.di.authentication.userpermissions.entity.TrackingError;

import java.time.Instant;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static uk.gov.di.authentication.shared.entity.NotificationType.RESET_PASSWORD_WITH_CODE;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_CHANGE_HOW_GET_SECURITY_CODES;
import static uk.gov.di.authentication.shared.entity.NotificationType.VERIFY_EMAIL;
import static uk.gov.di.authentication.shared.services.CodeStorageService.CODE_REQUEST_BLOCKED_KEY_PREFIX;

class UserActionsManagerTest {

    private final CodeStorageService codeStorageService = mock(CodeStorageService.class);
    private final AuthSessionService authSessionService = mock(AuthSessionService.class);
    private final ConfigurationService configurationService = mock(ConfigurationService.class);
    private final AuthenticationAttemptsService authenticationAttemptsService =
            mock(AuthenticationAttemptsService.class);
    private final CloudwatchMetricsService cloudwatchMetricsService =
            mock(CloudwatchMetricsService.class);
    private UserActionsManager userActionsManager;

    private static final String EMAIL = "test@example.com";
    private static final String SESSION_ID = "session-123";
    private static final String ENV = "test";
    private final AuthSessionItem authSession =
            new AuthSessionItem().withSessionId(SESSION_ID).withEmailAddress(EMAIL);
    private final PermissionContext permissionContext =
            PermissionContext.builder()
                    .withEmailAddress(EMAIL)
                    .withAuthSessionItem(authSession)
                    .build();

    @BeforeEach
    void setUp() {
        userActionsManager =
                new UserActionsManager(
                        configurationService,
                        codeStorageService,
                        authSessionService,
                        authenticationAttemptsService,
                        cloudwatchMetricsService);
        when(configurationService.getCodeMaxRetries()).thenReturn(6);
        when(configurationService.getLockoutDuration()).thenReturn(900L);
        when(configurationService.getEnvironment()).thenReturn(ENV);
    }

    @Nested
    class CreatedPasswordOperations {
        @Test
        void passwordCreatedShouldSetHasVerifiedWithPasswordToTrue() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result = userActionsManager.createdPassword(permissionContext);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithPassword());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.ACCOUNT_PARTIALLY_CREATED,
                            Map.of("Environment", ENV));
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class CorrectPasswordReceivedOperations {
        @ParameterizedTest
        @EnumSource(JourneyType.class)
        void correctPasswordReceivedShouldSetHasVerifiedWithPasswordToTrue(
                JourneyType journeyType) {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result = userActionsManager.correctPasswordReceived(permissionContext, journeyType);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithPassword());
            assertTrue(result.isSuccess());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.CORRECT_PASSWORD_ENTERED,
                            Map.of("Environment", "test", "JourneyType", journeyType.getValue()));
        }
    }

    @Nested
    class PasswordResetOperations {

        @Test
        void passwordResetShouldDeleteIncorrectPasswordCountAndBlock() {
            var result =
                    userActionsManager.passwordReset(JourneyType.PASSWORD_RESET, permissionContext);

            verify(codeStorageService).deleteIncorrectPasswordCount(EMAIL);
            verify(codeStorageService)
                    .deleteBlockForEmail(
                            EMAIL,
                            CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX
                                    + JourneyType.PASSWORD_RESET);
            var expectedDimensions =
                    Map.ofEntries(
                            Map.entry("Environment", "test"),
                            Map.entry("JourneyType", JourneyType.PASSWORD_RESET.getValue()));
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.PASSWORD_RESET_SUCCESSFULLY, expectedDimensions);
            assertTrue(result.isSuccess());
        }

        @Test
        void passwordResetShouldHandleDifferentJourneyTypes() {
            var result = userActionsManager.passwordReset(JourneyType.SIGN_IN, permissionContext);

            verify(codeStorageService).deleteIncorrectPasswordCount(EMAIL);
            verify(codeStorageService)
                    .deleteBlockForEmail(
                            EMAIL,
                            CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX + JourneyType.SIGN_IN);
            var expectedDimensions =
                    Map.ofEntries(
                            Map.entry("Environment", "test"),
                            Map.entry("JourneyType", JourneyType.SIGN_IN.getValue()));
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.PASSWORD_RESET_SUCCESSFULLY, expectedDimensions);
            assertTrue(result.isSuccess());
        }

        @Test
        void passwordResetShouldSetHasVerifiedWithPasswordToTrue() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result =
                    userActionsManager.passwordReset(JourneyType.PASSWORD_RESET, permissionContext);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithPassword());
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class EmailOtpNotificationOperations {

        @Nested
        class PasswordResetJourney {

            @Test
            void shouldIncrementPasswordResetCount() {
                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.PASSWORD_RESET, permissionContext);

                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getPasswordResetCount());
                assertTrue(result.isSuccess());
            }

            @Test
            void shouldWritePasswordResetCodeCountToAuthenticationAttempts() {
                var ttlSeconds = 3600L;
                when(configurationService.getCodeRequestCountTTL()).thenReturn(ttlSeconds);

                var before = Instant.now().getEpochSecond();
                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.PASSWORD_RESET, permissionContext);
                var after = Instant.now().getEpochSecond();

                ArgumentCaptor<Long> ttlCaptor = ArgumentCaptor.forClass(Long.class);
                verify(authenticationAttemptsService, times(1))
                        .createOrIncrementCount(
                                eq(EMAIL),
                                ttlCaptor.capture(),
                                eq(JourneyType.PASSWORD_RESET),
                                eq(CountType.REQUEST_PASSWORD_RESET_CODE));
                assertTrue(ttlCaptor.getValue() >= before + ttlSeconds);
                assertTrue(ttlCaptor.getValue() <= after + ttlSeconds);

                ArgumentCaptor<AuthSessionItem> sessionCaptor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(sessionCaptor.capture());
                assertEquals(1, sessionCaptor.getValue().getPasswordResetCount());
                assertTrue(result.isSuccess());
            }

            @Test
            void shouldNotFailOrChangeBlockingWhenAuthenticationAttemptsWriteThrows() {
                doThrow(new RuntimeException("DynamoDB unavailable"))
                        .when(authenticationAttemptsService)
                        .createOrIncrementCount(anyString(), anyLong(), any(), any());

                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.PASSWORD_RESET, permissionContext);

                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getPasswordResetCount());
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @Test
            void shouldNotFailWhenAuthenticationAttemptsReadThrows() {
                when(authenticationAttemptsService.getCount(anyString(), any(), any()))
                        .thenThrow(new RuntimeException("DynamoDB unavailable"));

                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.PASSWORD_RESET, permissionContext);

                verify(authenticationAttemptsService)
                        .createOrIncrementCount(
                                eq(EMAIL),
                                anyLong(),
                                eq(JourneyType.PASSWORD_RESET),
                                eq(CountType.REQUEST_PASSWORD_RESET_CODE));
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getPasswordResetCount());
                assertTrue(result.isSuccess());
            }

            @Test
            void shouldBlockAndResetCountWhenMaxRetriesReached() {
                var sessionWithMaxCount = authSession;
                for (int i = 0; i < 5; i++) {
                    sessionWithMaxCount = sessionWithMaxCount.incrementPasswordResetCount();
                }
                var contextWithMaxCount =
                        PermissionContext.builder()
                                .withEmailAddress(EMAIL)
                                .withAuthSessionItem(sessionWithMaxCount)
                                .build();

                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.PASSWORD_RESET, contextWithMaxCount);

                var expectedBlockedKey =
                        CODE_REQUEST_BLOCKED_KEY_PREFIX
                                + CodeRequestType.getCodeRequestType(
                                        RESET_PASSWORD_WITH_CODE, JourneyType.PASSWORD_RESET);
                verify(codeStorageService)
                        .saveBlockedForEmail(eq(EMAIL), eq(expectedBlockedKey), eq(900L));
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService, times(2)).updateSession(captor.capture());
                assertEquals(0, captor.getAllValues().get(1).getPasswordResetCount());
                assertTrue(result.isSuccess());
            }
        }

        @Nested
        class RegistrationAndAccountRecoveryJourneys {

            static Stream<Arguments> journeyTypeAndNotificationType() {
                return Stream.of(
                        Arguments.of(JourneyType.REGISTRATION, VERIFY_EMAIL),
                        Arguments.of(
                                JourneyType.ACCOUNT_RECOVERY,
                                VERIFY_CHANGE_HOW_GET_SECURITY_CODES));
            }

            @ParameterizedTest
            @MethodSource("journeyTypeAndNotificationType")
            void shouldIncrementCodeRequestCount(
                    JourneyType journeyType, NotificationType notificationType) {
                var result =
                        userActionsManager.sentEmailOtpNotification(journeyType, permissionContext);

                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(
                        1, captor.getValue().getCodeRequestCount(notificationType, journeyType));
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypeAndNotificationType")
            void shouldWriteRequestEmailCodeCountToAuthenticationAttempts(
                    JourneyType journeyType, NotificationType notificationType) {
                var ttlSeconds = 3600L;
                when(configurationService.getCodeRequestCountTTL()).thenReturn(ttlSeconds);

                var before = Instant.now().getEpochSecond();
                var result =
                        userActionsManager.sentEmailOtpNotification(journeyType, permissionContext);
                var after = Instant.now().getEpochSecond();

                ArgumentCaptor<Long> ttlCaptor = ArgumentCaptor.forClass(Long.class);
                verify(authenticationAttemptsService, times(1))
                        .createOrIncrementCount(
                                eq(EMAIL),
                                ttlCaptor.capture(),
                                eq(journeyType),
                                eq(CountType.REQUEST_EMAIL_CODE));
                assertTrue(ttlCaptor.getValue() >= before + ttlSeconds);
                assertTrue(ttlCaptor.getValue() <= after + ttlSeconds);

                ArgumentCaptor<AuthSessionItem> sessionCaptor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(sessionCaptor.capture());
                assertEquals(
                        1,
                        sessionCaptor
                                .getValue()
                                .getCodeRequestCount(notificationType, journeyType));
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypeAndNotificationType")
            void shouldNotFailOrChangeBlockingWhenAuthenticationAttemptsWriteThrows(
                    JourneyType journeyType, NotificationType notificationType) {
                doThrow(new RuntimeException("DynamoDB unavailable"))
                        .when(authenticationAttemptsService)
                        .createOrIncrementCount(anyString(), anyLong(), any(), any());

                var result =
                        userActionsManager.sentEmailOtpNotification(journeyType, permissionContext);

                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(
                        1, captor.getValue().getCodeRequestCount(notificationType, journeyType));
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypeAndNotificationType")
            void shouldNotFailWhenAuthenticationAttemptsReadThrows(
                    JourneyType journeyType, NotificationType notificationType) {
                when(authenticationAttemptsService.getCount(anyString(), any(), any()))
                        .thenThrow(new RuntimeException("DynamoDB unavailable"));

                var result =
                        userActionsManager.sentEmailOtpNotification(journeyType, permissionContext);

                verify(authenticationAttemptsService)
                        .createOrIncrementCount(
                                eq(EMAIL),
                                anyLong(),
                                eq(journeyType),
                                eq(CountType.REQUEST_EMAIL_CODE));
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(
                        1, captor.getValue().getCodeRequestCount(notificationType, journeyType));
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypeAndNotificationType")
            void shouldBlockAndResetCountWhenMaxRetriesReached(
                    JourneyType journeyType, NotificationType notificationType) {
                var sessionWithMaxCount = authSession;
                for (int i = 0; i < 5; i++) {
                    sessionWithMaxCount =
                            sessionWithMaxCount.incrementCodeRequestCount(
                                    notificationType, journeyType);
                }
                var contextWithMaxCount =
                        PermissionContext.builder()
                                .withEmailAddress(EMAIL)
                                .withAuthSessionItem(sessionWithMaxCount)
                                .build();

                var result =
                        userActionsManager.sentEmailOtpNotification(
                                journeyType, contextWithMaxCount);

                var expectedBlockedKey =
                        CODE_REQUEST_BLOCKED_KEY_PREFIX
                                + CodeRequestType.getCodeRequestType(notificationType, journeyType);
                verify(codeStorageService)
                        .saveBlockedForEmail(eq(EMAIL), eq(expectedBlockedKey), eq(900L));
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService, times(2)).updateSession(captor.capture());
                assertEquals(
                        0,
                        captor.getAllValues()
                                .get(1)
                                .getCodeRequestCount(notificationType, journeyType));
                assertTrue(result.isSuccess());
            }
        }

        @Nested
        class UnsupportedJourneys {

            @Test
            void shouldDoNothingForUnsupportedJourneyType() {
                var result =
                        userActionsManager.sentEmailOtpNotification(
                                JourneyType.SIGN_IN, permissionContext);

                verify(authSessionService, never()).updateSession(any());
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                verify(authenticationAttemptsService, never())
                        .createOrIncrementCount(any(), anyLong(), any(), any());
                assertTrue(result.isSuccess());
            }
        }
    }

    @Nested
    class IncorrectPasswordReceived {

        @Test
        void shouldCreateOrIncrementCountForReauthenticationJourney() {
            var contextWithSubjectId =
                    new PermissionContext("subject-123", "pairwise-456", EMAIL, authSession, null);
            when(configurationService.getReauthEnterPasswordCountTTL()).thenReturn(120L);

            var result =
                    userActionsManager.incorrectPasswordReceived(
                            JourneyType.REAUTHENTICATION, contextWithSubjectId);

            assertTrue(result.isSuccess());

            verify(authenticationAttemptsService)
                    .createOrIncrementCount(
                            eq("subject-123"),
                            anyLong(),
                            eq(JourneyType.REAUTHENTICATION),
                            eq(CountType.ENTER_PASSWORD));
            var expectedMetricDimensions =
                    Map.of(
                            "Environment",
                            "test",
                            "JourneyType",
                            JourneyType.REAUTHENTICATION.getValue());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_PASSWORD_ENTERED, expectedMetricDimensions);
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(
                            eq(CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_PASSWORDS),
                            anyMap());
        }

        @Test
        void shouldIncreaseIncorrectPasswordCountForSignInJourney() {
            when(codeStorageService.increaseIncorrectPasswordCount(EMAIL)).thenReturn(3);
            when(configurationService.getMaxPasswordRetries()).thenReturn(6);

            var result =
                    userActionsManager.incorrectPasswordReceived(
                            JourneyType.SIGN_IN, permissionContext);

            assertTrue(result.isSuccess());

            verify(codeStorageService).increaseIncorrectPasswordCount(EMAIL);
            verify(codeStorageService, never())
                    .saveBlockedForEmail(anyString(), anyString(), anyLong());
            verify(codeStorageService, never()).deleteIncorrectPasswordCount(anyString());
            var expectedMetricDimensions =
                    Map.of("Environment", "test", "JourneyType", JourneyType.SIGN_IN.getValue());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_PASSWORD_ENTERED, expectedMetricDimensions);
            verify(cloudwatchMetricsService, never())
                    .incrementCounter(
                            eq(CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_PASSWORDS),
                            anyMap());
        }

        @Test
        void shouldBlockUserWhenMaxPasswordRetriesReachedForSignInJourney() {
            when(codeStorageService.increaseIncorrectPasswordCount(EMAIL)).thenReturn(6);
            when(configurationService.getMaxPasswordRetries()).thenReturn(6);
            when(configurationService.getLockoutDuration()).thenReturn(900L);

            var result =
                    userActionsManager.incorrectPasswordReceived(
                            JourneyType.SIGN_IN, permissionContext);

            assertTrue(result.isSuccess());

            verify(codeStorageService).increaseIncorrectPasswordCount(EMAIL);
            verify(codeStorageService)
                    .saveBlockedForEmail(
                            EMAIL,
                            CodeStorageService.PASSWORD_BLOCKED_KEY_PREFIX
                                    + JourneyType.PASSWORD_RESET,
                            900L);
            verify(codeStorageService).deleteIncorrectPasswordCount(EMAIL);

            var expectedMetricDimensions =
                    Map.of("Environment", "test", "JourneyType", JourneyType.SIGN_IN.getValue());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_PASSWORD_ENTERED, expectedMetricDimensions);
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.LOCKED_OUT_DUE_TO_TOO_MANY_INCORRECT_PASSWORDS,
                            expectedMetricDimensions);
        }
    }

    @Nested
    class IncorrectEmailAddressReceived {

        @Test
        void shouldIncrementCountForReauthenticationJourney() {
            var context =
                    PermissionContext.builder()
                            .withInternalSubjectId("internal-subject-id")
                            .withRpPairwiseId("rp-pairwise-id")
                            .build();
            when(configurationService.getReauthEnterEmailCountTTL()).thenReturn(900L);

            var result =
                    userActionsManager.incorrectEmailAddressReceived(
                            JourneyType.REAUTHENTICATION, context);

            assertTrue(result.isSuccess());
            verify(authenticationAttemptsService)
                    .createOrIncrementCount(
                            eq("internal-subject-id"),
                            anyLong(),
                            eq(JourneyType.REAUTHENTICATION),
                            eq(CountType.ENTER_EMAIL));
        }

        @Test
        void shouldUseRpPairwiseIdWhenInternalSubjectIdIsNull() {
            var context =
                    PermissionContext.builder()
                            .withInternalSubjectId(null)
                            .withRpPairwiseId("rp-pairwise-id")
                            .build();
            when(configurationService.getReauthEnterEmailCountTTL()).thenReturn(900L);

            var result =
                    userActionsManager.incorrectEmailAddressReceived(
                            JourneyType.REAUTHENTICATION, context);

            assertTrue(result.isSuccess());
            verify(authenticationAttemptsService)
                    .createOrIncrementCount(
                            eq("rp-pairwise-id"),
                            anyLong(),
                            eq(JourneyType.REAUTHENTICATION),
                            eq(CountType.ENTER_EMAIL));
        }

        @Test
        void shouldReturnStorageErrorWhenExceptionThrown() {
            var context =
                    PermissionContext.builder()
                            .withInternalSubjectId("internal-subject-id")
                            .withRpPairwiseId("rp-pairwise-id")
                            .build();
            when(configurationService.getReauthEnterEmailCountTTL()).thenReturn(900L);
            doThrow(new RuntimeException("Storage error"))
                    .when(authenticationAttemptsService)
                    .createOrIncrementCount(anyString(), anyLong(), any(), any());

            var result =
                    userActionsManager.incorrectEmailAddressReceived(
                            JourneyType.REAUTHENTICATION, context);

            assertTrue(result.isFailure());
            assertEquals(TrackingError.STORAGE_SERVICE_ERROR, result.getFailure());
        }
    }

    @Nested
    class CorrectSmsOtpReceived {
        @Test
        void correctSmsOtpReceivedShouldSetHasVerifiedWithMfaToTrue() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);
            var journeyType = JourneyType.SIGN_IN;

            // Act
            var result = userActionsManager.correctSmsOtpReceived(permissionContext, journeyType);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithMfa());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.CORRECT_MFA_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", ENV),
                                    Map.entry("JourneyType", journeyType.getValue()),
                                    Map.entry("MfaMethodType", "SMS")));
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class SentSmsOtpNotificationOperations {

        @Nested
        class StandardJourneys {

            static Stream<JourneyType> journeyTypes() {
                return Stream.of(JourneyType.SIGN_IN, JourneyType.REGISTRATION);
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldIncrementCodeRequestCount(JourneyType journeyType) {
                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);

                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getCodeRequestCount(codeRequestType));
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldEmitResendMetricWhenIsResendRequest(JourneyType journeyType) {
                // setup session with a count already
                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                authSession.incrementCodeRequestCount(codeRequestType);

                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);

                assertTrue(result.isSuccess());

                var expectedDimensions =
                        Map.ofEntries(
                                Map.entry("Environment", "test"),
                                Map.entry("JourneyType", journeyType.getValue()),
                                Map.entry("SendCount", "2"));
                verify(cloudwatchMetricsService)
                        .incrementCounter(
                                CloudwatchMetrics.SMS_RESEND_REQUESTED, expectedDimensions);
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldNotEmitResendMetricWhenIsInitialSendRequest(JourneyType journeyType) {
                // session has default code request count of 0

                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);

                assertTrue(result.isSuccess());

                verifyNoInteractions(cloudwatchMetricsService);
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldWriteRequestSmsCodeCountToAuthenticationAttempts(JourneyType journeyType) {
                var ttlSeconds = 3600L;
                when(configurationService.getCodeRequestCountTTL()).thenReturn(ttlSeconds);

                var before = Instant.now().getEpochSecond();
                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);
                var after = Instant.now().getEpochSecond();

                ArgumentCaptor<Long> ttlCaptor = ArgumentCaptor.forClass(Long.class);
                verify(authenticationAttemptsService, times(1))
                        .createOrIncrementCount(
                                eq(EMAIL),
                                ttlCaptor.capture(),
                                eq(journeyType),
                                eq(CountType.REQUEST_SMS_CODE));
                assertTrue(ttlCaptor.getValue() >= before + ttlSeconds);
                assertTrue(ttlCaptor.getValue() <= after + ttlSeconds);

                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                ArgumentCaptor<AuthSessionItem> sessionCaptor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(sessionCaptor.capture());
                assertEquals(1, sessionCaptor.getValue().getCodeRequestCount(codeRequestType));
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldNotFailOrChangeBlockingWhenAuthenticationAttemptsWriteThrows(
                    JourneyType journeyType) {
                doThrow(new RuntimeException("DynamoDB unavailable"))
                        .when(authenticationAttemptsService)
                        .createOrIncrementCount(anyString(), anyLong(), any(), any());

                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);

                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getCodeRequestCount(codeRequestType));
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldNotFailWhenAuthenticationAttemptsReadThrows(JourneyType journeyType) {
                when(authenticationAttemptsService.getCount(anyString(), any(), any()))
                        .thenThrow(new RuntimeException("DynamoDB unavailable"));

                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, permissionContext);

                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                verify(authenticationAttemptsService)
                        .createOrIncrementCount(
                                eq(EMAIL),
                                anyLong(),
                                eq(journeyType),
                                eq(CountType.REQUEST_SMS_CODE));
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getCodeRequestCount(codeRequestType));
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @ParameterizedTest
            @MethodSource("journeyTypes")
            void shouldBlockAndResetCountWhenMaxRetriesReached(JourneyType journeyType) {
                var codeRequestType =
                        CodeRequestType.getCodeRequestType(SupportedCodeType.MFA, journeyType);
                var sessionWithMaxCount = authSession;
                for (int i = 0; i < 5; i++) {
                    sessionWithMaxCount =
                            sessionWithMaxCount.incrementCodeRequestCount(codeRequestType);
                }
                var contextWithMaxCount =
                        PermissionContext.builder()
                                .withEmailAddress(EMAIL)
                                .withAuthSessionItem(sessionWithMaxCount)
                                .build();

                var result =
                        userActionsManager.sentSmsOtpNotification(journeyType, contextWithMaxCount);

                var expectedBlockedKey = CODE_REQUEST_BLOCKED_KEY_PREFIX + codeRequestType;
                verify(codeStorageService).saveBlockedForEmail(EMAIL, expectedBlockedKey, 900L);
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService, times(2)).updateSession(captor.capture());
                assertEquals(0, captor.getAllValues().get(1).getCodeRequestCount(codeRequestType));
                assertTrue(result.isSuccess());
            }
        }

        @Nested
        class ReauthenticationJourney {
            @Test
            void shouldIncrementCodeRequestCount() {
                var result =
                        userActionsManager.sentSmsOtpNotification(
                                JourneyType.REAUTHENTICATION, permissionContext);

                var codeRequestType =
                        CodeRequestType.getCodeRequestType(
                                SupportedCodeType.MFA, JourneyType.REAUTHENTICATION);
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService).updateSession(captor.capture());
                assertEquals(1, captor.getValue().getCodeRequestCount(codeRequestType));
                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(result.isSuccess());
            }

            @Test
            void shouldSetInMemoryLockoutStateHolderAndResetCountWhenJourneyIsReauth() {
                var codeRequestType =
                        CodeRequestType.getCodeRequestType(
                                SupportedCodeType.MFA, JourneyType.REAUTHENTICATION);
                var sessionWithMaxCount = authSession;
                for (int i = 0; i < 5; i++) {
                    sessionWithMaxCount =
                            sessionWithMaxCount.incrementCodeRequestCount(codeRequestType);
                }
                var contextWithMaxCount =
                        PermissionContext.builder()
                                .withEmailAddress(EMAIL)
                                .withAuthSessionItem(sessionWithMaxCount)
                                .build();
                var lockoutStateHolder = new InMemoryLockoutStateHolder();

                var result =
                        userActionsManager.sentSmsOtpNotification(
                                JourneyType.REAUTHENTICATION,
                                contextWithMaxCount,
                                lockoutStateHolder);

                verify(codeStorageService, never())
                        .saveBlockedForEmail(anyString(), anyString(), anyLong());
                assertTrue(lockoutStateHolder.isReauthSmsOtpLimitExceeded());
                ArgumentCaptor<AuthSessionItem> captor =
                        ArgumentCaptor.forClass(AuthSessionItem.class);
                verify(authSessionService, times(2)).updateSession(captor.capture());
                assertEquals(0, captor.getAllValues().get(1).getCodeRequestCount(codeRequestType));
                assertTrue(result.isSuccess());
            }
        }
    }

    @Nested
    class CorrectAuthAppOtpReceived {
        @Test
        void correctAuthAppOtpReceivedShouldSetHasVerifiedWithMfaToTrue() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);
            var journeyType = JourneyType.SIGN_IN;

            // Act
            var result =
                    userActionsManager.correctAuthAppOtpReceived(permissionContext, journeyType);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithMfa());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.CORRECT_MFA_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", ENV),
                                    Map.entry("JourneyType", journeyType.getValue()),
                                    Map.entry("MfaMethodType", "AUTH_APP")));
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class CorrectPasskeyReceived {
        @Test
        void
                correctPasskeyReceivedShouldSetHasVerifiedWithPasskeyToTrueAndCredentialStrengthToMedium() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result = userActionsManager.correctPasskeyReceived(permissionContext);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertTrue(capturedSession.getHasVerifiedWithPasskey());
            assertEquals(
                    CredentialTrustLevel.MEDIUM_LEVEL,
                    capturedSession.getAchievedCredentialStrength());
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class IncorrectPasskeyReceived {
        @Test
        void incorrectPasskeyReceivedShouldSetHasVerifiedWithPasskeyToFalse() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result = userActionsManager.incorrectPasskeyReceived(permissionContext);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertFalse(capturedSession.getHasVerifiedWithPasskey());
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class CorrectEmailOtpEnteredForPasswordReset {
        @Test
        void shouldSetResetPasswordEmailCodeVerifiedToEmail() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result =
                    userActionsManager.correctEmailOtpEnteredForPasswordReset(
                            permissionContext, EMAIL);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertEquals(EMAIL, capturedSession.getResetPasswordEmailCodeVerified());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.CORRECT_EMAIL_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", ENV),
                                    Map.entry(
                                            "JourneyType", JourneyType.PASSWORD_RESET.getValue())));
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class EmailUsedForIdentityVerification {
        @Test
        void shouldSetEmailUsedForIdentityVerification() {
            // Arrange
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result =
                    userActionsManager.successfulIdentityVerification(permissionContext, EMAIL);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertEquals(EMAIL, capturedSession.getRecordedEmailForIdentityVerification());
            assertTrue(result.isSuccess());
        }

        @Test
        void shouldClearEmailUsedForIdentityVerification() {
            // Arrange
            var sessionWithRecordedEmail =
                    new AuthSessionItem()
                            .withSessionId(SESSION_ID)
                            .withEmailAddress(EMAIL)
                            .withRecordedEmailForIdentityVerification(EMAIL);
            var contextWithRecordedEmail =
                    PermissionContext.builder()
                            .withEmailAddress(EMAIL)
                            .withAuthSessionItem(sessionWithRecordedEmail)
                            .build();
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result =
                    userActionsManager.unsuccessfulIdentityVerification(contextWithRecordedEmail);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertNull(capturedSession.getRecordedEmailForIdentityVerification());
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class IncorrectEmailOtpEnteredForPasswordReset {
        @Test
        void shouldSetResetPasswordEmailCodeVerifiedToNull() {
            // Arrange
            var verifiedSession =
                    new AuthSessionItem()
                            .withSessionId(SESSION_ID)
                            .withEmailAddress(EMAIL)
                            .withResetPasswordEmailCodeVerified(EMAIL);
            var contextWithVerifiedSession =
                    PermissionContext.builder()
                            .withEmailAddress(EMAIL)
                            .withAuthSessionItem(verifiedSession)
                            .build();
            ArgumentCaptor<AuthSessionItem> captor = ArgumentCaptor.forClass(AuthSessionItem.class);

            // Act
            var result =
                    userActionsManager.incorrectEmailOtpEnteredForPasswordReset(
                            contextWithVerifiedSession);

            // Assert
            verify(authSessionService).updateSession(captor.capture());
            AuthSessionItem capturedSession = captor.getValue();
            assertNull(capturedSession.getResetPasswordEmailCodeVerified());
            verify(cloudwatchMetricsService)
                    .incrementCounter(
                            CloudwatchMetrics.INCORRECT_EMAIL_CODE_ENTERED,
                            Map.ofEntries(
                                    Map.entry("Environment", ENV),
                                    Map.entry(
                                            "JourneyType", JourneyType.PASSWORD_RESET.getValue())));
            assertTrue(result.isSuccess());
        }
    }

    @Nested
    class NoOpMethods {

        @Test
        void allNoOpMethodsShouldReturnSuccessWithNull() {
            var journeyType = JourneyType.SIGN_IN;
            var context = permissionContext;

            assertTrue(
                    userActionsManager
                            .incorrectEmailAddressReceived(journeyType, context)
                            .isSuccess());
            assertTrue(
                    userActionsManager.sentEmailOtpNotification(journeyType, context).isSuccess());
            assertTrue(userActionsManager.incorrectEmailOtpReceived().isSuccess());
            assertTrue(userActionsManager.correctEmailOtpReceived().isSuccess());
            assertTrue(
                    userActionsManager.incorrectPasswordReceived(journeyType, context).isSuccess());
            assertTrue(userActionsManager.createdPassword(context).isSuccess());
            assertTrue(
                    userActionsManager.correctPasswordReceived(context, journeyType).isSuccess());
            assertTrue(userActionsManager.passwordReset(journeyType, context).isSuccess());
            assertTrue(userActionsManager.sentSmsOtpNotification(journeyType, context).isSuccess());
            assertTrue(
                    userActionsManager.incorrectSmsOtpReceived(journeyType, context).isSuccess());
            assertTrue(userActionsManager.correctSmsOtpReceived(context, journeyType).isSuccess());
            assertTrue(userActionsManager.incorrectAuthAppOtpReceived().isSuccess());
            assertTrue(
                    userActionsManager.correctAuthAppOtpReceived(context, journeyType).isSuccess());
        }
    }
}
