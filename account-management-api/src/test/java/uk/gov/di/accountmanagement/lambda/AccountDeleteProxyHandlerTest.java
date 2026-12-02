package uk.gov.di.accountmanagement.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.nimbusds.oauth2.sdk.id.Subject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import uk.gov.di.accountmanagement.entity.NotificationType;
import uk.gov.di.accountmanagement.entity.NotifyRequest;
import uk.gov.di.accountmanagement.services.AwsSqsClient;
import uk.gov.di.authentication.auditevents.entity.AuthDeleteAccount;
import uk.gov.di.authentication.auditevents.entity.StructuredAuditEvent;
import uk.gov.di.authentication.auditevents.services.StructuredAuditService;
import uk.gov.di.authentication.shared.entity.ErrorResponse;
import uk.gov.di.authentication.shared.entity.UserProfile;
import uk.gov.di.authentication.shared.exceptions.UnsuccessfulAccountDataApiResponseException;
import uk.gov.di.authentication.shared.helpers.SaltHelper;
import uk.gov.di.authentication.shared.serialization.Json;
import uk.gov.di.authentication.shared.services.AccountDataApiService;
import uk.gov.di.authentication.shared.services.CloudwatchMetricsService;
import uk.gov.di.authentication.shared.services.ConfigurationService;
import uk.gov.di.authentication.shared.services.DynamoService;
import uk.gov.di.authentication.shared.services.SerializationService;

import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static uk.gov.di.accountmanagement.helpers.CommonTestVariables.IP_ADDRESS;
import static uk.gov.di.accountmanagement.helpers.CommonTestVariables.VALID_HEADERS;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetrics.SELF_SERVE_ACCOUNT_DELETION_FAILED;
import static uk.gov.di.authentication.shared.domain.CloudwatchMetrics.SELF_SERVE_ACCOUNT_DELETION_SUCCESSFUL;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.EMAIL;
import static uk.gov.di.authentication.sharedtest.helper.CommonTestVariables.PUBLIC_SUBJECT_ID;
import static uk.gov.di.authentication.sharedtest.helper.RequestEventHelper.contextWithSourceIp;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.authentication.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

class AccountDeleteProxyHandlerTest {
    private final Context context = mock(Context.class);
    private final AccountDataApiService accountDataApiService = mock(AccountDataApiService.class);
    private final StructuredAuditService structuredAuditService =
            mock(StructuredAuditService.class);
    private final DynamoService dynamoService = mock(DynamoService.class);
    private final ConfigurationService configurationService = mock(ConfigurationService.class);
    private final AwsSqsClient sqsClient = mock(AwsSqsClient.class);
    private final CloudwatchMetricsService cloudwatchMetricsService =
            mock(CloudwatchMetricsService.class);

    private static final String ENV = "test";
    private static final byte[] TEST_SALT = SaltHelper.generateNewSalt();
    private static final String TEST_SUBJECT = new Subject().getValue();
    private static final String TEST_LEGACY_SUBJECT = new Subject().getValue();

    private static final UserProfile userProfile =
            new UserProfile()
                    .withEmail(EMAIL)
                    .withPublicSubjectID(PUBLIC_SUBJECT_ID)
                    .withSubjectID(TEST_SUBJECT)
                    .withLegacySubjectID(TEST_LEGACY_SUBJECT);

    private AccountDeleteProxyHandler handler;

    private static final String ADAPI_TOKEN_HEADER = "X-ADAPI-AccessToken";
    private static final String TOKEN = "token";

    @BeforeEach
    void setUp() {
        when(configurationService.getInternalSectorUri()).thenReturn("https://test.account.gov.uk");
        when(configurationService.getEnvironment()).thenReturn(ENV);
        when(dynamoService.getOptionalUserProfileFromPublicSubject(PUBLIC_SUBJECT_ID))
                .thenReturn(Optional.of(userProfile));
        when(dynamoService.getOrGenerateSalt(userProfile)).thenReturn(TEST_SALT);
        handler =
                new AccountDeleteProxyHandler(
                        configurationService,
                        accountDataApiService,
                        structuredAuditService,
                        dynamoService,
                        sqsClient,
                        cloudwatchMetricsService);
    }

    @Nested
    class ProxiedRequest {
        private static Stream<Arguments> accountDataApiResponses() {
            return Stream.of(
                    Arguments.of(204, ""),
                    Arguments.of(403, "{\"code\":4010,\"message\":\"Unauthorized request\"}"),
                    Arguments.of(404, "{\"code\":1056,\"message\":\"User not found or no match\"}"),
                    Arguments.of(500, "{\"code\":5000,\"message\":\"Internal server error\"}"));
        }

        @ParameterizedTest
        @MethodSource("accountDataApiResponses")
        void shouldReturnResponseFromService(int statusCode, String body)
                throws UnsuccessfulAccountDataApiResponseException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, statusCode, body);

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(statusCode));
            assertThat(result, hasBody(body));
            verify(accountDataApiService).deleteAccount(PUBLIC_SUBJECT_ID, TOKEN);
        }

        @ParameterizedTest
        @MethodSource("accountDataApiResponses")
        void shouldSendAccountDeletedEmailWhenResponseIs204(int statusCode, String body)
                throws UnsuccessfulAccountDataApiResponseException, Json.JsonException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, statusCode, body);

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(statusCode));
            if (statusCode == 204) {
                var sqsMessageCaptor = ArgumentCaptor.forClass(String.class);
                verify(sqsClient).send(sqsMessageCaptor.capture());

                var sentNotifyRequest =
                        SerializationService.getInstance()
                                .readValue(sqsMessageCaptor.getValue(), NotifyRequest.class);
                assertThat(sentNotifyRequest.getDestination(), equalTo(EMAIL));
                assertThat(
                        sentNotifyRequest.getNotificationType(),
                        equalTo(NotificationType.ACCOUNT_DELETED_SELF_SERVICE));
            } else {
                verify(sqsClient, never()).send(anyString());
            }
        }

        @ParameterizedTest
        @MethodSource("accountDataApiResponses")
        void shouldIncrementSuccessMetricOnlyWhenResponseIs204(int statusCode, String body)
                throws UnsuccessfulAccountDataApiResponseException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, statusCode, body);

            handler.handleRequest(accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            if (statusCode == 204) {
                verify(cloudwatchMetricsService)
                        .incrementCounter(
                                SELF_SERVE_ACCOUNT_DELETION_SUCCESSFUL, Map.of("Environment", ENV));
                verify(cloudwatchMetricsService, never())
                        .incrementCounter(eq(SELF_SERVE_ACCOUNT_DELETION_FAILED), anyMap());
            } else {
                verifyFailureMetricIncremented("DataApiUnsuccessfulResponse");
            }
        }

        @Test
        void shouldStillReturn204AndEmitAuditEventWhenSendingEmailNotificationFails()
                throws UnsuccessfulAccountDataApiResponseException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, 204, "");
            doThrow(new RuntimeException("SQS failure")).when(sqsClient).send(anyString());

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(204));
            verify(accountDataApiService).deleteAccount(PUBLIC_SUBJECT_ID, TOKEN);
            verify(sqsClient).send(anyString());
            verify(structuredAuditService).submitAuditEvent(any(StructuredAuditEvent.class));
        }

        @ParameterizedTest
        @MethodSource("accountDataApiResponses")
        void shouldEmitAccountDeleteAuditEventWhenResponseIs204(int statusCode, String body)
                throws UnsuccessfulAccountDataApiResponseException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, statusCode, body);

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(statusCode));
            if (statusCode == 204) {
                var auditEventCaptor = ArgumentCaptor.forClass(AuthDeleteAccount.class);
                verify(structuredAuditService).submitAuditEvent(auditEventCaptor.capture());

                var auditEvent = auditEventCaptor.getValue();
                assertThat(auditEvent.eventName(), equalTo("AUTH_DELETE_ACCOUNT"));
                assertThat(auditEvent.user().email(), equalTo(EMAIL));
                assertThat(auditEvent.user().publicSubjectId(), equalTo(PUBLIC_SUBJECT_ID));
                assertThat(auditEvent.user().legacySubjectId(), equalTo(TEST_LEGACY_SUBJECT));
            } else {
                verify(structuredAuditService, never())
                        .submitAuditEvent(any(StructuredAuditEvent.class));
            }
        }

        @Test
        void shouldStillReturn204ButNotEmitAuditEventWhenAuditContextCannotBeBuilt()
                throws UnsuccessfulAccountDataApiResponseException {
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, TOKEN, 204, "");
            // An invalid internal sector URI causes audit context construction to fail
            when(configurationService.getInternalSectorUri()).thenReturn("not-a-valid-uri");

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(204));
            verify(accountDataApiService).deleteAccount(PUBLIC_SUBJECT_ID, TOKEN);
            verify(structuredAuditService, never())
                    .submitAuditEvent(any(StructuredAuditEvent.class));
        }

        @Test
        void shouldForwardRequestWithoutToken() throws UnsuccessfulAccountDataApiResponseException {
            var accountDataApiStatus = 401;
            mockAccountDataApiResponse(PUBLIC_SUBJECT_ID, "", accountDataApiStatus, "");

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, null), context);

            assertThat(result, hasStatus(accountDataApiStatus));
            verify(accountDataApiService).deleteAccount(PUBLIC_SUBJECT_ID, "");
        }
    }

    @Nested
    class FailedRequest {
        @Test
        void shouldReturn404WhenNoUserProfileFound()
                throws UnsuccessfulAccountDataApiResponseException {
            when(dynamoService.getOptionalUserProfileFromPublicSubject(PUBLIC_SUBJECT_ID))
                    .thenReturn(Optional.empty());

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(404));
            verify(accountDataApiService, never()).deleteAccount(PUBLIC_SUBJECT_ID, TOKEN);
            verify(structuredAuditService, never())
                    .submitAuditEvent(any(StructuredAuditEvent.class));
            verify(sqsClient, never()).send(anyString());
            verifyNoInteractions(cloudwatchMetricsService);
        }

        @Test
        void shouldReturn500IfServiceThrowsException()
                throws UnsuccessfulAccountDataApiResponseException {
            when(accountDataApiService.deleteAccount(PUBLIC_SUBJECT_ID, TOKEN))
                    .thenThrow(new UnsuccessfulAccountDataApiResponseException("service error", 0));

            var result =
                    handler.handleRequest(
                            accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN), context);

            assertThat(result, hasStatus(500));
            assertThat(result, hasJsonBody(ErrorResponse.INTERNAL_SERVER_ERROR));
            verify(accountDataApiService).deleteAccount(PUBLIC_SUBJECT_ID, TOKEN);
            verifyFailureMetricIncremented("DataApiDeleteError");
        }

        @ParameterizedTest
        @ValueSource(
                strings = {
                    "not-json",
                    "{\"reason\":\"USER_INITIATED\"}",
                    "{\"clientId\":\"amc\"}",
                    "{}"
                })
        void shouldReturn400WhenRequestBodyIsInvalidOrMissingRequiredFields(String body)
                throws UnsuccessfulAccountDataApiResponseException {
            var request = accountDeleteProxyRequest(PUBLIC_SUBJECT_ID, TOKEN).withBody(body);

            var result = handler.handleRequest(request, context);

            assertThat(result, hasStatus(400));
            assertThat(result, hasJsonBody(ErrorResponse.REQUEST_MISSING_PARAMS));
            verify(accountDataApiService, never()).deleteAccount(any(), any());
            verify(structuredAuditService, never())
                    .submitAuditEvent(any(StructuredAuditEvent.class));
            verifyNoInteractions(cloudwatchMetricsService);
        }
    }

    private void verifyFailureMetricIncremented(String failureReason) {
        var expectedDimensions =
                Map.ofEntries(
                        Map.entry("Environment", ENV), Map.entry("FailureReason", failureReason));
        verify(cloudwatchMetricsService)
                .incrementCounter(SELF_SERVE_ACCOUNT_DELETION_FAILED, expectedDimensions);
        verify(cloudwatchMetricsService, never())
                .incrementCounter(eq(SELF_SERVE_ACCOUNT_DELETION_SUCCESSFUL), anyMap());
    }

    private void mockAccountDataApiResponse(
            String publicSubjectId, String token, int statusCode, String body)
            throws UnsuccessfulAccountDataApiResponseException {
        var mockHttpResponse = mock(HttpResponse.class);
        when(mockHttpResponse.statusCode()).thenReturn(statusCode);
        when(mockHttpResponse.body()).thenReturn(body);
        when(accountDataApiService.deleteAccount(publicSubjectId, token))
                .thenReturn(mockHttpResponse);
    }

    private APIGatewayProxyRequestEvent accountDeleteProxyRequest(
            String publicSubjectId, String token) {
        var headers = new HashMap<>(VALID_HEADERS);
        if (token != null) {
            headers.put(ADAPI_TOKEN_HEADER, token);
        }

        var pathParameters = new HashMap<String, String>();
        if (publicSubjectId != null) {
            pathParameters.put("publicSubjectId", publicSubjectId);
        }

        var requestContext = contextWithSourceIp(IP_ADDRESS);
        requestContext.setAuthorizer(Map.of("ClientId", "test-client-id"));

        return new APIGatewayProxyRequestEvent()
                .withPathParameters(pathParameters)
                .withHeaders(headers)
                .withBody("{\"clientId\":\"amc\",\"reason\":\"USER_INITIATED\"}")
                .withRequestContext(requestContext);
    }
}
