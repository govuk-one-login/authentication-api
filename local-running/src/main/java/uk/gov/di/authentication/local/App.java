package uk.gov.di.authentication.local;

import software.amazon.awssdk.services.kms.model.KeyUsageType;
import uk.gov.di.authentication.frontendapi.lambda.ADJWKSHandler;
import uk.gov.di.authentication.frontendapi.lambda.AMCJWKSHandler;
import uk.gov.di.authentication.local.initialisers.KmsInitialiser;
import uk.gov.di.authentication.local.initialisers.ParameterInitialiser;
import uk.gov.di.authentication.local.initialisers.S3Initialiser;
import uk.gov.di.authentication.local.initialisers.SecretsInitialiser;
import uk.gov.di.authentication.local.initialisers.SqsInitialiser;

import static java.lang.String.valueOf;

public class App {
    public static void main(String[] args) {
        initialiseDownstreamComponents();
        new LocalAuthApi();
    }

    // Initialise downstream components in Localstack and DynamoDB
    //
    // It might be nice to commonise this with the integration test setup,
    // (see BaseAwsResourceExtension, ParameterStoreExtension etc.)
    // or replace entirely with local stubs/config
    private static void initialiseDownstreamComponents() {
        // Set up localstack SSM parameters
        //
        // Once Redis is gone we could remove SSM entirely and use environment variables
        var parameterInitialiser = new ParameterInitialiser();
        parameterInitialiser.setParam("local-session-redis-master-host", "host.docker.internal");
        parameterInitialiser.setParam("local-session-redis-port", valueOf(6379));
        parameterInitialiser.setParam("local-session-redis-tls", valueOf(false));
        parameterInitialiser.setParam("local-password-pepper", "pepper");
        parameterInitialiser.setParam(
                "local-notify-callback-bearer-token", "notify-test-@bearer-token");

        // Set up localstack secrets
        //
        // We could also consider overriding test user behaviour for local specifically
        var secretsInitialiser = new SecretsInitialiser();
        secretsInitialiser.setSecret("/local/test-client-email-allow-list", "^.*$");

        // Set up localstack KMS keys
        //
        // These signing operations could use a local key instead
        // - The token signing key is purely internal
        // - MFA Reset needs a mock IPV Core to support those journeys
        var kmsInitialiser = new KmsInitialiser();
        kmsInitialiser.createKey("alias/local-token-signing-key", KeyUsageType.SIGN_VERIFY);
        kmsInitialiser.createKey(
                "alias/local-mfa-reset-storage-token-signing-key", KeyUsageType.SIGN_VERIFY);
        kmsInitialiser.createKey("alias/local-mfa-reset-jar-signing-key", KeyUsageType.SIGN_VERIFY);
        kmsInitialiser.createKey(
                "alias/local-auth-to-account-data-signing-key", KeyUsageType.SIGN_VERIFY);
        kmsInitialiser.createKey("alias/local-auth-to-amc-signing-key", KeyUsageType.SIGN_VERIFY);
        kmsInitialiser.createKey(
                "alias/local-auth-to-account-management-signing-key", KeyUsageType.SIGN_VERIFY);

        // Set up localstack SQS queues
        //
        // Without consumers for these queues these are effectively just DLQs
        // and could be replaced with a stub implementation
        var sqsInitialiser = new SqsInitialiser();
        sqsInitialiser.createQueue("local-email-queue");
        sqsInitialiser.createQueue("local-experian-phone-checker-queue");
        sqsInitialiser.createQueue("local-pending-email-check-queue");
        sqsInitialiser.createQueue("local-txma-audit-queue");

        // Set up localstack S3 buckets
        var s3Initialiser = new S3Initialiser();
        s3Initialiser.createBucket("local-ad-jwks");
        s3Initialiser.createBucket("local-amc-jwks");

        // Create the JWKS endpoints in the S3 buckets
        //
        // These handlers are not attached to endpoints so must be
        // invoked manually during initialisation
        new ADJWKSHandler().handleRequest(null, null);
        new AMCJWKSHandler().handleRequest(null, null);
    }
}
