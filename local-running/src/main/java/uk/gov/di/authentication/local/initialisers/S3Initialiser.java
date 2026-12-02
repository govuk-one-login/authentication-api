package uk.gov.di.authentication.local.initialisers;

import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;

public class S3Initialiser {

    private final S3Client s3Client;

    public S3Initialiser() {
        this.s3Client =
                S3Client.builder()
                        .endpointOverride(InitialiserConfig.LOCALSTACK_ENDPOINT)
                        .region(InitialiserConfig.REGION)
                        .credentialsProvider(DefaultCredentialsProvider.builder().build())
                        .forcePathStyle(true)
                        .build();
    }

    public void createBucket(String bucketName) {
        s3Client.createBucket(CreateBucketRequest.builder().bucket(bucketName).build());
    }
}
