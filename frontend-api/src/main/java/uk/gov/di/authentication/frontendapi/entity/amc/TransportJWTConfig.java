package uk.gov.di.authentication.frontendapi.entity.amc;

public record TransportJWTConfig(AMCScope scope, String redirectUri, String rpClientId) {}
