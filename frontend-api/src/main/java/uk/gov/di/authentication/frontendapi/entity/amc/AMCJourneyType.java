package uk.gov.di.authentication.frontendapi.entity.amc;

import uk.gov.di.authentication.shared.entity.AccountDataScope;
import uk.gov.di.authentication.shared.services.ConfigurationService;

import java.util.List;

public enum AMCJourneyType {
    SSAD,
    PASSKEY_CREATE;

    public List<AccessTokenConfig> getAccessTokenConfigs(ConfigurationService config) {
        return switch (this) {
            case SSAD -> List.of(
                    new AccessTokenConfig(
                            "account_data_api_access_token",
                            List.of(
                                    AccountDataScope.ACCOUNT_DELETE,
                                    AccountDataScope.VERIFY_PASSWORD),
                            config.getAuthToAccountDataApiAudience(),
                            config.getAuthToAccountDataSigningKey(),
                            30L));
            case PASSKEY_CREATE -> List.of(
                    new AccessTokenConfig(
                            "account_data_api_access_token",
                            List.of(
                                    AccountDataScope.PASSKEY_CREATE,
                                    AccountDataScope.PASSKEY_RETRIEVE),
                            config.getAuthToAccountDataApiAudience(),
                            config.getAuthToAccountDataSigningKey(),
                            5L));
        };
    }

    public TransportJWTConfig getTransportJwtConfig(
            ConfigurationService config, String rpClientId) {
        return switch (this) {
            case SSAD -> new TransportJWTConfig(
                    AMCScope.ACCOUNT_DELETE, config.getAMCSsadRedirectURI(), rpClientId);
            case PASSKEY_CREATE -> new TransportJWTConfig(
                    AMCScope.PASSKEY_CREATE, config.getAMCCreatePasskeyRedirectURI(), null);
        };
    }
}
