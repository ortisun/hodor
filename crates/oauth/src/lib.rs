//! The OAuth context.
//!
//! Makes Hodor an OAuth 2.x authorization server and an OpenID Provider.
//! It holds the applications a tenant registers, the clients that ask for
//! tokens on their behalf, the resource servers those tokens are for, and
//! the authorization endpoint's requests, grants and codes, and the token
//! endpoint with the access tokens it issues, the OpenID Provider, logout
//! initiated by the relying party, and back-channel and front-channel
//! logout. It does not sign anyone in.
//!
//! The specification is `docs/architecture/contexts/oauth.md`; this crate
//! follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::authorization::{
        AuthorizationAnswer, AuthorizationCodePorts, AuthorizationCodeService, RedeemedCode,
        ResumedRequest,
    };
    pub use crate::application::authorization_details::AuthorizationDetailsTypeNames;
    pub use crate::application::backchannel::fan_out::BackChannelLogoutFanOut;
    pub use crate::application::backchannel::ports::{
        DueLogoutDeliveries, LogoutDeliveryStore, SessionClients, TenantIssuer,
    };
    pub use crate::application::backchannel::sender::{
        BackChannelLogoutSender, LogoutDeliverySettings, LogoutLease, LogoutOutcome,
        LogoutSenderPorts,
    };
    pub use crate::application::backchannel_authentication::{
        Approver, BackchannelAnswer, BackchannelAnswerPorts, BackchannelAnswers, BackchannelBounds,
        BackchannelNotice, BackchannelNotices, BackchannelPorts, BackchannelRequestStore,
        HintedPersons, PushAttempt, PushedTokens, Vouched, WaitingCount, WaitingRequest,
    };
    pub use crate::application::backchannel_notification::fan_out::{
        BACKCHANNEL_APPROVED, BACKCHANNEL_DENIED, BackchannelNotificationFanOut,
    };
    pub use crate::application::backchannel_notification::ports::{
        BackchannelNotificationStore, DueBackchannelNotifications,
    };
    pub use crate::application::backchannel_notification::sender::{
        BackchannelNotificationSender, NotificationLease, NotificationOutcome,
        NotificationSenderPorts,
    };
    pub use crate::application::claim_mapper::{
        ClaimMapperPorts, ClaimMapperService, ClaimMapping, MappedClaims, MappedToken,
    };
    pub use crate::application::client_certificate_authority::{
        ClientCertificateAuthorityPorts, ClientCertificateAuthorityService,
    };
    pub use crate::application::client_keys::{ClientKeySets, MAX_KEPT_KEY_SETS};
    pub use crate::application::consent::{
        AskedScope, ConsentPorts, ConsentQuestion, ConsentService, HISTORY_READ, ListedConsent,
        ReadHistoryEntry, SIGNED_OUT, SelfDescription, SignedInApplication,
    };
    pub use crate::application::device_authorization::{
        DeviceAnswerPorts, DeviceAnswers, DeviceAuthorizationAnswer, DeviceAuthorizationStore,
        DeviceDecision, WaitingDevice, device_page,
    };
    pub use crate::application::dpop::{DpopNonces, DpopProofPorts, DpopProofs, ProofRequest};
    pub use crate::application::frontchannel::{
        FrontChannelLogoutPorts, FrontChannelLogoutService, FrontChannelLogoutStore,
    };
    pub use crate::application::introspection::{
        AccessTokenRegister, IntrospectionAnswer, WorkloadTokens,
    };
    pub use crate::application::jwt_bearer::{
        AssertionIssuerPorts, AssertionIssuerService, AssertionIssuerStore, AssertionSubject,
        AssertionSubjects, FoundSubject, JwtBearerAssertionStore, JwtBearerPorts,
    };
    pub use crate::application::logout::{LogoutPorts, LogoutRefusal, LogoutService};
    pub use crate::application::pairwise::{PairwisePorts, PairwiseSubjects};
    pub use crate::application::ports::{
        AccessTokenRecordStore, ApplicationStore, AuthorizationCodeStore,
        AuthorizationDetailsTypeStore, AuthorizationRequestStore, CertificateCheck,
        ClaimMapperStore, ClientAssertionStore, ClientCertificateAuthorityStore,
        ClientRegistrationStore, ClientStore, ConsentStore, DpopNoncePolicy, DpopProofStore,
        GrantStore, InitialAccessTokenStore, PairwiseSecretStore, PersonClaimSources,
        PersonMemberships, PersonStanding, RefreshTokenStore, ResourceServerStore,
    };
    pub use crate::application::registration::{
        Admission, AllowedBy, ClientRegistrationPorts, ClientRegistrationService,
        RegistrationInForce, SoftwareStatementIssuerStore, SoftwareStatementPorts,
    };
    pub use crate::application::resource_access::{
        ResourceAccessPorts, ResourceAccessService, ResourceCaller,
    };
    pub use crate::application::service::{
        ApplicationPorts, ApplicationService, ChangeRegistration, ChangedRegistration,
        ClientWithApplication, CreateClient, CreateResourceServer, MOST_REGISTRATIONS_PER_ADDRESS,
        ManageRegistration, REGISTRATION_WINDOW, RegisterAuthorizationDetailsType, RegisterClient,
        RegisterSamlClient, RegisteredClient, RotateSecret, SamlAdmission, SamlSignOn,
        authorization_details_type_not_found, authorization_details_type_taken,
    };
    pub use crate::application::token::{
        BrowserAccessToken, EndpointAliases, IssuedTokens, Issuer, TokenPorts, TokenService,
    };
    pub use crate::application::userinfo::{
        DpopPresentation, UserInfoAnswer, UserInfoPorts, UserInfoService,
    };
    pub use crate::domain::application::{
        Application, ApplicationId, ApplicationSettings, ApplicationSnapshot, MAX_APPLICATIONS,
        SAML_PARTICIPANT_PURPOSE, SamlClient, SamlClientId, SamlRelease, Status,
    };
    pub use crate::domain::authorization::{
        AuthorizationCode, AuthorizationError, AuthorizationParameters, AuthorizationRefusal,
        AuthorizationRequest, BrowserSecret, CODE_LIFETIME, CodeHash, CodePresentation,
        CodeRefusal, CodeValue, Grant, GrantId, GrantStatus, MAX_RESOURCES, PENDING_LIFETIME,
        PendingAuthorization, PendingAuthorizationId, Proof, SessionDecision, SignedInPerson,
        check_request, s256_challenge, still_answerable,
    };
    pub use crate::domain::authorization_details::{
        AUTHORIZATION_DETAILS, AuthorizationDetails, AuthorizationDetailsType,
        AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
        AuthorizationDetailsTypeSnapshot, DISPLAY_LANGUAGES, DRAFT_2020_12, DetailMember,
        DetailsFailure, DetailsSchema, INVALID_AUTHORIZATION_DETAILS, LanguageDisplay,
        MAX_CLIENT_DETAILS_TYPES, MAX_DETAILS, MAX_DETAILS_BYTES, MAX_DETAILS_DEPTH,
        MAX_TYPES_PER_RESOURCE_SERVER, MAX_TYPES_PER_TENANT, SchemaFailure, ShownDetail,
        ShownWords, Summaries, SummaryPart, TypeDisplay, check_client_types, check_sample, covers,
        is_formatting, is_type_name, json_equal, members_of, read_details, read_details_claim,
        type_of,
    };
    pub use crate::domain::backchannel::{
        APPLICATION_SIGNED_OUT, BACKCHANNEL_LOGOUT_EVENT, LOGOUT_TOKEN_LIFETIME, LOGOUT_TOKEN_TYPE,
        LogoutDelivery, LogoutDeliveryId, LogoutDeliverySnapshot, LogoutDeliveryStatus,
        LogoutRetryPolicy, LogoutTokenSubject, MAX_BACKCHANNEL_LOGOUT_URI_LENGTH,
        MAX_LOGOUT_ERROR_LENGTH, SESSION_REVOKED, check_backchannel_logout_uri,
        logout_token_claims, logout_token_header,
    };
    pub use crate::domain::backchannel_authentication::{
        AnswerChannel, Approval, ApprovingSignIn, AuthRequestHash, AuthRequestId, BackchannelForm,
        BackchannelRequest, BackchannelRequestId, BackchannelRequestSnapshot, BackchannelStatus,
        CheckedSignedRequest, Hint, HintTokenRefusal, LONGEST_INTERVAL, LONGEST_REQUEST_LIFETIME,
        MAX_ACR_VALUES_LENGTH, MAX_BINDING_MESSAGE_LENGTH, MAX_LOGIN_HINT_LENGTH,
        MAX_SIGNED_REQUEST_BYTES, MAX_SIGNED_REQUEST_ID_LENGTH, MOST_WAITING_FOR_A_PERSON,
        MOST_WAITING_OF_A_CLIENT, NewBackchannelRequest, NotificationSecrets, PollAnswer,
        ReadBackchannelRequest, SIGNED_REQUEST_MARK_PREFIX, SLOW_DOWN_STEP, SignedRequestCheck,
        assurance_unmet, check_signed_request, demanded_assurance, hint_token_issuer,
        hint_token_subject, not_waiting as backchannel_request_not_waiting,
        read_backchannel_request, request_lifetime, too_many_waiting,
        unknown_request as unknown_backchannel_request, vouched_sign_in,
    };
    pub use crate::domain::backchannel_notification::{
        AUTH_REQ_ID_CLAIM, AUTH_REQ_ID_PURPOSE, BackchannelNotification, BackchannelNotificationId,
        BackchannelNotificationSnapshot, MAX_NOTIFICATION_ERROR_LENGTH,
        MAX_NOTIFICATION_TOKEN_LENGTH, NOTIFICATION_TOKEN_PURPOSE, NotificationStatus,
        PUSH_NOT_DELIVERED, PushedTokenFields, REFRESH_TOKEN_HASH_CLAIM,
        check_notification_endpoint, check_notification_token, is_tried_again, ping_body,
        push_body, push_error_body,
    };
    pub use crate::domain::binding::{
        Binding, CERTIFICATE_THUMBPRINT_MEMBER, CONFIRMATION_CLAIM, CertificateThumbprint,
        Presented, check_binding, check_confirmation,
    };
    pub use crate::domain::browser_access::{
        BrowserAccessTokens, LONGEST_BROWSER_ACCESS_TOKEN_LIFETIME, OPENID_CONNECT_SCOPES,
        browser_access_token_lifetime, browser_access_token_scopes,
    };
    pub use crate::domain::claim_mapper::{
        ClaimMapper, ClaimMapperId, ClaimMapperSettings, ClaimMapperSnapshot, ClaimSource,
        ClaimTarget, LONGEST_LOCALE, MAX_CLAIM_MAPPERS, MAX_CONSTANT_BYTES, MOST_MAPPED_BYTES,
        OrganizationAttribute, PersonAttribute, PersonAttributes, PersonFacts, RESERVED_CLAIMS,
        add_mapped_claims, check_together, is_reserved, mapped_claims,
    };
    pub use crate::domain::claims_parameter::{
        ClaimsRequest, GrantClaims, MAX_CLAIMS_BYTES, MAX_CLAIMS_NAMED, ReadClaims,
        add_asked_claims, read_claims,
    };
    pub use crate::domain::client::{
        ApplicationType, AuthenticationMethod, BackchannelDeliveryMode,
        BackchannelSigningAlgorithm, CIBA_GRANT, Client, ClientId, ClientSettings, ClientSnapshot,
        ClientType, DEVICE_CODE_GRANT, EncryptionChoice, ExchangeRule, GrantType, IdTokenAlgorithm,
        JWT_BEARER_GRANT, MAX_CLIENTS, MAX_EXCHANGE_RULES, MAX_REDIRECT_URIS, MAX_SCOPES,
        RequestObjectAlgorithm, SelfRegistration, TOKEN_EXCHANGE_GRANT, TokenPolicy,
    };
    pub use crate::domain::client_certificate::{
        Attribute, AuthorityCertificate, CertificateDetails, CertificateSubject,
        ClientCertificateAuthority, ClientCertificateAuthorityId, MAX_AUTHORITY_CERTIFICATE_BYTES,
        MAX_AUTHORITY_NAME_LENGTH, MAX_CLIENT_CERTIFICATE_AUTHORITIES, SubjectKind,
        authority_invalid, certificate_der, pem_of,
    };
    pub use crate::domain::client_metadata::{
        ClientMetadata, DEFAULT_REGISTERED_CLIENT_NAME, Management, read_change,
        read_client_metadata, registration_answer,
    };
    pub use crate::domain::consent::{
        Consent, ConsentAction, ConsentActor, ConsentAnswer, ConsentHistoryEntry, ConsentWait,
        DEFAULT_CONSENT_LIFETIME, LONGEST_CONSENT_LIFETIME, SHORTEST_CONSENT_LIFETIME,
        consented_scopes, must_ask,
    };
    pub use crate::domain::device_authorization::{
        DEVICE_AUTHORIZATION_LIFETIME, DEVICE_POLLING_INTERVAL, DeviceAuthorization,
        DeviceAuthorizationForm, DeviceAuthorizationId, DeviceAuthorizationSnapshot,
        DeviceAuthorizationStatus, DeviceCode, DeviceCodeHash, DevicePoll, MOST_USER_CODE_DRAWS,
        NewDeviceAuthorization, USER_CODE_ALPHABET, USER_CODE_LENGTH, UserCode, UserCodeHash,
        unknown_device_code, user_code_taken, user_code_unknown,
    };
    pub use crate::domain::dpop::{
        CheckedProof, DPOP_HEADER, KEY_THUMBPRINT_MEMBER, KeyThumbprint, MAX_NONCE_LENGTH,
        MAX_PROOF_BYTES, MAX_PROOF_ID_LENGTH, NONCE_HEADER, NONCE_WINDOW, PROOF_ALGORITHMS,
        PROOF_WINDOW, ProofExpectation, ProofRefusal, check_proof, nonce_window,
        proof_access_token_hash,
    };
    pub use crate::domain::event::{DescribedAssertionIssuer, OauthEvent};
    pub use crate::domain::exchange::{
        MAX_ACTORS, act_claim, actors, chain_length, exchanged_scopes,
    };
    pub use crate::domain::forwarded::{
        CertificateNames, ForwardedIdentity, LinkerdIdentity, MAX_FORWARDED_CERTIFICATE_BYTES,
        MAX_FORWARDED_CHAIN, MAX_LINKERD_IDENTITY_LENGTH, WorkloadIdentity,
        advertise_certificate_bound_tokens, advertise_forwarded_methods,
        advertise_mtls_endpoint_aliases, names_match, presented_thumbprint,
    };
    pub use crate::domain::frontchannel::{
        FRAMES_LIFETIME, FRAMES_WAIT, FrontChannelLogout, FrontChannelLogoutId, HandleHash,
        MAX_FRONTCHANNEL_LOGOUT_URI_LENGTH, SignedOutHandle, check_frontchannel_logout_uri,
        frame_address, frame_sources,
    };
    pub use crate::domain::initial_access_token::{
        DEFAULT_INITIAL_ACCESS_TOKEN_LIFETIME, INITIAL_ACCESS_TOKEN_PREFIX, InitialAccessToken,
        InitialAccessTokenHash, InitialAccessTokenId, InitialAccessTokenSnapshot,
        InitialAccessTokenStatus, InitialAccessTokenValue, LONGEST_INITIAL_ACCESS_TOKEN_LIFETIME,
        MAX_ACTIVE_INITIAL_ACCESS_TOKENS, MOST_REGISTRATIONS_PER_TOKEN, NewInitialAccessToken,
        SHORTEST_INITIAL_ACCESS_TOKEN_LIFETIME, looks_like_initial_access_token,
    };
    pub use crate::domain::introspection::{
        AccessTokenRecord, ActiveRefreshToken, REVOKED_BY_CLIENT, SIGNED_INTROSPECTION_MEDIA_TYPE,
        SIGNED_INTROSPECTION_TYPE, TokenQuery, TokenTypeHint, active_access_token,
        active_refresh_token, asks_for_signed_answer, inactive, signed_introspection_claims,
    };
    pub use crate::domain::jwt_bearer::{
        AssertionAlgorithm, AssertionIssuer, AssertionIssuerId, AssertionIssuerSettings,
        AssertionIssuerSnapshot, AssertionRefusal, BearerAudience, BindingForm,
        CheckedBearerAssertion, CheckedIssuerSettings, DEFAULT_ASSERTION_LIFETIME,
        LONGEST_ASSERTION_LIFETIME, LinkedProviderId, MAX_ASSERTION_ISSUERS,
        MAX_ASSERTION_TEXT_LENGTH, MAX_ISSUER_CLIENTS, MAX_ISSUER_SCOPES,
        MAX_JWT_BEARER_ASSERTION_BYTES, MAX_SUBJECT_BINDINGS, ReadBearerAssertion,
        SHORTEST_ASSERTION_LIFETIME, SubjectBinding, SubjectRule, SubjectRuleForm,
        assertion_issuer_not_found, assertion_issuer_taken, check_bearer_assertion,
        issuer_client_invalid, issuer_subject_invalid, read_bearer_assertion,
        too_many_assertion_issuers,
    };
    pub use crate::domain::key::{ClientKey, MAX_KEYS};
    pub use crate::domain::key_set::{
        KEY_SET_ACCEPT, KEY_SET_KEPT_FOR, KEY_SET_REFETCH_AFTER, KEY_SET_TIME_LIMIT,
        MAX_JWKS_URI_LENGTH, MAX_KEY_SET_BYTES, MAX_PUBLISHED_KEYS, check_jwks_uri,
    };
    pub use crate::domain::lists::{
        APPLICATIONS, AUTHENTICATION_METHODS, CLIENT_TYPES, CLIENTS, STATUSES, application_matches,
        application_named, application_value, client_matches, client_named, client_value,
    };
    pub use crate::domain::logout::{
        CurrentSession, IdTokenHint, KnownSession, LogoutDecision, LogoutParameters, LogoutRequest,
        MAX_LOGOUT_LOCALES_LENGTH, MAX_LOGOUT_STATE_LENGTH, ReturnAddress, check_id_token_hint,
        refusal as logout_refusal,
    };
    pub use crate::domain::openid::{
        BearerRefusal, CheckedAccessToken, IMPLICIT_GRANT, IdTokenHashes, IdTokenNames,
        OPENID_SCOPE, PERSON_CLAIMS, PersonClaims, PublishedKey, ReadAccessToken, SignInFacts,
        UI_LOCALES, access_token_hash, asks_for_openid, authentication_methods, check_access_token,
        check_presented_access_token, claims_of_scopes, discovery_document, id_token_claims,
        id_token_claims_for, is_multi_factor, left_half_hash, person_claim, read_access_token,
        scope_of_claim, userinfo_claims, userinfo_claims_with,
    };
    pub use crate::domain::openid::{
        prompt_values_supported, with_authorization_details_types, with_backchannel_authentication,
        with_check_session_iframe, with_registration, with_registration_endpoint,
    };
    pub use crate::domain::origin::{
        MAX_ALLOWED_ORIGIN_LENGTH, MAX_ALLOWED_ORIGINS, read_allowed_origin,
    };
    pub use crate::domain::pairwise::{
        HmacSha256, MAX_SECTOR_DOCUMENT_BYTES, MAX_SECTOR_IDENTIFIER_URI_LENGTH,
        PAIRWISE_SECRET_BYTES, PAIRWISE_SECRET_PURPOSE, PairwiseSecret, SECTOR_DOCUMENT_TIME_LIMIT,
        SubjectType, check_sector_document, check_sector_identifier_uri, host_of, sector_of,
    };
    pub use crate::domain::profile::{
        LONGEST_PROFILE_PUSHED_LIFETIME, LONGEST_REQUEST_OBJECT_SPAN, RequestShape,
        SecurityProfile, profile_unkept,
    };
    pub use crate::domain::pushed::{
        DEFAULT_PUSHED_LIFETIME, LONGEST_PUSHED_LIFETIME, MAX_PUSHED_PER_CLIENT, PushedAnswer,
        PushedAuthorization, PushedRequest, PushedRequestPolicy, REFERENCE_PREFIX, Reference,
        ReferenceHash, RequestReference, SHORTEST_PUSHED_LIFETIME, TakenReference,
        check_pushed_request, check_reference, client_pushed_lifetime, pushed_lifetime,
    };
    pub use crate::domain::refresh::{
        DEFAULT_RETRY_WINDOW, FAMILY_SECRET_PURPOSE, FamilySecret, FamilyStatus,
        LONGEST_RETRY_WINDOW, OFFLINE_ACCESS, RefreshAsk, RefreshDecision, RefreshFamily,
        RefreshFamilyId, RefreshRefusal, RefreshTokenHash, RefreshTokenRecord, RefreshTokenValue,
    };
    pub use crate::domain::registration::{
        ClientRegistration, ClientRegistrationSnapshot, DEFAULT_MOST_REGISTERED_CLIENTS,
        MAX_POLICY_HOSTS, MAX_POLICY_SCOPES, MOST_REGISTERED_CLIENTS, REGISTERABLE_METHODS,
        RegistrationPolicy, RegistrationRequest, RegistrationSettings, RegistrationWay,
        check_redirect_hosts, check_registration, is_policy_host, ways_from_stored,
    };
    pub use crate::domain::registration_token::{
        REGISTRATION_ACCESS_TOKEN_PREFIX, RegistrationAccessTokenHash,
        RegistrationAccessTokenValue, looks_like_registration_access_token,
    };
    pub use crate::domain::request_object::{
        MAX_REQUEST_OBJECT_BYTES, ObjectEncryption, RequestObjectCheck, RequestObjectRefusal,
        check_request_object,
    };
    pub use crate::domain::request_uri::{
        AddressToFetch, FetchRefusal, MAX_REQUEST_URI_LENGTH, MAX_REQUEST_URIS,
        REQUEST_OBJECT_ACCEPT, REQUEST_OBJECT_TIME_LIMIT, address_to_fetch, check_request_uri,
        fetched_object, is_registered, refused_fetch, with_fetched_object,
    };
    pub use crate::domain::resource_server::{
        Audience, OPENID_SCOPES, ResourceServer, ResourceServerId, ResourceServerSettings,
        ResourceServerSnapshot, ScopeDefinition,
    };
    pub use crate::domain::response::{
        ReadResponseType, ResponseMode, ResponseType, error_mode, response_types_kept,
    };
    pub use crate::domain::secret::{
        ClientSecret, ClientSecretHash, ClientSecretId, ClientSecretValue,
    };
    pub use crate::domain::session_management::{
        BROWSER_STATE_BYTES, BrowserState, BrowserStateAnswer, BrowserStateCookie,
        SESSION_STATE_SALT_BYTES, browser_state_for, is_client_origin, origin_of, session_state,
        session_state_with,
    };
    pub use crate::domain::signed_response::{
        SIGNED_ANSWER_LIFETIME, SIGNED_ANSWER_PARAMETER, signed_answer_algorithm,
    };
    pub use crate::domain::software_statement::{
        IssuerKeys, MAX_ISSUER_LENGTH, MAX_SOFTWARE_STATEMENT_BYTES,
        MAX_SOFTWARE_STATEMENT_ISSUERS, NewSoftwareStatementIssuer, SoftwareStatementIssuer,
        SoftwareStatementIssuerId, SoftwareStatementIssuerSnapshot, check_software_statement,
        statement_issuer, with_statement,
    };
    pub use crate::domain::spiffe::{
        CheckedSvid, MAX_SPIFFE_ID_LENGTH, SPIFFE_ASSERTION_TYPE,
        SPIFFE_CLIENT_AUTHENTICATION_DRAFT, SVID_LONGEST_AHEAD, SVID_MARK_PREFIX, SpiffeId,
        check_svid,
    };
    pub use crate::domain::text::{MAX_SCOPE_LENGTH, is_scope};
    pub use crate::domain::token::{
        ACCESS_TOKEN_TYPE, ASSERTION_LONGEST_AHEAD, ASSERTION_TYPE, AccessTokenClaims,
        AssertionAudience, BasicCredentials, CLOCK_ALLOWANCE, CheckedAssertion, GrantRequest,
        MAX_ASSERTION_BYTES, MAX_ASSERTION_ID_LENGTH, PresentedClient, SUPPORTED_GRANT_TYPES,
        TokenError, TokenRequest, TokenSubject, access_token_claims, assertion_issuer,
        check_assertion, claims_for,
    };
}
