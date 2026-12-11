# EasyWeChat 6.20.0 public-method inventory

For setup examples, see the [integration guide](integration.md). For storage,
callbacks, and retry differences, see the [migration notes](upstream.md).

Baseline: [EasyWeChat 6.20.0, `314b4f5`](https://github.com/w7corp/easywechat/tree/314b4f5b4b32f95b0ebd8beef4fa82cd20658910).
The tables identify the Rust call, the applicable offline evidence, and any
differences. An adapter or a generic HTTP call does not imply identical PHP
object semantics. Where behavior belongs to the host or has no SDK equivalent,
the row identifies that boundary instead of claiming test parity. Tests listed
here do not establish live compatibility with WeChat.

The inventory covers 299 public method declarations across the six product
directories (MiniApp 16, Official Account 40, Work 52, Open Platform 57,
OpenWork 84, Pay 50), and 195 in the Kernel implementations and traits,
including the anonymous mock wrapper and the abstract `createClient` hook.
Equivalent methods on interfaces and
inherited methods refer back to their implementation rows.

## MiniApp

[Application, Utils and Decryptor](https://github.com/w7corp/easywechat/tree/6.20.0/src/MiniApp)
declare 16 public methods. `Account`, `AccessToken`, and `Server` inherit the
Official Account methods mapped below; `Config` inherits `Kernel\Config`.
`Application` also uses the [shared traits](#shared-kernel-traits). The
`Contracts` interfaces repeat the concrete methods listed in these tables.

Evidence in [`mini_app/tests.rs`](../src/mini_app/tests.rs):

- **M1:** `miniapp_stable_mode_and_legacy_mode_have_distinct_caches`
- **M2:** `code_to_session_is_unauthenticated_direct_exchange_with_redacted_session`
- **M3:** `phone_codes_use_authorizer_token_and_preserve_full_response`
- **M4:** `decrypts_the_published_wechat_session_vector`, `low_level_decrypt_accepts_nonempty_arrays_but_app_decrypt_requires_a_watermark`, `rejects_bad_base64_key_iv_ciphertext_padding_json_and_watermark`
- **M5:** `business_client_checks_top_level_errors_in_buffered_and_streaming_responses`, `top_level_error_rule_is_scoped_to_the_miniapp_business_client`, `miniapp_error_envelope_only_refreshes_credentials_for_explicit_token_rejection`
- **M6:** `miniapp_dispatches_signed_json_events_over_http`, `miniapp_callback_override_accepts_the_component_receiver_over_http`
- **M7:** `session_and_phone_errors_are_strict_and_do_not_leak_upstream_data`

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Application::getAccount` | `MiniApp::config` / `app_id`; credentials are part of typed configuration. | M2 |
| `Application::setAccount` | `MiniApp::from_config` or `from_authorizer` creates a new account binding. | M1, M3 |
| `Application::getEncryptor` | `Config::with_callback` creates validated `CallbackConfig` internally, or construct `CallbackConfig::new` directly. | M6 |
| `Application::setEncryptor` | `MiniApp::with_callback_config` supplies validated credentials and the receiver ID. | M6 (signed XML over HTTP with a component receiver distinct from the MiniApp ID; encryption-required mode rejects plaintext) |
| `Application::getServer` | `MiniApp::server` (XML) / `server_with_format` (explicit XML or JSON). | M6 (XML callback and signed JSON event dispatch through `serve_http`, each returning `200 success`) |
| `Application::setServer` | Mount a caller-owned HTTP handler and pass its requests to the chosen callback server. No application-level service slot. | M6 (`miniapp_callback_override_accepts_the_component_receiver_over_http` serves the route with the caller's callback configuration) |
| `Application::getAccessToken` | `MiniApp::token_provider` / `access_token`; legacy unless configured otherwise. | M1 |
| `Application::setAccessToken` | `MiniApp::with_token_provider`; it does not replace direct login credentials. | M2, M3 |
| `Application::getUtils` | Call `MiniApp` methods directly. | M2–M4 |
| `Application::createClient` | `MiniApp::client` supplies the token-aware API client. Nonzero `errcode` takes precedence; a non-null `error` alone fails. Use `execute_unchecked` to read the final error response. `Config::with_api_base` selects a trusted HTTPS API base. | M5; [`configured_api_base_scopes_account_credentials_login_and_business_requests`](../src/official_account/protocol_tests.rs) (exact MiniApp login, token and phone lookup targets) |
| `Application::getRetryStrategy` | `Config::with_retry` and `ApiClient::retry_using`; no strategy getter. Token replay uses exact `40014`/`42001` values and requires a different token. See [retry behavior](upstream.md#retry-behavior). | M5 and `global_retry_applies_to_business_calls_but_not_credential_or_login_exchanges` in [shared protocol tests](../src/official_account/protocol_tests.rs) |
| `Utils::__construct` | Utility methods belong to `MiniApp`. | M2–M4 |
| `Utils::codeToSession` | `MiniApp::code_to_session`; same GET and query, with a typed `Session` and `raw()` for extra fields. Rust also validates the session key and supports the delegated endpoint. | M2, M7; [delegated login tests](../src/open_platform/tests.rs) |
| `Utils::decryptSession` | `MiniApp::decrypt_session` requires a matching `watermark.appid`. Use `Decryptor::decrypt` for upstream's low-level behavior. | M4 |
| `Utils::getPhoneNumber` | `MiniApp::get_phone_number`; same authenticated POST and full response. Rust requires a nonempty `phone_info` object. | M3, M7 |
| `Decryptor::decrypt` | `Decryptor::decrypt` accepts nonempty JSON objects and arrays; Rust requires valid AES-128 key/IV sizes, base64 and PKCS#7. | M4 |

## Official Account

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/OfficialAccount).
`Config` inherits `Kernel\Config`; `Message` inherits `Kernel\Message`.
`Application` and `Server` also use the [shared traits](#shared-kernel-traits).
The application's Socialite OAuth provider is a dependency; see the OAuth
tests for the separate direct and component protocols.

Evidence in [`official_account/protocol_tests.rs`](../src/official_account/protocol_tests.rs):

- **O1:** `configuration_validates_credentials_without_debug_disclosure`
- **O2:** `standalone_stable_token_provider_caches_and_refreshes_without_forcing_rotation`, `stable_tokens_cache_and_explicit_rotation_use_real_wire_shape`, `rebuilding_account_with_rotated_secret_does_not_inherit_token_cache`, `legacy_cache_and_stable_cache_are_separate`, `standalone_legacy_token_provider_fetches_with_supplied_credentials_and_caches`, `explicit_legacy_refresh_replaces_a_still_valid_cached_token`, `token_override_does_not_replace_direct_credentials_or_oauth`
- **O3:** `global_retry_applies_to_business_calls_but_not_credential_or_login_exchanges`, `expired_application_token_is_rotated_and_replayed_once`
- **O4:** `application_callback_access_requires_signatures_and_can_reply_without_closures`, `delegated_callback_receiver_can_differ_from_application_id`
- **O5:** `authorization_urls_encode_redirects_and_require_explicit_state`, `oauth_exchange_refresh_userinfo_and_validation_use_user_tokens`, `component_oauth_is_a_distinct_protocol_and_checks_state`
- **O6:** `authorizer_app_supports_api_and_tickets_but_not_direct_exchange`, `standalone_js_api_tickets_cache_and_refresh_independently`, `explicit_ticket_refresh_fetches_once_and_missing_ticket_is_redacted`, `js_sdk_config_signs_with_its_generated_nonce_and_timestamp`, `custom_ticket_source_survives_transport_and_application_token_replacement`; [signature fixture](../src/official_account/js_sdk.rs) `matches_upstream_fixture_and_wire_names`.

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Application::getAccount` | `OfficialAccount::config` / `app_id`. | O1 |
| `Application::setAccount` | `OfficialAccount::from_config` / `from_authorizer`. | O1, O6 |
| `Application::getEncryptor` | `Config::with_callback` or `CallbackConfig::new`. | O4 |
| `Application::setEncryptor` | `OfficialAccount::with_callback_config`, including a delegated receiver. | O4 |
| `Application::getServer` | `OfficialAccount::server` / `server_with_format`. | O4 |
| `Application::setServer` | The host mounts and owns the callback handler. It can use the configured server or assemble its own with `CallbackServer::new`. | O4 (standalone protocol decoding and passive replies with caller-controlled dispatch); [HTTP adapter doctest](../src/webhook.rs) |
| `Application::getAccessToken` | `OfficialAccount::token_provider` / `access_token`. `from_config` defaults to legacy; the backwards-compatible `new` defaults to stable. | O1, O2 |
| `Application::setAccessToken` | `OfficialAccount::with_token_provider`. | O2 |
| `Application::setOAuthFactory` | Configure `with_oauth_component` / `with_transport`, or own the OAuth flow in the host application. No dynamic provider factory. | O5 |
| `Application::getOAuth` | `OfficialAccount::oauth`; URL construction, code exchange, refresh, user info, validation and explicit state checking. | O5 |
| `Application::getTicket` | `OfficialAccount::js_api_ticket`; refresh explicitly with `refresh_js_api_ticket`. | O6 |
| `Application::setTicket` | `OfficialAccount::with_ticket_provider`. | O6 |
| `Application::getUtils` | Call `OfficialAccount::js_sdk_config` directly. | O6 |
| `Application::createClient` | `OfficialAccount::client`; token-aware endpoint client. `Config::with_api_base` selects a trusted HTTPS API base. | O3; [`configured_api_base_scopes_account_credentials_login_and_business_requests`](../src/official_account/protocol_tests.rs) (token and business requests use the same configured HTTPS base and stay under its path prefix) |
| `Application::getRetryStrategy` | `Config::with_retry` / `ApiClient::retry_using`; exact credential errors and independent transient budget. | O3, [retry table](upstream.md#retry-behavior) |
| `Account::__construct` | `Config::new` and `Config::with_callback`. | O1, O4 |
| `Account::getAppId` | `Config::app_id` / `OfficialAccount::app_id`. | O1 |
| `Account::getSecret` | `Config::expose_secret`; `None` on credential-free configurations. | O1 |
| `Account::getToken` | Callback token supplied through validated configuration; no getter. | O4 (use) |
| `Account::getAesKey` | AES key supplied through validated configuration; no getter. | O4 (use) |
| `AccessToken::__construct` | `AccessTokenProvider::new` with `TokenMode` and optional `.with_transport`. | O2 (standalone stable provider sends credentials in JSON to `POST /cgi-bin/stable_token` once, then reads the cache) |
| `AccessToken::getKey` | Separate `TokenCache` instances by provider and credential protocol; no string cache key. | O2 |
| `AccessToken::setKey` | External stores and key policy live in a custom `TokenProvider`. | O2 (provider override) |
| `AccessToken::getToken` | `TokenProvider::token` / product `access_token`. | O2 |
| `AccessToken::toQuery` | `ApiClient::with_token` attaches/replaces the named query value. | [Token replay/request assertions](../src/kernel/client.rs) `replaces_caller_tokens_and_replays_post_at_most_once_after_wechat_rejects_token` |
| `AccessToken::refresh` | `AccessTokenProvider::refresh` fetches even with a valid local cache and replaces the cached token on success. Stable mode sends `force_refresh: false`. Product `refresh_access_token` uses the configured provider. | O2 (direct provider refresh and subsequent cache hit), M1 |
| `AccessToken::getStableAccessToken` | A stable `AccessTokenProvider::refresh` makes a non-forced request; `force_refresh` / product `refresh_stable_access_token` requests rotation at WeChat. Product `stable_access_token` is cached. | O2 (explicit non-forced refresh and forced request paths), M1 |
| `AccessToken::getAccessToken` | A legacy `AccessTokenProvider::token` / `OfficialAccount::legacy_access_token` fetches on cache miss. `refresh_legacy_access_token` calls `GET /cgi-bin/token` even when a cached token is valid and replaces it on success. | O2 (standalone provider sends the supplied credentials once and then hits the cache; explicit app refresh replaces a valid cached token) |
| `JsApiTicket::getTicket` | `TokenProvider::token` on `JsApiTicket`. The constructor takes an already scoped `ApiClient`; inherited application-token methods belong to the separate provider. | O6 |
| `JsApiTicket::refreshTicket` | `JsApiTicket::refresh` fetches a ticket even with a valid cached entry and replaces it on success. | O6 (direct refresh sends one request; subsequent `token()` reads the refreshed ticket from cache) |
| `JsApiTicket::configSignature` | `JsSdkConfig::sign` / `js_sdk_config_with_nonce`; signs the unnormalized URL before `#`. | O6 |
| `JsApiTicket::getKey` | `JsApiTicket` owns its cache per instance; no string cache key. | O6 (two independently constructed providers sharing the same client each fetch once and retain their own ticket) |
| `Server::__construct` | `CallbackServer::new` with `CallbackConfig`; `encrypted_only` is explicit. | O4 |
| `Server::serve` | `CallbackServer::serve_http` / `serve`; `serve_http_with` awaits an async POST handler. The HTTP adapter requires GET for the challenge and POST for delivery. | O4; `http_adapter_routes_only_get_to_the_challenge_and_bounds_posts` and `http_async_handler_runs_after_verification_and_controls_the_reply` in [callback tests](../src/callback/tests.rs) |
| `Server::addMessageListener` | `CallbackServer::on_message`. | [Callback tests](../src/callback/tests.rs) `handler_order_and_xml_reply_support_repeated_elements_and_escaping` |
| `Server::addEventListener` | `CallbackServer::on_event`. | [Callback tests](../src/callback/tests.rs) `compatible_mode_uses_only_signed_inner_fields_and_never_falls_back` |
| `Server::getRequestMessage` | `webhook::read_post` preserves the original request for `CallbackServer::decode`. | O4 (`delegated_callback_receiver_can_differ_from_application_id` checks byte-for-byte equality with the upstream signed XML and decodes it using its retained query) |
| `Server::getDecryptedMessage` | `CallbackServer::decode`; encrypted messages contain only authenticated inner fields. | O4 |
| `Utils::__construct` | Utility methods belong to `OfficialAccount`. | O6 |
| `Utils::buildJsSdkConfig` | `OfficialAccount::js_sdk_config`, with a random nonce and system clock; `js_sdk_config_with_nonce` accepts explicit inputs. | O6 (generated nonce and timestamp, independently recomputed signature, and deterministic fixture) |

## Work

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/Work).
`Config` and `Message` inherit the Kernel counterparts; `Encryptor` inherits
`Kernel\Encryptor`. `Application` and `Server` use the [shared traits](#shared-kernel-traits),
including JSON replies on the server. The OAuth provider is an external Socialite dependency.

Evidence in [`work/tests.rs`](../src/work/tests.rs):

- **W1:** `token_and_generic_client_use_work_host_and_cache`, `standalone_corp_token_provider_fetches_and_caches_with_supplied_credentials`, `explicit_corp_token_refresh_replaces_a_still_valid_cached_token`, `rejected_token_refreshes_and_replays_once`, `overrides_do_not_replace_direct_credentials`
- **W2:** `ticket_signature_matches_known_vector_with_or_without_fragment`, `corp_and_agent_ticket_caches_and_signatures_are_distinct`, `work_instances_keep_separate_corp_ticket_caches_with_a_shared_transport`, `concurrently_requested_tickets_are_reused_to_sign_generated_js_sdk_config`, `generated_agent_js_sdk_config_matches_independent_signature_and_wire_fields`
- **W3:** `injected_tickets_are_scoped_and_survive_transport_and_token_changes`
- **W4:** `oauth_redirect_variants_encode_parameters_and_require_agent`, `oauth_exchange_fetches_user_and_private_details`, `oauth_external_user_skips_detail_calls`, `oauth_callback_rejects_wrong_state_before_any_http_request`
- **W5:** `settings_configure_callback_and_oauth_without_exposing_secrets`, `work_callback_verifies_upstream_url_fixture`, `upstream_encrypted_xml_request_preserves_bytes_and_verifies_signature`
- **W6:** `encrypted_json_contact_callbacks_dispatch_only_matching_handlers`, `http_dispatches_all_named_work_event_handlers`, `bot_http_accepts_empty_receiver_and_returns_encrypted_stream_reply`

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Account::__construct` | `WorkConfig::new` / `with_callback`. Callback credentials are optional for API-only use. | W5 |
| `Account::getCorpId` | `Work::corp_id`. | W4 (ID in URL) |
| `Account::getSecret` | Input to `WorkConfig::new`; no getter. | W1 (use) |
| `Account::getToken` | Input to `with_callback`; no getter. | W5 (use) |
| `Account::getAesKey` | Input to `with_callback`; no getter. | W5 (use) |
| `AccessToken::__construct` | `work::AccessTokenProvider::new(corp_id, secret)` with optional `with_transport`. | W1 (standalone provider sends the supplied credentials to `GET /cgi-bin/gettoken` once and caches the result) |
| `AccessToken::getKey` | Per-instance cache; no string key. | W1 (reuse) |
| `AccessToken::setKey` | Use `Work::with_token_provider` to inject a provider with a caller-owned key policy. | W1 (`overrides_do_not_replace_direct_credentials`: injected provider supplies the API request token while the direct provider still uses its own credential); storage key format belongs to the provider. |
| `AccessToken::getToken` | `TokenProvider::token` / `Work::access_token`. | W1 |
| `AccessToken::toQuery` | `ApiClient::with_token` attaches the query value. | W1 |
| `AccessToken::refresh` | `AccessTokenProvider::refresh` via `direct_token_provider` calls `GET /cgi-bin/gettoken` even when the cached token is valid and replaces it on success. | W1 (explicit refresh and subsequent cache hit) |
| `Application::getAccount` | `Work::corp_id`; credential settings are private. | W4 (configured value used) |
| `Application::setAccount` | `Work::from_config` / `from_token`. | W1, W5 |
| `Application::getEncryptor` | Standalone `callback::Encryptor::new` or `from_config`. | W6, [callback tests](../src/callback/tests.rs) `incoming_receiver_override_is_exact_and_does_not_change_reply_receiver` |
| `Application::setEncryptor` | Supply callback credentials or construct a standalone `CallbackServer::work`. | W5 |
| `Application::getServer` | `Work::configured_server` / `server` with explicit format. | W5, W6 |
| `Application::setServer` | The host mounts a `WorkServer` or a custom handler, with no application-level replacement slot. | W6 (`http_dispatches_all_named_work_event_handlers`: host supplies the async handler and receives Work's `SUCCESS` ACK) |
| `Application::getAccessToken` | `Work::access_token` / `direct_token_provider`. The latter returns only the direct provider. | W1 |
| `Application::setAccessToken` | `Work::with_token_provider`. | W1 |
| `Application::getUtils` | JS-SDK helpers belong to `Work`. | W2 |
| `Application::createClient` | `Work::client`; generic token-aware requests. | W1 |
| `Application::getOAuth` | `authorization_url`, `configured_authorization_url`, `user_from_code`, `user_from_callback`; no Socialite object. | W4 |
| `Application::getTicket` | `Work::corp_ticket` / `agent_ticket`. | W2 |
| `Application::setTicket` | `Work::with_corp_ticket_provider` / `with_agent_ticket_provider` independently select corporate and per-agent sources. | W3 |
| `Encryptor::__construct` | `callback::Encryptor::new` with the exact corp receiver; PHP allows an unspecified receiver. | W5, W6 |
| `JsApiTicket::__construct` | Work creates separate corporate and per-agent ticket caches internally. | W2 |
| `JsApiTicket::createConfigSignature` | `Work::config_signature` with URL before `#`. | W2 |
| `JsApiTicket::getTicketSignature` | `work::ticket_signature`. | W2 (direct call matches the known SHA-1 signature for a fixed ticket, nonce, timestamp and URL, with or without a fragment) |
| `JsApiTicket::getTicket` | `Work::corp_ticket`; default GET `/cgi-bin/get_jsapi_ticket`. | W2 |
| `JsApiTicket::setKey` | Custom ticket provider owns the key policy. | W3 (injection) |
| `JsApiTicket::getKey` | Built-in corporate cache is per `Work` instance; no string key. | W2 (two instances sharing a transport and CorpID each fetch once with their own API token and retain separate tickets) |
| `JsApiTicket::createAgentConfigSignature` | `Work::agent_config_signature`. | W2, W3 |
| `JsApiTicket::getAgentTicket` | `Work::agent_ticket`; default GET `/cgi-bin/ticket/get?type=agent_config`. | W2, W3 |
| `JsApiTicket::getAgentKey` | Agent ID partitions the local cache or selects the injected provider. The default fetcher sends the API token, without an agent ID query parameter. | W2 (interleaved `Work::agent_ticket` calls for two agent IDs fetch once per ID and return distinct cached tickets), W3 (injected providers) |
| `Server::__construct` | `Work::server` / `CallbackServer::work`; request supplied per call. | W5 |
| `Server::serve` | `WorkServer::serve` / `serve_http` / `serve_http_with`; encrypted challenge, uppercase `SUCCESS` on default ACK. `Work::bot_server` requires an empty encrypted receiver and can return encrypted JSON stream replies. | W5 (encrypted HTTP GET challenge), W6 (signed JSON dispatch and uppercase ACK; bot JSON response verified and decrypted); [shared async handler test](../src/callback/tests.rs) |
| `Server::handleContactChanged` | `on_event(WorkEvent::ContactChanged, ...)`. | W6 (verified HTTP dispatch, including unknown change types) |
| `Server::handleUserTagUpdated` | `on_event(WorkEvent::UserTagUpdated, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handleUserCreated` | `on_event(WorkEvent::UserCreated, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handleUserUpdated` | `on_event(WorkEvent::UserUpdated, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handleUserDeleted` | `on_event(WorkEvent::UserDeleted, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handlePartyCreated` | `on_event(WorkEvent::PartyCreated, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handlePartyUpdated` | `on_event(WorkEvent::PartyUpdated, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handlePartyDeleted` | `on_event(WorkEvent::PartyDeleted, ...)`. | W6 (verified HTTP dispatch) |
| `Server::handleBatchJobsFinished` | `on_event(WorkEvent::BatchJobsFinished, ...)`. | W6 (verified HTTP dispatch) |
| `Server::addMessageListener` | `callbacks_mut().on_message`. | W6 (bot HTTP fixture calls the text listener only after verification and returns its encrypted stream reply) |
| `Server::addEventListener` | `callbacks_mut().on_matching` with `message.get("Event")` to match Work's wire field exactly. The shared `on_event` also recognizes fields from other products. | W6 (`batch_job_result` dispatch over HTTP when a different `InfoType` is also present) |
| `Server::getRequestMessage` | `webhook::read_post` preserves the raw HTTP request; `WorkServer::decode` verifies and decrypts its callback. | W5 (byte-for-byte equality after collecting a signed XML request, then verified decoding using the retained query and body) |
| `Server::getDecryptedMessage` | `WorkServer::decode`; exact receiver and authenticated fields only. | W5, W6 |
| `Utils::__construct` | JS-SDK utility methods are on the existing `Work` instance. | W2 (`generated_agent_js_sdk_config_matches_independent_signature_and_wire_fields` invokes the helper on the constructed `Work`) |
| `Utils::buildJsSdkConfig` | `Work::build_js_sdk_config`; `beta` is explicit. | W2 (independent SHA-1 using the fixture ticket and the returned nonce, timestamp and fragment-free URL; exact JSON fields) |
| `Utils::buildJsSdkAgentConfig` | `Work::build_js_sdk_agent_config`; its deterministic signer is `agent_config_signature`. | W2 (direct call with a fixed agent ticket; independent SHA-1 from the returned nonce, timestamp and fragment-free URL; exact JSON fields), W3 |

EasyWeChat allows Socialite `^3.5.4|^4.0.1`. The Rust QR URL and private-detail
endpoint align with [Socialite 4.15.0](https://github.com/overtrue/socialite/blob/4.15.0/src/Providers/WeWork.php).
The old [Socialite 3.5.5](https://github.com/overtrue/socialite/blob/3.5.5/src/Providers/WeWork.php)
paths `wwopen/sso/qrConnect` and `/cgi-bin/user/getuserdetail` have no typed
helper. Rust uses GET `/cgi-bin/user/get` for the directory lookup; both referenced
Socialite releases use POST there. W4 checks the Rust wire behavior offline.

## Open Platform

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/OpenPlatform).
`Config` and `Message` inherit their Kernel counterparts. `Application`,
`Server`, and `Authorization` use the [shared traits](#shared-kernel-traits).

Evidence in [`open_platform/tests.rs`](../src/open_platform/tests.rs):

- **C1:** `preserves_raw_ticket_request_and_decrypts_only_after_verification`, `ticket_store_namespaces_isolate_the_same_app_id_on_a_shared_backend`, `server_persists_ticket_before_user_handlers`, `json_platform_server_only_persists_tickets_with_the_ticket_info_type`, `dispatches_all_special_authorization_events`, `url_challenge_requires_a_valid_plain_signature`
- **C2:** `uses_ticket_to_get_component_token_then_exchanges_authorization`, `rejected_component_token_replays_once_with_a_fresh_token`, `forced_component_refresh_uses_latest_ticket_for_existing_clients`, `generic_component_client_preserves_endpoint_access`
- **C3:** `refreshes_rotated_authorizer_credentials_and_reuses_cached_provider`, `explicit_authorizer_refresh_returns_the_full_response_after_caching`, `new_authorization_replaces_stale_refresh_credential`, `in_flight_rotation_cannot_overwrite_reauthorization_in_a_shared_store`
- **C4:** `create_pre_authorization_url_fetches_code_with_component_token_and_preserves_redirect`, `preauthorization_and_oauth_use_distinct_urls_and_token_sources`, `rejects_wechat_errors_incomplete_tokens_and_wrong_oauth_user`, `rejects_invalid_redirects_and_redacts_secrets`
- **C5:** `delegated_mini_app_login_and_callbacks_use_the_component_identity`, `constructs_both_delegated_apps_without_a_direct_app_secret`, `direct_official_account_factory_keeps_authorizer_and_oauth_tokens_separate`, `direct_mini_app_factory_keeps_authorizer_and_login_tokens_separate`, `delegated_oa_and_mini_app_share_the_authorizer_token`

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Account::__construct`, `getAppId` | `OpenPlatform::new` validates credentials; `app_id` exposes the component ID. | C1, C2 |
| `Account::getSecret`, `getToken`, `getAesKey` | Inputs to `OpenPlatform::new`; no raw credential getters. | C1, C2 (use) |
| `Application::getAccount`, `setAccount` | `app_id` and a typed constructor; rebuild to change component identity. | C1, C2 |
| `Application::getVerifyTicket` | `OpenPlatform::verify_ticket`; store access lives with the store owner. | C1 |
| `Application::setVerifyTicket` | `OpenPlatform::with_ticket_store`. | C2 |
| `Application::getEncryptor`, `setEncryptor` | Component crypto is part of `OpenPlatform::server`; standalone `CallbackServer` with a caller-owned config is the alternative to a replacement service. | C1; no app getter/setter |
| `Application::getServer` | `OpenPlatform::server` / `server_with_format`; built-in ticket persistence. | C1 (XML and JSON) |
| `Application::setServer` | The host chooses the HTTP route and can supply its own `CallbackServer` or register handlers on the configured server. | C1 (`server_persists_ticket_before_user_handlers`: the configured server registered by the host dispatches its caller-provided handler after ticket verification and storage) |
| `Application::getAccessToken`, `getComponentAccessToken` | `OpenPlatform::component_access_token` returns the component-scoped provider. | C2 |
| `Application::setComponentAccessToken` | `OpenPlatform::with_component_provider`. | C2 |
| `Application::getAuthorization` | `OpenPlatform::authorization`: `api_query_auth`, atomic storage of a new refresh credential, typed fields plus full checked response in `Authorization::value`. | C2, C3 |
| `Application::refreshAuthorizerToken` | `refresh_authorizer_token_with_response` returns full checked JSON and rotates stored credentials. `refresh_authorizer_token` returns the provider. The argument seeds an empty store; use `replace_authorizer_refresh_token` for an out-of-band reauthorization. | C3 |
| `Application::createPreAuthorizationCode` | `pre_authorization_code`: `api_create_preauthcode`, positive expiry, checked full response in `PreAuthorizationCode::value`. | C4 |
| `Application::createPreAuthorizationUrl` | `create_pre_authorization_url` fetches a code and builds the URL with typed options. For extra parameters such as `biz_appid`, fetch the code with `pre_authorization_code` and pass it to `pre_authorization_url_with_query`. Reserved query keys cannot be overridden. | C4 (component-token code fetch, encoded callback and URL builder) |
| `Application::getOAuth` | `OpenPlatform::oauth` for direct OAuth; `authorizer_oauth` for component exchange. Scope, redirect and state are caller inputs. | C4 |
| `Application::getOfficialAccountWithRefreshToken` | `official_account_with_refresh_token`; lazy refreshing provider. | C5 |
| `Application::getOfficialAccountWithAccessToken` | `official_account_with_access_token`; fixed provider. | C4, C5 |
| `Application::getOfficialAccount` | `official_account(app_id, provider)`; the injected provider supplies the business token, while delegated OAuth uses the component token. The app also supports delegated callbacks. | C5 (direct factory call and credential separation), C4 (OAuth flow) |
| `Application::getMiniAppWithRefreshToken` | `mini_app_with_refresh_token`; lazy refreshing provider. | C5 |
| `Application::getMiniAppWithAccessToken` | `mini_app_with_access_token`; fixed provider. | C5 |
| `Application::getMiniApp` | `mini_app(app_id, provider)` uses the injected provider for business requests and the component token for delegated login code exchange. | C5 (direct factory call and credential separation) |
| `Application::createClient` | `OpenPlatform::client` uses `component_access_token`; `.execute_unchecked` recovers final error bodies. | C2 |
| `Application::getAuthorizerAccessToken` | `authorizer_provider(...).token().await`; versioned refresh credential store. The stored credential takes precedence over the seed; use `replace_authorizer_refresh_token` for an out-of-band reauthorization. | C3 |
| `Authorization::getAppId`, `getAccessToken`, `getRefreshToken` | `Authorization::app_id`, `access_token`, `refresh_token`. | C2 |
| `AuthorizerAccessToken::__construct`, `getAppId` | PHP holds a fixed token and app ID; Rust uses `FixedToken` plus the delegated app ID. The Rust type named `AuthorizerAccessToken` is refreshable. | C5 (construction) |
| `AuthorizerAccessToken::getToken`, `__toString` | `TokenProvider::token` and explicit `Token::expose_secret`; no implicit cast. | C5 |
| `AuthorizerAccessToken::toQuery` | Delegated app client adds `access_token`. | C5 |
| `ComponentAccessToken::__construct`, `getToken` | `OpenPlatform::new` creates the provider; `component_access_token().token().await` fetches using a verify ticket. | C2 |
| `ComponentAccessToken::getKey`, `setKey` | Private per-instance cache; inject a provider for external cache keys. | C2 (injection) |
| `ComponentAccessToken::toQuery` | `OpenPlatform::client` injects `component_access_token`. | C2 |
| `ComponentAccessToken::refresh` | `OpenPlatform::refresh_component_access_token`; reloads latest ticket. Custom providers own refresh policy. | C2 |
| `Server::__construct`, `serve` | `OpenPlatform::server` or standalone `CallbackServer::new(...).encrypted_only()`, then `serve_http`, `serve_http_with` or `serve`. Signed plaintext challenge, encrypted POST. | C1 (signed HTTP GET challenge and ticket POST); [shared async handler test](../src/callback/tests.rs) |
| `Server::handleAuthorized`, `handleUnauthorized`, `handleAuthorizeUpdated` | `handle_callback` classifies exact `InfoType` values. Register `on_matching` when using the lower-level server. | C1 (classification and HTTP dispatch to exactly the corresponding listener) |
| `Server::withDefaultVerifyTicketHandler` | Built-in server handler persists verified tickets before running user handlers. Use a standalone server to own policy. | C1 (invalid signature does not persist; valid HTTP delivery persists before dispatch) |
| `Server::handleVerifyTicketRefreshed` | `on_matching` with `message.get("InfoType") == Some("component_verify_ticket")`, matching the ticket store's event rule. | C1 (`json_platform_server_only_persists_tickets_with_the_ticket_info_type`: neither storage nor the exact listener accepts a ticket named only in `Event`) |
| `Server::getRequestMessage` | `webhook::read_post` preserves raw request bytes for `OpenPlatform::handle_callback`. | C1 (byte-for-byte equality with the signed XML fixture, then signature verification, decryption and ticket storage using the retained query and body) |
| `Server::getDecryptedMessage` | `CallbackServer::decode`; authenticated inner fields only. `handle_callback` also validates typed event fields. | C1 |
| `VerifyTicket::__construct`, `getKey`, `setKey` | `MemoryTicketStore::default` or caller store; keyed by component ID with no PHP cache-key format. | C2 (store operations) |
| `VerifyTicket::setTicket`, `getTicket` | `TicketStore::set` / `get`; `OpenPlatform::verify_ticket` requires an existing ticket. | C1, C2 |

## OpenWork

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/OpenWork).
`Config`, `Message`, `Encryptor`, and `SuiteEncryptor` inherit their Kernel
counterparts. `Application`, `Server`, and `Authorization` use the
[shared traits](#shared-kernel-traits).

Evidence in [`open_work/tests.rs`](../src/open_work/tests.rs):

- **S1:** `credentials_use_distinct_endpoints_bodies_and_query_keys`, `missing_ticket_does_not_send_credentials_and_push_enables_suite_fetch`, `explicit_provider_refresh_replaces_a_still_valid_cached_token`, `provider_refresh_is_single_flight_and_rejected_tokens_do_not_refresh_twice`, `suite_refresh_reads_latest_pushed_ticket`, `explicit_authorizer_refresh_replaces_a_still_valid_cached_corp_token`, `authorizer_rejection_rotates_only_its_corp_credential`, `fixed_provider_mode_does_not_exchange_tokens_or_permanent_codes`
- **S2:** `authorization_installation_and_permanent_exchange_keep_all_response_fields`, `v2_authorization_exchanges_once_and_fetches_info_with_the_suite_token`, `authorization_rejects_incomplete_or_cross_corp_success`, `authorization_type_matches_official_zero_permanent_one_test_values`
- **S3:** `both_oauth_urls_use_correct_application_identity_and_exact_redirect_encoding`, `both_oauth_types_exchange_with_suite_token_and_fetch_real_detail_endpoint`, `oauth_current_identity_endpoint_preserves_state_and_suite_token_checks`, `oauth_rejects_bad_state_before_io_and_missing_identity_or_ticket`, `oauth_details_cannot_silently_change_the_authorized_identity`
- **S4:** `corp_and_agent_js_tickets_are_separate_and_signature_matches_upstream_vector`, `js_signatures_preserve_url_bytes_and_strip_only_fragments`
- **S5:** `configuration_tickets_and_application_debug_do_not_expose_credentials`, `suite_callback_preserves_raw_request_and_stores_verified_ticket`, `callback_challenge_uses_provider_receiver_not_suite_receiver`, `invalid_callbacks_cannot_overwrite_ticket_or_cross_receiver_boundaries`, `authorized_app_callbacks_use_corp_receiver`, `ticket_storage_failure_is_not_acknowledged`
- **S6:** `event_handlers_run_only_for_verified_matching_events_and_failures_are_not_acknowledged`, `suite_event_can_return_an_encrypted_reply_or_custom_response`, `classifies_each_upstream_info_and_contact_event_without_conflating_fields`
- **S7:** `suite_http_dispatches_each_verified_authorization_and_contact_change` posts [11 fixed signed, encrypted fixtures](../src/open_work/fixtures/callbacks.json) through `OpenWorkServer::serve_http`. Each case rejects an invalid signature without dispatch, verifies the decrypted fields and exactly one matching handler, and returns `200 success` only when the handler succeeds.

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Account::__construct` | `OpenWorkConfig::new` / `OpenWork::new`; callback token and AES key are inputs to `server`. | S1, S5 |
| `Account::getCorpId`, `getSuiteId` | `OpenWork::corp_id` / `suite_id`. | S1, S2 (on wire) |
| `Account::getProviderSecret`, `getSuiteSecret` | Credentials held by their respective providers; no getters. | S1 (scope) |
| `Account::getToken`, `getAesKey` | Callback settings stay private. | S5 (use) |
| `Application::getAccount`, `setAccount` | Typed config and ID accessors; rebuild to replace identities. | S5 (configuration) |
| `Application::getEncryptor`, `setEncryptor` | Provider `CallbackConfig` in `OpenWork::server_with_callback_configs` or `OpenWorkServer::from_callback_configs`; the challenge is bound to the provider CorpID. | [`distinct_callback_credentials_keep_suite_handlers_and_ticket_storage`](../src/open_work/tests.rs) (provider key verifies the challenge, swapped configs are rejected) |
| `Application::getSuiteEncryptor`, `setSuiteEncryptor` | Suite `CallbackConfig` in the same constructors; the POST and reply use the configured SuiteID. | Same test (suite fixture verifies, stores the ticket and dispatches the registered handler using credentials different from the challenge) |
| `Application::getServer`, `setServer` | `OpenWork::server`; mount a caller-owned route to replace it. | S5 (factory) |
| `Application::getProviderAccessToken`, `setProviderAccessToken` | `provider_access_token`, `with_provider_token`. | S1 |
| `Application::getSuiteAccessToken`, `setSuiteAccessToken` | `suite_access_token`, `with_suite_token`. | S1, S2, S3 |
| `Application::getSuiteTicket`, `setSuiteTicket` | `suite_tickets`, configuration `with_suite_tickets`, or a custom `OpenWorkServer` ticket store. | S1 (injected store shared by the HTTP callback and the suite token request), S5 |
| `Application::getAuthorization` | `OpenWork::authorization` uses `POST /cgi-bin/service/get_auth_info`; `authorization_v2` uses the current path. Both preserve response fields and check corp ID. For an explicit token source for the same suite, use `app.clone().with_suite_token(provider)` before creating any suite-scoped helper. | S2; [`scoped_suite_provider_override_keeps_the_original_app_and_provider_token`](../src/open_work/tests.rs) asserts both clones use their own suite token and retain the same provider token. |
| `Application::getAuthorizerAccessToken` | `OpenWork::authorizer_access_token` uses the app's suite provider. `AuthorizerAccessToken::new` takes an explicit provider for standalone use. | S1, S5 |
| `Application::createClient` | `OpenWork::provider_client`; uses `provider_access_token`. | S1 |
| `Application::getAuthorizerClient` | `OpenWork::authorized_corp(...).client()` uses the configured suite provider to obtain a corp credential. Retain the corp instance for cache reuse. | S1 |
| `Application::getJsApiTicket` | `AuthorizedCorp::js_sdk`; corporate and agent ticket caches are scoped to the authorized corp client. | S4 |
| `Application::getOAuth`, `getCorpOAuth` | `OpenWork::oauth`, `corp_oauth`; both use the app's suite credential, with separate URL identity modes. Build a separate `OpenWork` for a different SuiteID. Use `with_current_identity_endpoint` to select the current wire path. | S3 |
| `Authorization::getAppId` | `Authorization::corp_id`; `value` retains the checked envelope. | S2 |
| `AuthorizerAccessToken::__construct` | `AuthorizerAccessToken::new` or an app factory; fixed mode uses `AuthorizedCorp::from_token_provider` and `FixedToken`. | S1 |
| `AuthorizerAccessToken::getCorpId` | `AuthorizerAccessToken::corp_id`. | S1 (on wire) |
| `AuthorizerAccessToken::getToken`, `__toString` | `TokenProvider::token` and explicit `Token::expose_secret`; no implicit cast. | S1, S5 |
| `AuthorizerAccessToken::toQuery` | `AuthorizedCorp::client` adds `access_token`. | S1 |
| `AuthorizerAccessToken::getKey`, `setKey` | Private instance cache. Use `AuthorizedCorp::from_token_provider` to manage credential caching externally. | [`independent_apps_with_the_same_ids_do_not_share_credential_caches`](../src/open_work/tests.rs) (same CorpID/permanent code, separate requests with the correct suite token, then separate cache hits); S1 (injection). |
| `AuthorizerAccessToken::refresh` | `AuthorizerAccessToken::refresh` exchanges the permanent code using the suite token even with a valid cached corp token, then caches the replacement. | S1 (explicit refresh and subsequent cache hit) |
| `Encryptor::__construct` | `callback::Encryptor::new` or provider `CallbackConfig` with an exact corp receiver. | S5 |
| `JsApiTicket::__construct` | Constructed by `AuthorizedCorp`; holds separate corp and agent caches. | S4 |
| `JsApiTicket::createConfigSignature`, `getTicketSignature` | `JsApiTicket::config`, `open_work::ticket_signature` (URL before the fragment). | S4 |
| `JsApiTicket::getTicket`, `getAgentTicket` | `JsApiTicket::ticket`, `agent_ticket`; distinct endpoints and cache scopes. | S4 |
| `JsApiTicket::setKey`, `getKey`, `getAgentKey` | Private cache partitioned by corp instance and agent ID; no PHP cache-key API. | S4 (partitioning) |
| `JsApiTicket::createAgentConfigSignature` | `JsApiTicket::agent_config`. | S4 |
| `ProviderAccessToken::__construct`, `getToken` | `ProviderAccessToken::new`, `TokenProvider::token`; request uses the provider secret. | S1 |
| `ProviderAccessToken::getKey`, `setKey` | Private instance cache; `OpenWork::with_provider_token` injects a provider for a caller-owned key policy. | Same cache isolation test (two apps sharing a CorpID cache distinct provider tokens); S1 (injected token on the provider client). |
| `ProviderAccessToken::toQuery` | `OpenWork::provider_client` adds `provider_access_token`. | S1 |
| `ProviderAccessToken::refresh` | `ProviderAccessToken::refresh` requests a new provider token even with a valid cached token, and replaces the cache on success. | S1 (explicit refresh and subsequent cache hit) |
| `Server::__construct`, `serve` | `OpenWorkServer::new` / `serve_http`, `serve_http_with` or `serve`; encrypted challenge/POST, success ACK or handler reply. | S5 (HTTP challenge requires the provider receiver), S6, S7 (dispatch), S1 (`missing_ticket_does_not_send_credentials_and_push_enables_suite_fetch`: async handler uses the stored ticket to fetch a suite token before ACK) |
| `Server::withDefaultSuiteTicketHandler` | Verified ticket updates are built into `OpenWorkServer::decode`; use an injected store. | S1 (HTTP delivery, 30-minute lifetime and token exchange), S5 (receiver checks and store failures) |
| `Server::handleSuiteTicketRefreshed` | `on_event` or `on_event_reply` with `SuiteTicket`. | S5, S6 (dispatch) |
| `Server::handleAuthCreated`, `handleAuthChanged`, `handleAuthCancelled` | `on_event[_reply]` with `AuthCreated`, `AuthChanged`, `AuthCancelled`, respectively. | S6 (`AuthCreated` dispatch), S7 (change and cancellation over HTTP) |
| `Server::handleUserCreated`, `handleUserUpdated`, `handleUserDeleted` | `on_event[_reply]` with `ContactChanged` and `UserCreated`, `UserUpdated`, `UserDeleted`, respectively. | S7 |
| `Server::handlePartyCreated`, `handlePartyUpdated`, `handlePartyDeleted` | `on_event[_reply]` with `ContactChanged` and `PartyCreated`, `PartyUpdated`, `PartyDeleted`, respectively. | S7 |
| `Server::handleUserTagUpdated` | `on_event[_reply]` with `ContactChanged(UserTagUpdated)`. | S7 |
| `Server::handleShareAgentChanged`, `handleResetPermanentCode` | `on_event[_reply]` with `ShareAgentChanged`, `ResetPermanentCode`. Permanent-code persistence is caller policy. | S7 |
| `Server::handleChangeAppAdmin` | `ChangeAppAdmin` classifier and a handler on `AuthorizedCorp::callback_server`. WeCom [delivers this event to the data callback URL](https://developer.work.weixin.qq.com/document/path/95038), with the authorized corporation as the encrypted receiver. | S5 (encrypted delivery and dispatch), S6 (classification) |
| `Server::getRequestMessage` | `webhook::read_post` preserves the raw request for `OpenWorkServer::decode`. | S5 (byte-for-byte equality with the signed suite-ticket XML, followed by verified decoding and ticket storage from the retained query and body) |
| `Server::getDecryptedMessage` | `OpenWorkServer::decode` verifies inner fields and persists valid suite tickets. | S5 |
| `SuiteAccessToken::__construct`, `getToken` | `SuiteAccessToken::new` with an explicit store, `TokenProvider::token`; no request if the ticket is missing. | S1 |
| `SuiteAccessToken::getKey`, `setKey` | Private instance cache; `OpenWork::with_suite_token` injects a provider for a caller-owned key policy. | Same cache isolation test (two apps sharing a SuiteID request and cache separate tokens with their own tickets); scoped provider override test in the same module. |
| `SuiteAccessToken::toQuery`, `refresh` | `OpenWork::suite_client` adds `suite_access_token`; `SuiteAccessToken::refresh` reads the latest pushed ticket. | S1 |
| `SuiteEncryptor::__construct` | `callback::Encryptor::new` or suite `CallbackConfig` with an exact SuiteID receiver. | S5 |
| `SuiteTicket::__construct`, `getKey`, `setKey` | `SuiteTicket::default` or custom per-suite store; no string key API. | S1, S5 |
| `SuiteTicket::setTicket`, `getTicket` | `SuiteTicket::set_ticket` and `SuiteTicketStore::{set,get}`. Built-in ticket lifetime is 1,800 seconds, the [documented WeCom lifetime](https://open.work.weixin.qq.com/api/doc/90001/90142/90628). | S1, S5 |

The OAuth identity exchange defaults to Socialite's legacy
`/cgi-bin/service/getuserinfo3rd`; `with_current_identity_endpoint` selects the
[current path](https://open.work.weixin.qq.com/api/doc/90001/90143/91121).
The detailed exchange uses `POST /cgi-bin/service/auth/getuserdetail3rd` with
`user_ticket` in JSON. `authorization_v2` and `exchange_authorization_v2`
select the current [authorization-info](https://open.work.weixin.qq.com/api/doc/90001/90142/100779)
and [permanent-code](https://open.work.weixin.qq.com/api/doc/90001/90142/100776)
endpoints. S2 and S3 verify both endpoint generations offline.

## Pay

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/Pay).
`Config` and `Message` inherit Kernel implementations. The application uses
configuration, HTTP client and request traits; the server uses handlers and
request traits; the client uses HTTP methods, presets and mock traits. See
[shared traits](#shared-kernel-traits) and [HTTP methods](#kernel-http-and-requestresponse-conversion).

Evidence in [`pay/tests.rs`](../src/pay/tests.rs):

- **P1:** `key_formats_serials_and_credential_redaction`, `verifies_independent_raw_rsa_fixture_with_cert_and_public_key_and_bounded_skew`, `production_v2_transport_presents_the_merchant_identity_to_a_loopback_peer`
- **P2:** `v3_signs_the_exact_transport_target_and_body_then_checks_the_response`, `explicit_serial_header_sends_the_trusted_serial_and_rejects_unknown_keys`, `pre_signed_v3_requests_keep_their_authorization_and_verify_the_response`, `raw_v3_errors_are_available_only_after_signature_verification`, `refuses_wrong_origin_protocol_and_missing_trust_before_transport`
- **P3:** `v2_matches_upstream_bridge_vectors_and_preserves_nonempty_values_exactly`, `v2_request_response_algorithms_and_explicit_unsigned_endpoints`, `v2_presigned_xml_is_preserved_and_special_gets_use_signed_query`, `v2_get_and_bill_preserve_the_endpoint_response_format`
- **P4:** `verifies_webhook_before_exposing_decrypted_event`, `dispatches_signed_refund_notifications_for_all_upstream_event_types`, `pay_http_adapter_only_acknowledges_verified_and_processed_events`, `verifies_v2_notifications_and_distinguishes_legacy_encryption_formats`, `xml_gcm_http_adapter_dispatches_only_authenticated_fields_and_never_falls_back`
- **P5:** `sensitive_fields_use_oaep_sha1_with_random_padding`, `invocation_configs_and_qr_schemes_sign_their_distinct_wire_fields`, `v2_invocation_configs_sign_time_stamp_and_emit_distinct_fields`
- **P6:** `multipart_signs_only_meta_and_sends_binary_file_unmodified`, `file_upload_signs_the_exact_metadata_in_the_streamed_multipart`
- **P7:** `v3_bill_checks_signed_metadata_and_the_uncompressed_csv_digest`, `platform_certificate_download_authenticates_response_and_matches_serial`, `unwraps_an_independent_oaep_bill_key_with_both_merchant_pem_formats`, `encrypted_ecommerce_bill_downloads_in_parallel_and_merges_verified_parts_in_order`, `encrypted_sub_merchant_bill_checks_sm4_tag_and_gzip_plaintext_digest`, `complaint_image_preserves_encoded_path_and_requires_valid_signatures_if_present`

| PHP method | Rust entry and behavior | Evidence |
| --- | --- | --- |
| `Application::getUtils` | Utilities are on `Merchant`. | P3, P5 |
| `Application::getMerchant` | `Pay::merchant` returns the supplied merchant. | P7 (bill setup) |
| `Application::getValidator` | `Merchant::verify_v3` or the integrated verifier on `Pay`. | P1, P2 |
| `Application::setValidator` | No verifier bypass or replacement in built-in Pay paths. Supply trusted verification keys. | P1, P2 |
| `Application::getServer` | Merchant `serve_v3_http`, `serve_v2_http` or `serve_xml_event_http`. | P4 |
| `Application::setServer` | The framework owns the callback route and supplies a handler to the applicable `Merchant` notification adapter. | P4 (`pay_http_adapter_only_acknowledges_verified_and_processed_events`: host handler runs for a verified request and can fail it without ACK) |
| `Application::setConfig` | Construct a new `Merchant` and `Pay` client with the desired settings. | [`rebuilding_pay_client_uses_the_replacement_merchant_configuration`](../src/pay/tests.rs) (new origin and merchant ID reach the transport, and the retained client keeps its original settings) |
| `Application::getConfig` | Keep input settings at the application boundary; `Pay::merchant().merchant_id()` exposes the merchant identity. | Same test asserts what each client exposes matches its outgoing authorization header. |
| `Application::getClient` | `Pay::new` / `at_origin`. | P1, P2 |
| `Application::setClient` | `Pay::with_transport`; signing and verification stay on the SDK path. | P2, P6 |
| `Client::__construct` | `Pay::new` / `at_origin`, `with_transport` and `with_header`. Typed settings; default HTTPS transport without redirects. | P1, P2 |
| `Client::request` | `request_v3`, `request_v3_verified`, `request_v3_with_authorization`, or explicit v2 methods. Checked v2 XML replies expose `PayError::V2Business` with an explicit error code only after signature verification. Dedicated signed file endpoints are separate. | P2, P3, P7; [`v2_orderquery_preserves_distinct_verified_business_codes_without_retrying`](../src/pay/tests.rs), `v2_checked_xml_get_and_presigned_post_preserve_verified_business_codes`, and `v2_unsigned_tampered_or_malformed_failures_do_not_expose_codes` |
| `Client::withSerialHeader` | `Pay::with_serial_header` sets `Wechatpay-Serial` for v3 requests to a trusted certificate serial or public-key ID and rejects unknown values before transport. PHP can set an arbitrary serial for the next request. | P2 (default and explicit non-default selection; unknown serial rejection) |
| `Client::__call` | Explicit headers, URL queries and typed payloads; no dynamic aliases/transport proxy. | P2, P3 |
| `Client::uploadMedia` | `Pay::upload_media` / `upload_media_file`; signs the exact `meta` JSON and verifies the response. | P6 |
| `Client::createMockClient` | `Pay::with_transport` with a recording test transport. | P2, P6 |
| `Merchant::__construct` | `Merchant::from_pem`, `with_v2_key`, `with_platform_certificate`, `with_platform_public_key`. PEM bytes, matched merchant certificate/key and a 32-byte v3 key. | P1, P7 (PKCS#1 and PKCS#8 merchant keys) |
| `Merchant::getMerchantId` | `Merchant::merchant_id`; preserves the digit string. | P2, P5 |
| `Merchant::getPrivateKey` | Private key stays in `Merchant`; use its signing API. | P1, P2 (use) |
| `Merchant::getCertificate` | `Merchant::certificate_serial`; no certificate getter. | P1 |
| `Merchant::getSecretKey` | v3 secret stays in `Merchant`; `decrypt_resource` uses it. | P4, P7 (use) |
| `Merchant::getV2SecretKey` | v2 key stays in `Merchant`; provide it through `with_v2_key`. | P3, P4 (use) |
| `Merchant::getPlatformCert` | `verify_v3` and `encrypt_sensitive` select the trusted key by serial/ID; no key-object getter. | P1, P5 |
| `Merchant::getPlatformCerts` | Configure anchors with `with_platform_certificate` / `with_platform_public_key`; `fetch_platform_certificates` fetches a verified remote list. No store enumeration. | P1, P7 |
| `Signature::__construct` | Select signing credentials with `Merchant::from_pem`. | P1 |
| `Signature::createHeader` | `Merchant::authorization` signs the exact encoded target and bytes; multipart signing uses metadata. | P2, P6 |
| `LegacySignature::__construct` | Configure `Merchant::with_v2_key`. | P3 |
| `LegacySignature::sign` | `Merchant::sign_v2`; preserves a supplied nonce and rejects unknown algorithms. | P3 |
| `Server::__construct` | Merchant callback methods accept an `http::Request` per call. | P4 |
| `Server::serve` | Explicit `serve_v3_http`, `serve_v2_http`, `serve_xml_event_http`; verified input and ACK after success. | P4 |
| `Server::handlePaid` | `Notification::is_paid` in a handler: `TRANSACTION.SUCCESS` with successful `trade_state`. | P4 |
| `Server::handleRefunded` | `Notification::is_refunded` in a handler: `REFUND.SUCCESS`, `REFUND.ABNORMAL`, `REFUND.CLOSED`. The predicate identifies the event category; it does not indicate success. | P4 |
| `Server::getRequestMessage` | `Merchant::notification`, `v2_notification`, `decrypt_xml_event`, or `decrypt_legacy_refund`. XML-GCM requires the `event_algorithm` marker used by the upstream fixture; PHP infers it from the encrypted fields. Legacy ECB exposes only unverified lookup hints. | P4 |
| `Server::getDecryptedMessage` | Alias upstream; same verified decoding methods in Rust. | P4 |
| `Message::getOriginalAttributes` | `Notification::envelope` exposes authenticated JSON; preserve original request bytes independently. | P4 (the verified envelope equals the entire parsed fixture, including the encrypted resource) |
| `Message::getEventType` | `Notification::event_type` on a verified JSON notification. | P4 (direct assertions for `TRANSACTION.SUCCESS` and all three signed refund event types) |
| `Validator::__construct` | `Merchant` configured with trusted verification keys. | P1 |
| `Validator::validate` | `Merchant::verify_v3`; checks unique headers, timestamp window and key validity. | P1, P4 |
| `ResponseValidator::__construct` | `Pay` uses merchant verification keys. | P2 |
| `ResponseValidator::validate` | `Pay::request_v3_verified` verifies ordinary responses including 204 and signed non-2xx. Unsigned errors return status only. | P2 |
| `Utils::__construct` | Utility methods belong to `Merchant`. | P3, P5 |
| `Utils::buildBridgeConfig` | `Merchant::bridge_config` with an explicit algorithm. | P3 (fixed v2 vectors), P5 (direct RSA and v2 calls; exact v2 fields and independent MD5 and HMAC-SHA256 recomputation) |
| `Utils::buildSdkConfig` | `Merchant::sdk_config`; emits `timestamp`, and v2 signs `timeStamp`. | P5 (exact v2 fields and independent MD5 and HMAC-SHA256 recomputation using the returned `timestamp` and `nonceStr`) |
| `Utils::buildMiniAppConfig` | `Merchant::mini_app_config`. | P5 (direct RSA and v2 calls; exact v2 fields and independently recomputed MD5 and HMAC-SHA256 signatures) |
| `Utils::buildAppConfig` | `Merchant::app_config`; `partnerid` preserves the merchant ID as a string. | P5 (exact seven-field JSON with a string `partnerid` and integer `timestamp`; RSA signature verified over the raw prepay ID and other invocation values) |
| `Utils::encryptWithRsaPublicKey` | `Merchant::encrypt_sensitive` uses RSA-OAEP with SHA-1 and a trusted key. | P5 |
| `Utils::createV2Signature` | `Merchant::v2_signature`; explicit MD5/HMAC, sorted fields, omits empty values and `sign`. | P3 |
| `URLSchemeBuilder::__construct` | URL builders are on `Merchant`. | P5 |
| `URLSchemeBuilder::forProduct` | `Merchant::native_product_url` sends one scalar signature. Upstream nests the signed array under `sign`. | P5 (exact query fields and independent MD5 recomputation from decoded values, including Unicode and `&` in `product_id`) |
| `URLSchemeBuilder::forCodeUrl` | `Merchant::native_code_url` encodes `sr` as one query value. Upstream interpolates the input verbatim. | P5 |

The Pay v3 generic request signs exact bytes but sets JSON content type;
multipart and documented file downloads have explicit entry points. Rust
validates presigned v2 XML and has no unsigned/raw v2 request path or
automatic redirect following. `v2_signed_url` covers browser redirects. XML
and JSON callback routes are explicit. XML-GCM handlers receive authenticated
inner fields only, and legacy ECB refund data requires an authenticated query
before the application acts on it.

## Shared Kernel traits

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/Kernel/Traits).
Product applications with these traits use the corresponding product entry point
in the product tables. PHP aliases are listed together with their target.

| PHP trait and method | Rust entry or difference | Offline evidence |
| --- | --- | --- |
| `InteractWithCache::getCacheLifetime` | Credentials expose `Token::expires_in`; no application-wide TTL getter. | `parses_and_redacts_the_token` in [Official Account](../src/official_account.rs) |
| `InteractWithCache::setCacheLifetime` | Built-in credential TTL follows protocol expiry with a safety margin; set other policies in a provider/store. | [Token tests](../src/kernel/token.rs) `expires_with_safety_margin_and_failed_refresh_keeps_valid_token` |
| `InteractWithCache::getCacheNamespace` | No global namespace; `TokenCache` scopes by instance. | O2, M1 |
| `InteractWithCache::setCacheNamespace` | Set the namespace on a caller-owned store, for example a `TicketStore` injected with `OpenPlatform::with_ticket_store`. | C1 ([`ticket_store_namespaces_isolate_the_same_app_id_on_a_shared_backend`](../src/open_platform/tests.rs): two stores share a backend and component ID, but each sees only its namespace's ticket) |
| `InteractWithCache::getCache` | Retain the `Arc` passed to `OpenPlatform::with_ticket_store` and read it with `TicketStore::get`. There is no application-level cache service getter. | C1 ([`server_persists_ticket_before_user_handlers`](../src/open_platform/tests.rs): after the signed callback, the caller's retained store returns the same ticket as `OpenPlatform::verify_ticket`) |
| `InteractWithCache::setCache` | Inject a token provider or the applicable ticket/authorizer store. Built-in caching is in-process. | O2, O6; [component fixtures](../src/open_platform/tests.rs) |
| `InteractWithClient::getClient` | Product `client` or the explicitly scoped client factory. | Product protocol tests |
| `InteractWithClient::setClient` | `with_transport` / token provider injection, or keep a separate `ApiClient`; no mutable service slot. | Product transport fixtures |
| `InteractWithClient::createClient` | Product-specific application assembly; see each “createClient” entry. | Product protocol tests |
| `InteractWithConfig::__construct` | Typed config and an application constructor. | O1, M1 and product tests |
| `InteractWithConfig::getConfig` | Read typed configuration where exposed; otherwise keep the input configuration in the caller. | O1 |
| `InteractWithConfig::setConfig` | Build a new application with the replacement configuration, for example `OfficialAccount::from_config`. The built-in token cache belongs to each instance. | O2 ([`rebuilding_account_with_rotated_secret_does_not_inherit_token_cache`](../src/official_account/protocol_tests.rs): the same App ID with a new secret makes a fresh token request; repeated reads on both instances return their own cached tokens) |
| `InteractWithHttpClient::getHttpClient` | `ApiClient::new` for an unauthenticated, origin-scoped client; product helpers manage their own raw exchanges. | M2, O5 |
| `InteractWithHttpClient::setHttpClient` | `with_transport` with any `Transport` implementation. | M2, O2 |
| `InteractWithServerRequest::getRequest` | Request belongs to the host HTTP handler; no request globals. | [Webhook adapter](../src/webhook.rs) doctest |
| `InteractWithServerRequest::setRequest` | Pass `http::Request` to `serve_http`, or query/body to the decoder. | [Callback tests](../src/callback/tests.rs) `http_adapter_routes_only_get_to_the_challenge_and_bounds_posts` |
| `InteractWithServerRequest::setRequestFromSymfonyRequest` | Convert at the framework boundary to `http::Request`; no Symfony adapter. | Webhook doctest |
| `InteractWithHandlers::with`, `withHandler` | `CallbackServer::on` or product registration method. | [Callback tests](../src/callback/tests.rs) `handler_order_and_xml_reply_support_repeated_elements_and_escaping` |
| `InteractWithHandlers::prepend`, `prependHandler` | Register the handler first when constructing the server. No prepend to an existing chain. | Same ordering test |
| `InteractWithHandlers::getHandlers` | Keep a caller-owned ordered registry and register its handlers on `CallbackServer::on`. | [`rebuilding_callback_chain_omits_the_selected_handler`](../src/callback/tests.rs) (the signed callback's dispatch order matches the retained registry in both the full and filtered chains) |
| `InteractWithHandlers::createHandlerItem` | Register a typed closure with `CallbackServer::on`. Own names explicitly when they are useful; no runtime resolution of PHP callable names. | [`rebuilding_callback_chain_omits_the_selected_handler`](../src/callback/tests.rs) creates a registry of names paired with typed closures; each closure receives the verified message and observes its own captured name. |
| `InteractWithHandlers::without`, `withoutHandler` | Omit the handler when building the chain with `CallbackServer::on`; no removal by callable identity. | [Callback tests](../src/callback/tests.rs) `rebuilding_callback_chain_omits_the_selected_handler` (the same signed XML invokes all three handlers in the full chain and only the two retained handlers, in order, in the rebuilt chain) |
| `InteractWithHandlers::indexOf` | Use `iter().position(...)` to look up a name in the caller-owned registry. It returns `Option<usize>` rather than `-1` for a missing handler. | [`rebuilding_callback_chain_omits_the_selected_handler`](../src/callback/tests.rs) (the optional handler is at index `1` before filtering and absent afterward; the signed callback dispatch matches both results) |
| `InteractWithHandlers::has` | Check membership by name in the caller-owned registry, for example with `iter().any(...)`. | [`rebuilding_callback_chain_omits_the_selected_handler`](../src/callback/tests.rs) (membership is true before filtering and false after filtering; the signed callback invokes the optional handler only when present) |
| `InteractWithHandlers::when` | Use a Rust condition at registration; use `on_matching` for a per-message condition. | [Callback tests](../src/callback/tests.rs) `handler_order_and_xml_reply_support_repeated_elements_and_escaping` |
| `InteractWithHandlers::handle` | `serve` dispatches verified messages in order until a handler returns a reply. `serve_http_with` awaits an async handler when the registered handlers all continue. Use `decode` and `reply` around caller middleware for arbitrary composition. | Same ordering test, O4; [`http_async_handler_runs_after_verification_and_controls_the_reply`](../src/callback/tests.rs) checks invalid signatures skip dispatch, registered handlers run first, async failures do not acknowledge, and passive replies stay encrypted. |
| `DecryptMessage::decryptMessage` | `CallbackServer::decode` validates signatures and decodes. `DecryptXmlMessage` / `DecryptJsonMessage` alias the same upstream method with a format-specific parser. | O4, [callback tests](../src/callback/tests.rs) `compatible_mode_uses_only_signed_inner_fields_and_never_falls_back` |
| `RespondXmlMessage::transformToReply` | `CallbackServer::reply` with XML and `CallbackReply::Text` or `Structured`. | [Callback tests](../src/callback/tests.rs) `xml_replies_use_signed_xml_envelope_and_keep_plain_ack` |
| `RespondJsonMessage::transformJsonToReply` | `CallbackServer::reply` with JSON. | [Callback tests](../src/callback/tests.rs) `work_bot_json_requires_empty_receiver_and_encrypts_stream_replies` |
| `HasAttributes::__construct`, `merge` | Construct or extend an application-owned `serde_json::Map` for object attributes. Authenticated `Message` is immutable. | [Callback tests](../src/callback/tests.rs) `parses_entities_cdata_and_json_types_but_rejects_ambiguous_envelopes` (extend a copy of the decoded attributes without changing the message) |
| `HasAttributes::toArray`, `jsonSerialize` | `Message::value` borrows the parsed data; use Serde to convert to caller types. | [Callback tests](../src/callback/tests.rs) `parses_entities_cdata_and_json_types_but_rejects_ambiguous_envelopes` |
| `HasAttributes::toJson` | `serde_json::to_string(message.value())`. | Same callback test (serialized JSON decodes to the entire original attributes object) |
| `HasAttributes::has`, `offsetExists` | `message.value().get(key).is_some()`. | Same callback test (a null field exists; an absent field does not) |
| `HasAttributes::__get`, `offsetGet` | `Message::get` for strings, or `Message::value().get` for any JSON value. | O4 (string), same callback test (number and explicit null) |
| `HasAttributes::__set`, `offsetSet`, `offsetUnset` | Insert/remove keys on an application-owned copy of the object. | Same callback test (insert and remove on the copy; original unchanged) |
| `MockableHttpClient::createMockClient`, `mock` | Inject a fixture `Transport` through `with_transport`. | `MockTransport` in [client tests](../src/kernel/client.rs) |
| `MockableHttpClient` anonymous wrapper `__construct`, `__call` | Test transport owns recorded requests; call the real typed client. | Same mock transport |
| Mock wrapper `getRequestMethod`, `getRequestUrl`, `getRequestOptions` | Inspect sent `HttpRequest::{method,url,headers,body}` on the fixture. | [Client tests](../src/kernel/client.rs) `replaces_caller_tokens_and_replays_post_at_most_once_after_wechat_rejects_token` |
| PSR `LoggerAwareTrait::setLogger` | Framework logging or an injected `Transport`; typed errors and SDK Debug omit credentials. | H6 (writes method and status to the caller's log), O1 (redaction) |

## Kernel HTTP and request/response conversion

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/Kernel/HttpClient).
Evidence in [`kernel/client.rs`](../src/kernel/client.rs):

- **H1:** `replaces_caller_tokens_and_replays_post_at_most_once_after_wechat_rejects_token`, `refuses_authority_changes_before_calling_transport`, `rebuilding_client_uses_new_transport_without_inheriting_presets`
- **H2:** `keeps_unchecked_error_envelopes_and_binary_downloads_available`, `unchecked_responses_support_caller_defined_failure_judgment`, `buffered_response_can_be_decoded_without_changing_its_wire_text`, `buffered_http_response_preserves_status_repeated_headers_and_binary_body`
- **H3:** `multipart_upload_preserves_multiple_binary_files_and_uses_the_declared_boundary`, `streaming_multipart_upload_sends_two_binary_files_and_token_via_http`
- **H4:** `default_http_transport_yields_download_chunks_before_eof`, `streaming_download_checks_expired_tokens_without_losing_binary_bytes`; [`kernel/stream.rs`](../src/kernel/stream.rs) `writes_streamed_download_to_file_without_changing_bytes`, `dropping_response_releases_the_unread_body`.
- **H5:** `configured_retry_matches_upstream_get_500_and_stops_at_the_budget`, `status_method_rules_require_both_a_match_and_write_opt_in`, `transport_error_rules_filter_methods_and_require_write_opt_in`, `body_policy_preserves_its_budget_across_credential_replacement`
- **H6:** `generic_requests_send_the_selected_method_and_body_encoding`, `injected_transport_exposes_metadata_and_writes_caller_logs`

| PHP method | Rust entry or difference | Evidence |
| --- | --- | --- |
| `AccessTokenAwareClient::__construct` | `ApiClient::new`, `with_token`, `with_transport`. Built-in checked results or explicit unchecked results replace the constructor's `throw` and failure-judge options. | H1, H2, M5 |
| `AccessTokenAwareClient::withAccessToken` | `ApiClient::with_token` supports a provider and a specific query key. | H1 |
| `AccessTokenAwareClient::request` | `execute`, `execute_unchecked`, `execute_stream`, or `upload` depending on error and body handling. | H1–H4 |
| `AccessTokenAwareClient::__call` | Use explicit `RequestOptions` or typed `ApiClient` methods; no dynamic method forwarding. | H1, H3 |
| `AccessTokenAwareClient::createMockClient` | Inject a `Transport`; see the shared mock trait. | H1 |
| `AccessTokenExpiredRetryStrategy::withAccessToken` | Token-aware `ApiClient` with an injectable `TokenProvider`. | H1 |
| `AccessTokenExpiredRetryStrategy::decideUsing` | `retry_using` for transient policy. Credential replays are deliberately tied to explicit WeChat rejection. | H5 |
| `AccessTokenExpiredRetryStrategy::shouldRetry` | Internal credential checks and configurable transient policy. No public predicate or inspection object. | H1, H5 |
| `HttpClientMethods::get` | `ApiClient::get` or `execute(Method::GET, ...)`. | H1, M2 |
| `HttpClientMethods::post` | `execute(Method::POST, RequestOptions::form/body(...))` for form/raw POST. | H1, H6 |
| `HttpClientMethods::postJson` | `ApiClient::post` or `execute` with `RequestOptions::json`. | M3, H1 |
| `HttpClientMethods::postXml` | `execute(Method::POST, RequestOptions::xml(...))` or explicit XML bytes. | H6 |
| `HttpClientMethods::patch` | `execute(Method::PATCH, RequestOptions::form/body(...))`. | H6 |
| `HttpClientMethods::patchJson` | `execute(Method::PATCH, RequestOptions::json(...))`. | H6 |
| `HttpClientMethods::put` | `execute(Method::PUT, ...)`; caller selects encoding. | H5 (method and body) |
| `HttpClientMethods::delete` | `execute(Method::DELETE, ...)`; caller supplies query/body explicitly. | H6 |
| `RequestWithPresets::setPresets` | `ApiClient::with_preset` for default query values. Default transport headers can be set in a `Transport`; body presets are caller-owned. | H1 (query override) |
| `RequestWithPresets::withHeader`, `withHeaders` | Chain `RequestOptions::header` per request. | H1 (typed body header) |
| `RequestWithPresets::with` | Explicit `RequestOptions::query`, `form`, `json` or `body`. | H1, M3 |
| `RequestWithPresets::withFile` | `ApiClient::upload` with a streamed file/part or build a buffered `Multipart::file`. | H3 |
| `RequestWithPresets::withFileContents` | Supply bytes to `Multipart::file`. | H3 |
| `RequestWithPresets::withFiles` | Chain `Multipart::file` for each file and send the form with `RequestOptions::multipart`; for streaming, chain `reqwest::multipart::Form::file` and send with `ApiClient::upload` and `UploadBody::Multipart`. | H3 (buffered transport and streamed loopback HTTP: two binary file parts in one request, with distinct field names, filenames, media types and exact bytes) |
| `RequestWithPresets::mergeThenResetPrepends` | Request options are passed by value; client query presets remain immutable per call. | H1 |
| `RequestWithPresets::handleMagicWithCall` | Set the final wire field name explicitly in `RequestOptions` or the serialized request type. | H6 (the caller uses `sub_appid` as the final key; the actual PATCH JSON contains that exact name). |
| `RequestUtil::mergeDefaultRetryOptions` | `RetryOptions { …, ..Default::default() }`. | H5 and [backoff tests](../src/kernel/retry.rs) |
| `RequestUtil::formatDefaultOptions` | Use typed options, origin and custom `Transport`; no Symfony option bag. | H1 |
| `RequestUtil::formatOptions` | Callers select `query`, `json`, `xml`, `form` or raw `body`. | H1, H3, M3 |
| `RequestUtil::formatBody` | Typed serializers set content type. Supply an empty JSON object if the endpoint expects `{}`; a Rust array is serialized as `[]`. | M3, H3 |
| `RequestUtil::createDefaultServerRequest` | Framework-provided `http::Request`. | Webhook doctest |
| `RetryableClient::retry` | `ApiClient::retry`; see [retry behavior](upstream.md#retry-behavior). | H5 |
| `RetryableClient::retryUsing` | `ApiClient::retry_using`. | H5 |
| `ScopingHttpClient::__construct` | `ApiClient::new` / product transport builders. One HTTPS origin and path scope. | H1 |
| `ScopingHttpClient::request` | `ApiClient::execute` or `Transport::send`; no redirect following by the default transport. | H1, H2 |
| `ScopingHttpClient::stream` | `ApiClient::execute_stream`; use Rust futures for multiple requests. | H4 |
| `ScopingHttpClient::reset` | Recreate `ApiClient` to reset client configuration and inject a new `Transport` to replace transport state. `ApiClient::new` alone reuses the default transport. Upstream delegates reset to its inner transport and retains the wrapper's defaults. | H1 ([`rebuilding_client_uses_new_transport_without_inheriting_presets`](../src/kernel/client.rs): after rebuilding, only the new transport receives the request, with its explicit query and no old preset) |
| `ScopingHttpClient::setLogger` | Wrap the transport, give the wrapper a caller-owned log sink, and inject it with `ApiClient::with_transport`. | H6 ([`injected_transport_exposes_metadata_and_writes_caller_logs`](../src/kernel/client.rs): the sink receives exactly `POST 202` and `GET 404` without the credential-bearing query) |
| `Response::__construct` | Custom transports construct `HttpResponse` / `StreamingResponse`; the client produces checked or unchecked `ApiResponse`. | H2, H4 |
| `Response::throw`, `throwOnFailure` | `ApiClient::execute` / `ApiResponse::ensure_success`, returning `Result`. | H2, M5 |
| `Response::quietly` | `ApiClient::execute_unchecked` / `execute_stream_unchecked`. | H2, M5 |
| `Response::judgeFailureUsing` | Decode the result of `ApiClient::execute_unchecked` and apply caller policy. No mutable callback on a response. | H2 ([`unchecked_responses_support_caller_defined_failure_judgment`](../src/kernel/client.rs): both responses have HTTP 200 and `errcode: 0`; the caller's policy rejects only the one with `outcome: "rejected"`) |
| `Response::isSuccessful`, `isFailed` | `ApiResponse::ensure_success().is_ok()` / `.is_err()`. Rust requires 2xx and checks applicable protocol error envelopes. | H2, M5 |
| `Response::toArray` | `ApiResponse::json::<Value>()` or `xml::<T>()`, chosen explicitly by the caller. | H2 (both formats decoded from fixture responses) |
| `Response::toJson`, `__toString` | Use Serde to reserialize decoded values, or `text` for the original UTF-8. No implicit body conversion. | H2 (JSON and XML reserialize as JSON; `text` preserves original whitespace and Unicode and rejects binary data that is not UTF-8) |
| `Response::toStream` | `execute_stream[_unchecked]` then `into_http` or `next_chunk`. | H4 |
| `Response::toDataUrl` | `ApiResponse::data_url`; assumes `application/octet-stream` when content type is absent. | H2 |
| `Response::toPsrResponse` | `ApiResponse::into_http`, `HttpResponse::into_http`, or `StreamingResponse::into_http`. | H2, H4 |
| `Response::saveAs` | `StreamingResponse::write_to` with a caller-opened file or `tokio::fs::write` with `ApiResponse::bytes`. | H4 (`writes_streamed_download_to_file_without_changing_bytes` checks the completed temporary file byte-for-byte across multiple binary frames) |
| `Response::offsetExists`, `offsetGet` | Decode to a `Value`, then use `get`. | H2 (explicit null versus missing) |
| `Response::offsetSet`, `offsetUnset` | `ApiResponse` is immutable; update a separate decoded value. | H2 (replace and remove fields in the decoded JSON without changing the response) |
| `Response::__call` | Typed SDK and `http` response methods replace access to standard parts of the response. | No SDK equivalent for invoking a transport's arbitrary runtime methods. |
| `Response::getStatusCode` | `ApiResponse::status` / `StreamingResponse::status`. | H2, H4 |
| `Response::getHeaders` | `ApiResponse::headers` / `StreamingResponse::headers`. | H2, H4 |
| `Response::getContent` | `ApiResponse::bytes`, `into_bytes` or `text`. | H2 |
| `Response::cancel` | Drop the pending future or streaming response. Buffered results have already been read. | H4 (dropping the streaming response releases its unread body after the first chunk) |
| `Response::getInfo` | Retain the injected `Transport` to read its recorded metadata. `ApiResponse::status` exposes the HTTP status; there is no generic transport metrics getter. | H6 ([`injected_transport_exposes_metadata_and_writes_caller_logs`](../src/kernel/client.rs): the caller reads the recorded POST/202 and GET/404 pairs and checks the same statuses on the returned responses) |
| `Response::hasHeader`, `getHeader` | `HeaderMap::contains_key` / `get_all`. | H2 |
| `Response::getHeaderLine` | Read header values and combine only when that header allows combination. No implicit comma joining. | H2 (separate values retained) |
| `Response::is` | Match the `Content-Type` header in application code; use explicit `json`/`xml` decoding. | H2 (parse parameterized JSON and XML media types from the response headers) |

## Other Kernel classes

[Sources](https://github.com/w7corp/easywechat/tree/6.20.0/src/Kernel).
Kernel contracts describe the implementations above or PHP interfaces implemented
by callers; Rust uses `Transport`, `TokenProvider`, store traits, typed responses,
and `http`/`http-body` for these seams. Exception classes map to `Result` with
`ApiError`, `CallbackError` or product-specific errors. Utility mappings below
distinguish an SDK entry from functionality owned by a Rust library or caller.

| PHP method | Rust entry or difference | Offline evidence |
| --- | --- | --- |
| `Config::__construct` | Product-specific constructors such as `Config::new` or `WorkConfig::new`. | O1, W5 |
| `Config::has`, `get`, `getMany`, `all` | Typed accessors or settings retained by the caller; no dynamic configuration map. | O1 (typed getters) |
| `Config::set`, `offsetSet`, `offsetUnset` | Typed builders on settings before construction. | M1, W5 |
| `Config::offsetExists`, `offsetGet` | Typed fields and `Option`. | O1 |
| `Config::checkMissingKeys` | Validate known required fields at the applicable constructor or protocol boundary. | O1, M7, W5, P1 |
| `Message::__construct` | Internal construction of verified `callback::Message`; use plain `Value` for application data. | O4 |
| `Message::createFromRequest`, `createFromStringContent` | `serve_http` / `decode` for verified input; use Serde or an XML parser for unsigned application data. | O4, M6, W6 |
| `Message::getOriginalContents` | Retain the original request with `webhook::read_post`; `Message` exposes decoded fields, not the wire bytes. | O4, W5, C1, S5 (raw XML bytes compared before verified decode) |
| `Message::__toString` | Serialize `Message::value` explicitly. Debug is redacted. | [Callback tests](../src/callback/tests.rs) `parses_entities_cdata_and_json_types_but_rejects_ambiguous_envelopes` (explicit serialization) |
| `Encryptor::__construct` | `callback::Encryptor::new` or `from_config`; exact receiver policy. | [Callback tests](../src/callback/tests.rs) `incoming_receiver_override_is_exact_and_does_not_change_reply_receiver` |
| `Encryptor::getToken` | Keep the token in the caller's secret configuration; `Encryptor` does not expose it. | [`invalid_configuration_and_reply_return_redacted_errors`](../src/callback/tests.rs) checks the encryptor's Debug output omits token, AES key and receiver. |
| `Encryptor::encrypt` | `callback::Encryptor::encrypt` chooses an explicit `CallbackFormat`. | [Callback tests](../src/callback/tests.rs) `xml_replies_use_signed_xml_envelope_and_keep_plain_ack` |
| `Encryptor::encryptAsXml`, `encryptAsJson` | `Encryptor::encrypt` with `Xml` or `Json`, or `EncryptedPayload::serialize`. | [Callback tests](../src/callback/tests.rs) `xml_replies_use_signed_xml_envelope_and_keep_plain_ack`, `work_bot_json_requires_empty_receiver_and_encrypts_stream_replies` |
| `Encryptor::encryptAsArray` | `Encryptor::encrypt_payload` returns typed ciphertext, signature, timestamp and nonce. | [Callback tests](../src/callback/tests.rs) `incoming_receiver_override_is_exact_and_does_not_change_reply_receiver` |
| `Encryptor::createSignature` | `callback::sorted_sha1`; convert numeric fields to the intended wire strings first. | O4, M6, W5 |
| `Encryptor::decrypt` | `Encryptor::decrypt` verifies the signature, frame and receiver. | [Callback tests](../src/callback/tests.rs) `signed_malformed_frames_fail_and_full_block_padding_is_valid`, `incoming_receiver_override_is_exact_and_does_not_change_reply_receiver` |
| `Form::__construct`, `create` | `Multipart::new` or `reqwest::multipart::Form::new`. | H3 |
| `Form::toArray`, `toOptions` | `RequestOptions::multipart`, or pass `UploadBody::Multipart` to `ApiClient::upload`; no PHP option map. | H3 |
| `File::from` | Open a file and add it as a streaming multipart part, or pass its bytes to `Multipart::file`. | H3, P6 |
| `File::fromContents`, `withContents` | `Multipart::file` or a `reqwest::multipart::Part` from bytes. No mutable file wrapper. | H3 |
| `ServerResponse::__construct`, `make` | `http::Response::new` or SDK response `.into_http()`. | H2, Webhook doctest |
| `ServerResponse::getProtocolVersion`, `withProtocolVersion` | `http::Response::version` / `version_mut`; SDK buffered responses preserve status/headers/body, not the origin's protocol version. | H2 (set and read HTTP/2 on the converted framework response) |
| `ServerResponse::getHeaders`, `hasHeader`, `getHeader`, `getHeaderLine` | `http::Response::headers`, `HeaderMap::contains_key`, `get_all`, explicit joining. | H2 |
| `ServerResponse::withHeader`, `withAddedHeader`, `withoutHeader` | `headers_mut().insert`, `append`, `remove`. | H2 (replace repeated values, append another, then remove the header) |
| `ServerResponse::getBody` | `http::Response::body` or `into_body`. | H2 (read the original binary body from the converted response), P4 |
| `ServerResponse::withBody` | `http::Response::map` replaces the body; `body_mut` can update it in place. | H2 ([`buffered_http_response_preserves_status_repeated_headers_and_binary_body`](../src/kernel/client.rs): `map` replaces the body byte-for-byte while preserving the status and both header values) |
| `ServerResponse::getStatusCode`, `withStatus` | `status()` / `status_mut()`. | H2 |
| `ServerResponse::getReasonPhrase` | `StatusCode::canonical_reason`; HTTP version and transport determine wire representation. | H2 (read the canonical phrase after updating the framework response status) |
| `ServerResponse::send`, `sendHeaders`, `sendContent`, `closeOutputBuffers` | Return an `http::Response` to the host server; no PHP process-output control. | Webhook doctest |
| `ServerResponse::__toString` | The host HTTP server serializes the response. Use typed accessors to inspect its status, headers and body. | H2 checks the converted response's wire body and header/status parts. No SDK equivalent for a raw HTTP string cast. |
| `Support\Arr::get`, `exists`, `has` | Typed fields, `HashMap::get`/`contains_key`, or `Value::pointer` for nested data. | Standard library or Serde; no SDK helper. |
| `Support\Arr::set`, `dot` | Manipulate caller-owned Rust values. | Standard library or Serde; no SDK helper for PHP dot-flattening. |
| `Support\Str::random` | SDK nonces use the OS random source. Generic random strings belong to the caller. | W2, P5 |
| `Support\Str::snakeCase` | Use explicit Serde field names or `rename_all` on request types. | Serde owns case conversion; no SDK helper. |
| `Support\UserAgent::create` | Use `RequestOptions::header` or the transport to select a user agent. No PHP/Symfony runtime user-agent format. | H4 (loopback peer checks the exact caller-supplied `User-Agent`) |
| `Support\MessageParser::parse`, `Support\Xml::parse` | Verified callback decode or typed `ApiResponse::xml`; generic XML/JSON parsing belongs to the caller. | [Callback tests](../src/callback/tests.rs) `parses_entities_cdata_and_json_types_but_rejects_ambiguous_envelopes` |
| `Support\Xml::build` | `RequestOptions::xml` or protocol-specific reply/signing methods. | P3, [callback tests](../src/callback/tests.rs) `handler_order_and_xml_reply_support_repeated_elements_and_escaping` |
| `Support\PrivateKey::__construct`, `getKey`, `getPassphrase`, `__toString` | Use an application-owned key object; `Merchant` accepts supported PEM input and does not expose private material or accept a passphrase. | P1 |
| `Support\PublicKey::__construct`, `getSerialNo`, `__toString` | `Merchant::with_platform_certificate` / `with_platform_public_key` and `PlatformCertificate` from verified retrieval. No public-key string conversion in the SDK. | P1, P7 |
| `Support\AesCbc::encrypt`, `decrypt` | Internal CBC primitives; use MiniApp decrypt for session data or `callback::Encryptor` for WeChat callback framing. No generic CBC SDK method. | M4, W5 |
| `Support\AesEcb::encrypt`, `decrypt` | Internal legacy refund decryption only. Use external primitives if needed; SDK does not expose generic ECB. | P4 |
| `Support\AesGcm::encrypt`, `decrypt` | `Merchant::decrypt_resource` and protocol-level AES-GCM consumers. No generic GCM encryption API. | P4, P7 |
| `Support\Pkcs7::padding`, `unpadding` | Per-protocol padding in the callback and MiniApp decryptors; no generic padding SDK API. | M4, [callback frame tests](../src/callback/tests.rs) |
| `Exceptions\HttpException::__construct` | Typed `ApiError::HttpStatus` / `WeChat`, retaining status or error code with redacted body data. | H2, M7 |
