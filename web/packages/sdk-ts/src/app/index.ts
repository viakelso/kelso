// @kelso/sdk-ts/app: the pieces a registered app needs outside a browser (Node 22+): private_key_jwt client
// assertions, DPoP with a key store that survives restarts, the authorization code flow with PKCE, refresh, and a
// subscription consumer with cursors and acks (05 Registered apps; 23 Events and watches). It uses WebCrypto and
// fetch; keystore.ts also uses node:fs, so the web admin never imports this entry point.

export { assertionType, clientAssertion, clientJWKS, generateClientKey, importClientKey, maxAssertionLifetime, type AssertionInput, type ClientKey, type PrivateJWK, type PublicJWK } from "./assertion";
export { fileKeyStore, generateStoredKey, importStoredKey, isStoredKey, memoryKeyStore, type DPoPKeyStore, type StoredKey } from "./keystore";
export { AppClient, constantTimeEqual, memoryTokenStore, OAuthError, readCapped, type AppClientOptions, type AuthorizationRequest, type RequestOptions, type TokenStore, type Tokens } from "./oauth";
export { isFatal, MaxSSEEvent, SeenEvents, SSEParser, StreamReplacedError, Subscription, type ConsumerOptions, type Delivery, type Event, type EventPage, type Handler, type SSEMessage } from "./subscription";
export { ApiError } from "../client";
