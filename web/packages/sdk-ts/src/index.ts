// @kelso/sdk-ts: the TypeScript client of the public API (22 Shared open UI packages). Types are generated from
// api/openapi/kelso.v1.yaml by openapi-typescript (`make generate`); import them from here, never from src/gen.
export type { components, operations, paths } from "./gen/kelso.v1";

import type { components } from "./gen/kelso.v1";

/** RFC 9457 problem details with kelso's stable code (api/problem). */
export type Problem = components["schemas"]["Problem"];

/** Every stable error code (api/problem registry). */
export type ErrorCode = components["schemas"]["ErrorCode"];

/** The media type of problem responses. */
export const problemContentType = "application/problem+json";

export { Api, routes, type OperationID, type Schemas } from "./api";
export * as b64url from "./b64url";
export * as brokerkey from "./brokerkey";
export * as cbor from "./cbor";
export * as connstatement from "./connstatement";
export { ApiError, Client, clientHeader, clientHeaderValue, NoKeyError, pathOf, requestOf, targetOf, type ClientOptions, type Request, type StepUpInfo, type StepUpSigner } from "./client";
export * as display from "./display";
export * as dpop from "./dpop";
export * as gatewayid from "./gatewayid";
export * as hpke from "./hpke";
export * as keystore from "./keystore";
export { canonicalize, type JSONValue } from "./jcs";
export * as recovery from "./recovery";
export * as statement from "./statement";
export * as stepup from "./stepup";
export * as tlog from "./tlog";
export * as webauthn from "./webauthn";

export { answerBind, answerWords, checkServiceStatement, selectedAnswers, type ServiceAnswers } from "./service-questions";
