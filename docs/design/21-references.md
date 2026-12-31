# 21. References

Primary sources the design relies on. Status notes are as of 2026-12.

## Standards: OAuth, identity, tokens

- OAuth 2.1 (Internet-Draft, not yet an RFC in 2026-12): <https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/>
- RFC 9700, Best Current Practice for OAuth 2.0 Security: <https://www.rfc-editor.org/rfc/rfc9700>
- RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP): <https://www.rfc-editor.org/rfc/rfc9449>
- RFC 8693, OAuth 2.0 Token Exchange: <https://www.rfc-editor.org/rfc/rfc8693>
- RFC 8628, OAuth 2.0 Device Authorization Grant: <https://www.rfc-editor.org/rfc/rfc8628>
- RFC 9068, JWT Profile for OAuth 2.0 Access Tokens: <https://www.rfc-editor.org/rfc/rfc9068>
- RFC 9728, OAuth 2.0 Protected Resource Metadata: <https://www.rfc-editor.org/rfc/rfc9728>
- RFC 8414, OAuth 2.0 Authorization Server Metadata: <https://www.rfc-editor.org/rfc/rfc8414>
- RFC 8707, Resource Indicators for OAuth 2.0: <https://www.rfc-editor.org/rfc/rfc8707>
- RFC 9126, OAuth 2.0 Pushed Authorization Requests: <https://www.rfc-editor.org/rfc/rfc9126>
- RFC 7523, JWT Profile for OAuth 2.0 Client Authentication: <https://www.rfc-editor.org/rfc/rfc7523>
- RFC 7009 (revocation), RFC 7662 (introspection), RFC 7591 (dynamic registration): <https://www.rfc-editor.org/rfc/rfc7009>, <https://www.rfc-editor.org/rfc/rfc7662>, <https://www.rfc-editor.org/rfc/rfc7591>
- OAuth Client ID Metadata Document (Internet-Draft): <https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/>
- Web Authentication Level 3 (W3C): <https://www.w3.org/TR/webauthn-3/>
- Transaction Tokens for Agents (Internet-Draft, tracked, not implemented): <https://datatracker.ietf.org/doc/draft-oauth-transaction-tokens-for-agents/>
- AI Agent Authentication and Authorization (Internet-Draft, informational, tracked): <https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/>

## Model Context Protocol

- Specification 2026-07-28, authorization: <https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- Changelog 2026-07-28 (protocol sessions and the initialize handshake removed; capabilities in `_meta`; tasks as an extension): <https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- Specification 2026-07-28, [versions](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning),
  [Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) and
  [multi round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)
- Release announcement: <https://blog.modelcontextprotocol.io/posts/2026-07-28/>
- Earlier revision: <https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization>

## Formats and cryptography

- RFC 9052, CBOR Object Signing and Encryption (COSE) structures: <https://www.rfc-editor.org/rfc/rfc9052>
- RFC 8949, CBOR (deterministic encoding §4.2): <https://www.rfc-editor.org/rfc/rfc8949>
- RFC 8610, CDDL: <https://www.rfc-editor.org/rfc/rfc8610>
- RFC 9864, Fully-Specified Algorithms for JOSE and COSE: <https://www.rfc-editor.org/rfc/rfc9864>
- RFC 8785, JSON Canonicalization Scheme: <https://www.rfc-editor.org/rfc/rfc8785>
- RFC 9180, Hybrid Public Key Encryption: <https://www.rfc-editor.org/rfc/rfc9180>
- RFC 9421, HTTP Message Signatures (considered): <https://www.rfc-editor.org/rfc/rfc9421>
- Macaroons (Birgisson et al., NDSS 2014): <https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/>
- Biscuit (Eclipse Foundation; spec and implementation status): <https://github.com/eclipse-biscuit/biscuit>
- Go FIPS 140-3 module: <https://go.dev/doc/security/fips140>

## Transparency logs

- RFC 6962, Certificate Transparency (Merkle tree hashing): <https://www.rfc-editor.org/rfc/rfc6962>
- C2SP `tlog-checkpoint`, `signed-note`, `tlog-witness`, `tlog-cosignature`, `tlog-tiles`: <https://github.com/C2SP/C2SP>
- Transparency.dev tile-based logs and Trillian-Tessera: <https://transparency.dev/articles/tile-based-logs/>, <https://github.com/transparency-dev/tessera>
- Go checksum database design (Russ Cox, "Transparent Logs for Skeptical Clients"): <https://research.swtch.com/tlog>
- Sigstore Rekor v2 (tile-based): <https://blog.sigstore.dev/rekor-v2-ga/>

## Policy engines

- CEL and `cel-go`: <https://cel.dev>, <https://github.com/google/cel-go>
- Kubernetes ValidatingAdmissionPolicy (CEL in production): <https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/>
- Cedar: <https://www.cedarpolicy.com>, `cedar-go`: <https://github.com/cedar-policy/cedar-go>
- Open Policy Agent: <https://www.openpolicyagent.org>

## Storage, multi-tenancy, keys

- PostgreSQL row security policies (`FORCE ROW LEVEL SECURITY`, owner bypass): <https://www.postgresql.org/docs/current/ddl-rowsecurity.html>
- AWS prescriptive guidance, RLS for multi-tenant Postgres: <https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-managed-postgresql/rls.html>
- AWS, per-tenant KMS key strategy: <https://aws.amazon.com/blogs/architecture/simplify-multi-tenant-encryption-with-a-cost-conscious-aws-kms-key-strategy>
- sqlc: <https://sqlc.dev>, pgx: <https://github.com/jackc/pgx>, goose: <https://github.com/pressly/goose>

## Supply chain and engineering

- SLSA v1.2 (Build and Source tracks): <https://slsa.dev/spec/v1.2/>
- GitHub artifact attestations and reusable workflows for SLSA Build L3: <https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-and-reusable-workflows-to-achieve-slsa-v1-build-level-3>
- Sigstore threat model: <https://docs.sigstore.dev/threat-model/>
- Perfectly reproducible, verified Go toolchains: <https://go.dev/blog/rebuild>
- govulncheck: <https://go.dev/blog/govulncheck>
- Go module layout: <https://go.dev/doc/modules/layout>
- OpenSSF Scorecard: <https://scorecard.dev>; Best Practices badge: <https://www.bestpractices.dev>
- Reproducible builds, `SOURCE_DATE_EPOCH`: <https://reproducible-builds.org/docs/source-date-epoch/>

## Networking and sandboxing

- OWASP SSRF Prevention Cheat Sheet: <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- Stripe Smokescreen (egress proxy): <https://github.com/stripe/smokescreen>
- gVisor: <https://gvisor.dev>; Firecracker: <https://firecracker-microvm.github.io>
- Breaking MCP server hosting (shared-credential failure in hosted MCP): <https://blog.gitguardian.com/breaking-mcp-server-hosting/>

## Agent security and prompt injection

- Nasr, Carlini, Sitawarin, Tramèr et al., "The Attacker Moves Second" (adaptive attacks broke 12 defences): <https://arxiv.org/abs/2510.09023>
- Meta, "Agents Rule of Two": <https://ai.meta.com/blog/practical-ai-agent-security/>
- Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections": <https://arxiv.org/abs/2506.08837>
- Debenedetti et al., CaMeL: <https://arxiv.org/abs/2503.18813>
- Costa et al., FIDES (information-flow control for agents): <https://arxiv.org/abs/2505.23643>
- Hines et al., Spotlighting: <https://arxiv.org/abs/2403.14720>
- EchoLeak (CVE-2025-32711): <https://arxiv.org/abs/2509.10540>
- LLMail-Inject: <https://arxiv.org/abs/2506.09956>
- OWASP Top 10 for LLM Applications 2025, LLM01 Prompt Injection: <https://genai.owasp.org/llmrisk/llm01-prompt-injection/>
- Simon Willison, "The lethal trifecta": <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>
- gitleaks rules: <https://github.com/gitleaks/gitleaks>
- Microsoft Presidio (finding shape and evaluator): <https://github.com/microsoft/presidio>

## APIs and events

- RFC 9457, Problem Details for HTTP APIs: <https://www.rfc-editor.org/rfc/rfc9457>
- Standard Webhooks: <https://www.standardwebhooks.com>
- RateLimit header fields (IETF HTTPAPI draft): <https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/>
- RFC 9745, Deprecation header; RFC 8594, Sunset header: <https://www.rfc-editor.org/rfc/rfc9745>, <https://www.rfc-editor.org/rfc/rfc8594>
- ConnectRPC: <https://connectrpc.com>

## Agent interfaces, CLIs and tool aggregation

Read for [24](24-agent-interface.md), 2026-12. Vendor figures are the vendors' own and were not reproduced.

- MCP client best practices (progressive discovery, switch point, prompt-cache caveat): <https://modelcontextprotocol.io/docs/develop/clients/client-best-practices>
- MCP roots, deprecated as of 2026-07-28 (SEP-2577): <https://modelcontextprotocol.io/specification/2026-07-28/client/roots>
- Tool search with deferred loading (a model provider's API): <https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-search-tool>,
  and the engineering note on tool-definition size: <https://www.anthropic.com/engineering/advanced-tool-use>
- Code execution with MCP: <https://www.anthropic.com/engineering/code-execution-with-mcp>
- Code Mode, and a whole API through `search()` and `execute()`: <https://blog.cloudflare.com/code-mode/>, <https://blog.cloudflare.com/code-mode-mcp/>
- Agent Skills specification: <https://agentskills.io/specification>
- Composio: several connected accounts, aliases, explicit selection: <https://docs.composio.dev/tool-router/managing-multiple-accounts>; meta tools: <https://docs.composio.dev/reference/meta-tools>
- Arcade: MCP gateways <https://docs.arcade.dev/guides/mcp-gateways>; several accounts per provider: <https://www.arcade.dev/blog/multi-profile>
- Pipedream Connect MCP (one endpoint per app and user): <https://pipedream.com/docs/connect/mcp/developers>
- Zapier MCP, agentic and managed modes: <https://zapier.com/blog/zapier-mcp-agentic-managed-modes/>, <https://docs.zapier.com/mcp/overview/how-tools-work>
- Klavis Strata (staged discovery): <https://eu.klavis.ai/blog/introducing-strata-one-mcp-server-for-thousands-of-tools>
- MetaMCP namespaces: <https://docs.metamcp.com/en/concepts/namespaces>
- Docker MCP Gateway profiles and dynamic tools: <https://docs.docker.com/ai/mcp-catalog-and-toolkit/profiles/>, <https://docs.docker.com/ai/mcp-catalog-and-toolkit/dynamic-mcp/>
- IBM ContextForge virtual servers: <https://github.com/IBM/mcp-context-forge>
- Atlassian ACLI: <https://developer.atlassian.com/cloud/acli/guides/how-to-get-started/>
- Google Workspace CLI, commands from discovery documents: <https://www.mintlify.com/googleworkspace/cli/concepts/dynamic-discovery>
- gh, several accounts: <https://docs.github.com/en/github-cli/github-cli/using-multiple-accounts>; the switch rule for more than two accounts on a host: <https://cli.github.com/manual/gh_auth_switch>; output formatting: <https://cli.github.com/manual/gh_help_formatting>
- kubectl contexts and kubeconfig: <https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig>
- AWS CLI settings and precedence: <https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-configure.html>
- gcloud configurations: <https://docs.cloud.google.com/sdk/docs/configurations>
- 1Password CLI, several accounts: <https://developer.1password.com/docs/cli/use-multiple-accounts>
- git conditional includes (`includeIf gitdir:`; symlink and real path both matched in current versions, the real path only in 2.13.0): <https://git-scm.com/docs/git-config#_conditional_includes>
- direnv, allow before load: <https://direnv.net/man/direnv.1.html>
- HTTPie request items: <https://httpie.io/docs/cli/request-items>
- Command Line Interface Guidelines: <https://clig.dev/>
- Patterns for agent-driven CLIs: <https://www.infoq.com/articles/ai-agent-cli>; "agent-first CLIs are about reducing turns": <https://dev.to/keyboards_down/agent-first-clis-are-about-reducing-turns-not-json-3ahi>

## Rules, response shaping and API gateways

Used by [31](31-rules-and-reach.md); checked against vendor documentation or source in 2026-12 unless
31 lists it as not verified.

- Cloudflare Rules language (fields, operators, functions): <https://developers.cloudflare.com/ruleset-engine/rules-language/>
- Cloudflare API Shield schema validation and its fallthrough rule: <https://developers.cloudflare.com/api-shield/security/schema-validation/>, <https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.api_gateway.fallthrough_detected/>
- Cloudflare Transform Rules: <https://developers.cloudflare.com/rules/transform/>
- Cloudflare Sensitive Data Detection: <https://developers.cloudflare.com/waf/managed-rules/reference/sensitive-data-detection/>
- Cloudflare Access policies: <https://developers.cloudflare.com/cloudflare-one/access-controls/policies/>
- Envoy RBAC filter: <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/rbac_filter>
- Envoy external authorization: <https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter>
- OPA with Envoy: <https://www.openpolicyagent.org/docs/envoy/primer>
- Cedar and Amazon Verified Permissions: <https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/terminology.html>
- AWS IAM policy evaluation logic: <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html>
- Google AIP-157 (partial responses) and AIP-161 (field masks): <https://google.aip.dev/157>, <https://google.aip.dev/161>
- GraphQL Armor: <https://escape.tech/graphql-armor/docs/category/plugins/>
- Apollo safelisting with persisted queries: <https://www.apollographql.com/docs/graphos/routing/persisted-queries>
- Kong Response Transformer and Response Transformer Advanced: <https://developer.konghq.com/plugins/response-transformer/>, <https://developer.konghq.com/plugins/response-transformer-advanced/>
- Apigee data masking: <https://cloud.google.com/apigee/docs/api-platform/security/data-masking>
- Tyk GraphQL field-based permissions: <https://tyk.io/docs/graphql/field-based-permissions>
- Microsoft Presidio anonymizer: <https://microsoft.github.io/presidio/anonymizer/>
- Google Sensitive Data Protection transformations: <https://cloud.google.com/sensitive-data-protection/docs/transformations-reference>
- NIST SP 800-38G, format-preserving encryption (FF1): <https://csrc.nist.gov/pubs/sp/800/38/g/final>
- RFC 6238, TOTP: <https://www.rfc-editor.org/rfc/rfc6238>
- MCP tool annotations: <https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/>
- agentgateway MCP authorization: <https://agentgateway.dev/docs/standalone/latest/documentation/configuration/security/authorization/mcp-authz/>
- Docker MCP Gateway: <https://github.com/docker/mcp-gateway>
- Lasso MCP gateway: <https://github.com/lasso-security/mcp-gateway>
- GitLab metadata API: <https://docs.gitlab.com/api/metadata/>
- Jira server info (Cloud; Data Center): <https://developer.atlassian.com/cloud/jira/platform/rest/v2/api-group-server-info/>, <https://developer.atlassian.com/server/jira/platform/rest/v10004/api-group-serverinfo>; community report of `deploymentType: Server` on Data Center: <https://community.developer.atlassian.com/t/how-to-know-if-you-are-in-a-datacenter-instance-programmatically/546>
- Atlassian OAuth 2.0 (3LO) apps: <https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/>; Atlassian account API tokens: <https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/>
- Atlassian Rovo MCP server, authentication (OAuth 2.1, API tokens, service account keys; admin setting): <https://support.atlassian.com/atlassian-rovo-mcp-server/docs/authentication-and-authorization/>, <https://support.atlassian.com/atlassian-rovo-mcp-server/docs/configuring-authentication-via-api-token>, <https://developer.atlassian.com/cloud/rovo-mcp/guides/authentication-and-authorization/>
- Scoped API tokens through the `api.atlassian.com` gateway: <https://support.atlassian.com/user-management/docs/manage-api-tokens-for-service-accounts/>, <https://jira.atlassian.com/browse/JRACLOUD-94545>
- Mattermost API reference: <https://docs.mattermost.com/api>; `X-Version-Id` set in <https://github.com/mattermost/mattermost/blob/master/server/channels/web/handlers.go>

## Prior art: products and projects

| Project | What kelso takes from it |
|---|---|
| HashiCorp Vault / OpenBao | envelope encryption, transit backends, control groups as human review |
| Teleport, Tailscale, Pomerium Zero | agents and nodes that dial out; control plane vs data plane |
| Boundary, CyberArk Secretless Broker, Nango and Pipedream proxies | credential injection: the caller never holds the secret |
| Docker MCP Gateway, IBM ContextForge, agentgateway, Obot | MCP gateway shapes, plugin/hook contracts, explicit failure modes, CEL in agentgateway |
| GitHub MCP server (lockdown, sanitising) | author-based trust; normalisation of hidden text |
| Trail of Bits mcp-context-protector | tool pinning; quarantine and release of flagged responses |
| Snyk agent-scan / Invariant | toxic-flow labels on tools (untrusted content, private data, public sink) |
| AWS Bedrock Guardrails | random per-request tag suffixes around untrusted input |
| GitLab | public stewardship pledge |
| Certificate Transparency, Go checksum DB, Sigstore | witnessed logs and release transparency |
