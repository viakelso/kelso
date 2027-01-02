# Third-party notices

kelso is licensed under the [Apache License 2.0](LICENSE). This file lists the third-party code that is copied into
this repository, adapted or not, with its licence.

Dependencies are not copied here: `go.mod` and `web/pnpm-lock.yaml` name them. Their licences and notices ship with
every release, in `THIRD_PARTY_NOTICES.txt`, which `scripts/notices.sh` collects from the modules and packages built
into the binaries.

## shadcn/ui

- Source: <https://github.com/shadcn-ui/ui>
- Used in: `web/packages/ui/src/components/`, `web/packages/ui/src/lib.ts` and `web/packages/ui/src/theme.css`,
  adapted

```text
MIT License

Copyright (c) 2023 shadcn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## gitleaks

- Source: <https://github.com/gitleaks/gitleaks>
- Used in: `screen/detectors/secrets.go`, whose secret patterns are derived from the default rule set

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Docker's default seccomp profile

- Source: <https://github.com/moby/profiles>, `seccomp/default.json` of `seccomp/v0.2.4`
- Used in: `browser/internal/containers/seccomp/docker-default.json`, unchanged

Copyright The Moby Authors. Licensed under the Apache License 2.0, whose full text is in [LICENSE](LICENSE).

## Neko

- Source: <https://github.com/m1k1o/neko>
- Used in: `browser/image/neko-keys.patch`, a change to four of its files that carries lines of them

Copyright (C) 2020 Nurdism, 2020-2024 m1k1o & Demodesk GmbH, 2024- m1k1o. Licensed under the Apache License 2.0, whose
full text is in [LICENSE](LICENSE).

## AWS Signature Version 4 test vectors

- Source: the `aws-signing-test-suite` of <https://github.com/awslabs/aws-c-auth>
- Used in: `pkg/keywrap/awskms/awskms_test.go`, the requests and signatures of six of its cases (tests only)

Copyright Amazon.com, Inc. or its affiliates. Licensed under the Apache License 2.0, whose full text is in [LICENSE](LICENSE).

## RFC 9180 test vectors

- Source: [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) and the test vectors of its draft
  (<https://github.com/cfrg/draft-irtf-cfrg-hpke>)
- Used in: `web/packages/sdk-ts/test/vectors/rfc9180-x25519-sha256-aes256gcm.json` (tests only)

```text
Copyright (c) 2022 IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:

- Redistributions of source code must retain the above copyright notice, this list of conditions and the following
  disclaimer.
- Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
  disclaimer in the documentation and/or other materials provided with the distribution.
- Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to
  endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
