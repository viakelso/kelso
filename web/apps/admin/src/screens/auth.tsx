// Sign-in and enrolment (22 Screens: Sign-in and enrolment). The gateway is the relying party; the page only relays
// the ceremony. First run and recovery use a single-use enrol code printed on the gateway host. With the workspace's
// identity provider (ADR-0026) a person signs in there instead, and an enrol code links the code's member
// to their identity there (kelso-gateway init --upstream, or recovery): the page sends the browser to the provider,
// which comes back signed in.

import { Alert, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Input } from "@kelso/ui";
import { ApiError } from "@kelso/sdk-ts";
import { useState } from "react";

import { Link, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert } from "../lib/ui";
import { useAction } from "../lib/use-async";

/** ProviderError explains a provider sign-in that couldn't begin; a gateway without a provider answers not_found. */
function ProviderError({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.code === "not_found") {
    return <Alert variant="destructive">This gateway has no identity provider set up. Sign in with a passkey, or ask an owner to set one up.</Alert>;
  }
  return <ErrorAlert error={error} />;
}

/** Or separates two ways to do the same thing. */
function Or() {
  return (
    <div className="flex items-center gap-3 text-xs text-muted-foreground" aria-hidden="true">
      <span className="h-px grow bg-border" />
      or
      <span className="h-px grow bg-border" />
    </div>
  );
}

export function SignIn() {
  const { signIn, enrol, signInUpstream, signOutUnconfirmed } = useSession();
  const { loc, navigate } = useRouter();
  // init and `admin enrol-code` send the owner to <origin>/enrol; once signed in, Home says what comes next.
  const leaveEnrol = () => {
    if (loc.path === "/enrol") navigate("/", { replace: true });
  };
  const sign = useAction(async () => {
    await signIn();
    leaveEnrol();
  });
  const provider = useAction(() => signInUpstream());
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [device, setDevice] = useState("");
  const doEnrol = useAction(async () => {
    await enrol(code.trim(), name.trim(), device.trim());
    setCode("");
    leaveEnrol();
  });
  const link = useAction(() => signInUpstream(code.trim()));
  const busy = sign.busy || provider.busy;
  // /enrol is where the installer and admin enrol-code send the holder of a code: it asks for that alone. It says the same
  // to everybody, so nobody learns from it whether somebody has enrolled here.
  const enrolling = loc.path === "/enrol";
  const [linking, setLinking] = useState(false);
  return (
    <div className="mx-auto flex max-w-md flex-col gap-4 pt-4 sm:pt-10">
      {signOutUnconfirmed ? (
        <Alert variant="warning">
          You are signed out in this browser, but the gateway did not confirm it. The session may stay open there until it expires. To end it now, sign in again and choose Sign out everywhere on the Account page.
        </Alert>
      ) : null}
      {enrolling ? null : <Card>
        <CardHeader>
          <CardTitle>
            <span className="text-2xl">Sign in</span>
          </CardTitle>
          <CardDescription>Use a passkey you registered with this gateway, or sign in with the workspace's identity provider if it has one.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <ErrorAlert error={sign.error} />
          <ProviderError error={provider.error} />
        </CardContent>
        <CardFooter className="flex flex-col gap-3">
          <Button size="lg" className="w-full" onClick={() => void sign.run()} disabled={busy}>
            {sign.busy ? "Waiting for your passkey…" : "Sign in with a passkey"}
          </Button>
          <Or />
          <Button size="lg" variant="outline" className="w-full" onClick={() => void provider.run()} disabled={busy}>
            {provider.busy ? "Going to your provider…" : "Sign in with your identity provider"}
          </Button>
        </CardFooter>
      </Card>}
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void doEnrol.run();
          }}
        >
          <CardHeader>
            <CardTitle>{enrolling ? <span className="text-2xl">Use your enrol code</span> : "Use an enrol code"}</CardTitle>
            {enrolling ? <CardDescription>Enter the code that the installer or <Code>kelso-gateway admin enrol-code</Code> printed. It works once, for 10 minutes; that command gives a new one. Your browser then makes a passkey, with which you sign in from now on. If you sign in at an identity provider here, choose that below instead: no passkey is made then.</CardDescription> : <CardDescription>
              First run or recovery: run <Code>kelso-gateway admin enrol-code</Code> on the gateway host (as root on a root install: <Code>sudo</Code>; with Docker Compose, in the install folder: <Code>./kelso-gateway admin enrol-code</Code>) and enter the code it prints. The code works once, for 10
              minutes: register a passkey with it, or link your account at the identity provider.
            </CardDescription>}
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Field label="Enrol code" htmlFor="enrol-code">
              <Input id="enrol-code" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" autoCapitalize="off" spellCheck={false} required />
            </Field>
            <Field label="Your name (optional)" htmlFor="enrol-name">
              <Input id="enrol-name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" maxLength={64} />
            </Field>
            <Field label="Passkey name (optional)" htmlFor="enrol-device" hint="For example the device or security key, so you can tell your passkeys apart.">
              <Input id="enrol-device" value={device} onChange={(e) => setDevice(e.target.value)} maxLength={64} />
            </Field>
            <ErrorAlert error={doEnrol.error} />
            <ProviderError error={link.error} />
          </CardContent>
          <CardFooter className="flex flex-col gap-3">
            <Button type="submit" variant={enrolling ? "default" : "outline"} className="w-full" disabled={doEnrol.busy || link.busy || code.trim() === ""}>
              {doEnrol.busy ? "Waiting for your passkey…" : "Register passkey and sign in"}
            </Button>
            {enrolling && !linking ? <p className="flex flex-wrap justify-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
              <Button type="button" variant="link" size="sm" onClick={() => setLinking(true)}>Use the code at an identity provider</Button>
              <Button asChild variant="link" size="sm"><Link to="/">Sign in instead</Link></Button>
            </p> : <><Or />
            <Button type="button" variant="outline" className="w-full" onClick={() => void link.run()} disabled={doEnrol.busy || link.busy || code.trim() === ""}>
              {link.busy ? "Going to your provider…" : "Link your identity provider account"}
            </Button>
            <p className="text-xs text-muted-foreground">Linking uses the code instead of a passkey: you sign in at the provider, and from then on sign in there.</p></>}
          </CardFooter>
        </form>
      </Card>
    </div>
  );
}
