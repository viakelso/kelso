# Sealing the keyring with AWS KMS

kelso keeps its most important keys in one file, the keyring. By default that is a plain file that only the service's user can
read. If you run kelso on AWS, a KMS key can seal it: then a copy of the file opens only for a machine that may use that key.
You don't need this to run kelso, and you can go back to the plain file at any time. The steps below are for the gateway; a
[broker or a broker pool](#a-broker-or-a-broker-pool) has a keyring of its own.

**It doesn't protect a running machine.** Whoever controls the machine while kelso runs has the keys, sealed or not.

## What it protects, and what not

| Somebody has | Plain file | Sealed file |
|---|---|---|
| a copy of the disk, a snapshot, or a backup of the state directory | the keys | no key without your KMS key |
| that, and a copy of the database | everything in it | what the database holds in the clear (people, rules, the audit log), and no secret |
| control of the running machine | everything | **everything**: the keys are in memory, and the machine may use the KMS key |
| a copy of the plain file from before | the keys | the same keys, as long as they are in use (step 7) |
| your keyring export and your recovery key | the keys | the keys: recovery works without KMS |

Whoever administers your AWS account can change who may use the key, and can disable it.

Swap space and core dumps can hold keys from a program's memory. Turn both off, or encrypt the disk as well. An older copy of the file
that the same KMS key sealed also opens: sealing says who may open a copy, not which copy is the newest.

## Set it up

1. Make a symmetric key, in the region of the machine. It costs $1 a month
   ([prices](https://aws.amazon.com/kms/pricing/)); kelso asks it once for each start and host command.

   ```sh
   aws kms create-key --description "kelso gateway keyring"
   ```

   Note the `Arn`. kelso takes only the key's ARN, not an alias, because an alias can be moved to another key.
2. Give the machine a role (an EC2 instance role, an ECS task role or an EKS Pod Identity) with this policy, and nothing more on
   the key:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": ["kms:Encrypt", "kms:Decrypt"],
       "Resource": "arn:aws:kms:REGION:ACCOUNT:key/ID",
       "Condition": {"StringEquals": {"kms:EncryptionContext:kelso:role": "gateway"}}
     }]
   }
   ```

   See [which credentials kelso takes](#which-credentials-kelso-takes).
3. Require version 2 of the instance metadata service (`HttpTokens=required`). If the gateway runs in a container with a network
   of its own, [Amazon advises a hop limit of 2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html).
4. Make a recovery copy, and keep it and the [recovery key](../design/16-operations.md#backups-in-r2) away from this machine. **It is
   the only way back if the KMS key is lost:**

   ```sh
   kelso-gateway keys export --to-recovery-key --out FILE
   ```
5. Seal the keyring. The gateway may go on running:

   ```sh
   kelso-gateway keys seal --kms-key arn:aws:kms:REGION:ACCOUNT:key/ID
   ```

   With Docker Compose: `docker compose run --rm gateway keys seal --kms-key …`. It
   refuses while no export has the keys in use, and says how to make one; `--without-recovery-copy` seals all the same. It then checks
   that this machine can open the file again before it replaces it.
6. Restart the gateway. Its log says `opened the sealed keyring`.
7. Older copies of the plain file, in backups or freed disk blocks, still hold the same keys. Stop the gateway, run
   `kelso-gateway keys rotate-root` and `kelso-gateway identity rotate --yes`, start it, and make a new export. After that an
   older file doesn't open later copies of the database.

   Together with a database copy from before, it still opens what was in that copy and the workspaces' own keys, which these
   commands don't change. Delete the backups that hold the plain file. If somebody else may have both, follow the
   [runbook for a compromised host](../security/host-compromise.md), which rotates those keys too.

A new gateway can begin sealed: `kelso-gateway init --kms-key …`. Then no plain file ever exists. Make the recovery key and an export
once the owner has signed in: until then the KMS key is the only way in. The installer has no option for this; seal after it.

## A broker or a broker pool

A broker's keyring opens the credentials stored on it, and a pool's keyring those of all its stores. It is set up like the
gateway's, with these differences:

1. Use **another KMS key and another role** than the gateway's, with `"kms:EncryptionContext:kelso:role": "broker"` in the policy. If
   both run on one machine they share its role, and the gateway's user can then ask KMS for the broker's key too; it still has to
   get the broker's file.
2. Stop the broker or the pool, seal as its user or as root, and start it again:

   ```sh
   kelso-broker keys seal --without-recovery-copy --kms-key arn:aws:kms:REGION:ACCOUNT:key/ID
   ```

   For a pool, name the pool's folder with `--state-dir`. Its stores have no keyrings of their own, so a start of the pool asks KMS
   once, however many stores it has.
3. A new one can begin sealed: `kelso-broker join --kms-key …` or `kelso-broker pool setup --kms-key …`. The KMS key is tried
   before the join token is used.

What is different from the gateway:

- **There is no recovery copy.** A broker can't export its keys, so `keys seal` wants `--without-recovery-copy`. A copy of the
  folder works only together with the KMS key. If that key is lost, the host needs a new broker, and every account has to be
  connected again.
- **The identity file is sealed with it,** and those of a pool's stores. So whoever has a copy of the folder can't [connect as
  that broker](../design/04-threat-model.md#tb2--tb3-gateway-to-broker) either. `status` still says who the broker is, without
  asking KMS. If `keys seal` stops after the keyring, by a full disk or a power cut, the broker still starts: run the command
  again to seal the rest.
- **Make a new backup of the keyring after sealing.** Sealed identity files open only with the keyring of that time or a later one.
  With an older keyring beside them, the broker or the pool doesn't start and says so: bring the newer keyring back. Without one,
  the broker, or every store of the pool, has lost its identity for good.
- **Older copies of the plain files** still open the credentials stored until then, and connect as the broker. Delete them once the
  new backup is made. If somebody else may have one, revoke the broker, end those credentials at their services and connect the
  accounts again.

## Which credentials kelso takes

In this order:

1. `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with `AWS_SESSION_TOKEN` for a temporary key. Use them only where the machine can't
   have a role. An access key that lies beside the keyring, in an environment file on the same disk or in the same backup, opens it
   for whoever copies both, and the seal protects nothing. A temporary key must still be valid at the next start.
2. The address a container service gives (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or `_FULL_URI`): ECS, and EKS Pod Identity.
3. The role of the EC2 instance, from the metadata service with session tokens (IMDSv2).

Not supported:

- IMDSv1;
- the files and profiles of the AWS command line (`~/.aws`), `credential_process`, and single sign-on;
- web identity tokens, so EKS "IAM roles for service accounts": use EKS Pod Identity;
- taking on another role (`AssumeRole`). A key in another account works if its policy allows this machine's role;
- key aliases, asymmetric keys, and key stores of other clouds.

## Who else on the machine can use the role

Every program that reaches the instance metadata service gets the role's credentials. They open nothing without the file, but
keep others away from them: run nothing else on the machine, or let your firewall pass `169.254.169.254` only for the users of
the gateway and the broker.

## Where to put variables

A binary install reads `etc/gateway/gateway.env` or `etc/broker/broker.env`, both for the service and for host commands. From
them, host commands take `AWS_ENDPOINT_URL_KMS` and the three access key variables, unless your shell sets them. Others, such as
`HTTPS_PROXY`, have to be in your shell too. With Docker Compose, set them for the `gateway` or `broker` service.

## Know it in time

A running gateway, broker or pool doesn't ask KMS again, so it doesn't notice that its key was disabled or will be deleted. You
would find out at the next start. [Set an
alarm](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys-creating-cloudwatch-alarm.html) for the key. Before an
upgrade, the installer checks that the keyring still opens while the old gateway runs, where it also checks the database.

## When KMS doesn't answer

- A running gateway, broker or pool goes on. It doesn't ask KMS again until its next start.
- At a start it tries for two minutes and then ends, and your service manager starts it again. A host command
  tries for 15 seconds.
- If KMS refuses (the key is disabled, the role may not use it), both end at once and name KMS's error.

Disabling the key therefore doesn't stop a running program. Stop the program itself.

## Changing and leaving

The same commands exist as `kelso-broker keys …`, for a stopped broker.

If `keys seal` or `keys unseal` is cut short, by a full disk or a power cut, the keyring is as it was before and opens. Run the command
again: that also removes a half-written file, which after an unseal can hold the keys in the clear.

- **Another KMS key:** `kelso-gateway keys seal --kms-key` with the new ARN. Backups of the file from before still need the old
  key.
- **Rotation in KMS** needs nothing from kelso. It doesn't change the keys in the keyring; `keys rotate-root` does.
- **Back to a plain file:** `kelso-gateway keys unseal`, while the KMS key still works. On a broker or a pool it makes the identity
  files plain too. The keyring keeps the key that sealed them, so that a store brought back from a backup of the sealed time still
  opens.
- **The KMS key is lost:** stop the gateway, move `keyring.json` in the state directory aside, and restore the export in its place
  (`kelso-gateway keys restore --from FILE`, with `--kms-key` to seal it with another key). On a new machine the [rest of the
  state directory](../design/16-operations.md#backups-in-r2) is needed too. Without an export the gateway's keys are gone, and
  with them every secret in its database.
- **An older release** can't read a sealed file: run `keys unseal` before you go back to one. A broker or a pool that was sealed
  can't go back to a release that doesn't know sealed identity files, not even unsealed: its keyring has a key that such a release
  refuses.

Before you delete a KMS key, unseal the keyring or seal it with another one, and keep the old key until no backup of the file
that it sealed is left. AWS waits 7 to 30 days before it deletes a key; until
then you can cancel.

## Private networks

`AWS_ENDPOINT_URL_KMS` names another `https://` address for KMS, for example a FIPS or a private endpoint. `HTTPS_PROXY` applies to
KMS, never to the machine's credentials.
