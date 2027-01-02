# Sealing the keyring with AWS KMS

kelso keeps its most important keys in one file, the keyring. By default that is a plain file that only the service's user can
read. If you run kelso on AWS, a KMS key can seal it: then a copy of the file opens only for a machine that may use that key.
You don't need this to run kelso, and you can go back at any time. Today it works for the gateway, not for the broker.

## What it protects, and what not

| Somebody has | Plain file | Sealed file |
|---|---|---|
| a copy of the disk, a snapshot, or a backup of the state directory | the keys | nothing without your KMS key |
| that, and a copy of the database | everything in it | only encrypted data |
| control of the running machine | everything | **everything**: the keys are in memory, and the machine may use the KMS key |
| a copy of the plain file from before | the keys | the same keys, as long as they are in use (step 7) |
| your keyring export and your recovery key | the keys | the keys: recovery works without KMS |

Whoever administers your AWS account can change who may use the key, and can disable it.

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

   kelso uses the machine's role only. It reads no access key from a variable or a file.
3. Require version 2 of the instance metadata service (`HttpTokens=required`). If the gateway runs in a container with a network
   of its own, [Amazon advises a hop limit of 2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html).
4. Make sure you have a [recovery key and an export](../design/16-operations.md#backups-in-r2).
5. Seal the keyring. The gateway may go on running:

   ```sh
   kelso-gateway keys seal --kms-key arn:aws:kms:REGION:ACCOUNT:key/ID
   ```

   With Docker Compose: `docker compose run --rm gateway keys seal --kms-key …`. The command checks that this machine can open
   the file again before it replaces it.
6. Restart the gateway. Its log says `opened the sealed keyring`.
7. Older copies of the plain file, in backups or freed disk blocks, still hold the same keys. Stop the gateway, run
   `kelso-gateway keys rotate-root` and `kelso-gateway identity rotate --yes`, start it, and make a new export. After that an
   older file doesn't open later copies of the database.

   Together with a database copy from before, it still opens what was in that copy and the workspaces' own keys, which these
   commands don't change. Delete the backups that hold the plain file. If somebody else may have both, follow the
   [runbook for a compromised host](../security/host-compromise.md), which rotates those keys too.

A new gateway can begin sealed: `kelso-gateway init --kms-key …`. Then no plain file ever exists.

## Who else on the machine can use the role

Every program that reaches the instance metadata service gets the role's credentials. They open nothing without the file, but
keep others away from them: run nothing else on the machine, or let your firewall pass `169.254.169.254` only for the gateway's
user.

## When KMS doesn't answer

- A running gateway goes on. It doesn't ask KMS again until its next start.
- At a start the gateway tries for two minutes and then ends, and your service manager starts it again. A host command
  tries for 15 seconds.
- If KMS refuses (the key is disabled, the role may not use it), both end at once and name KMS's error.

Disabling the key therefore doesn't stop a running gateway. Stop the gateway itself.

## Changing and leaving

- **Another KMS key:** `kelso-gateway keys seal --kms-key` with the new ARN.
- **Rotation in KMS** needs nothing from kelso. It doesn't change the keys in the keyring; `keys rotate-root` does.
- **Back to a plain file:** `kelso-gateway keys unseal`, while the KMS key still works.
- **The KMS key is lost:** restore the keyring export into a new state directory (`kelso-gateway keys restore`, with
  `--kms-key` to seal it with another key). Without an export the gateway's keys are gone, and with them every secret in its
  database.

Before you delete a KMS key, unseal the keyring or seal it with another one. AWS waits 7 to 30 days before it deletes a key; until
then you can cancel.

## Private networks

`AWS_ENDPOINT_URL_KMS` names another `https://` address for KMS, for example a FIPS or a private endpoint. `HTTPS_PROXY` applies to
KMS, never to the machine's credentials.
