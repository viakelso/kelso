# Sealing the keyring with AWS KMS

kelso keeps its most important keys in one file, the keyring. By default that is a plain file that only the service's user can
read. If you run kelso on AWS, a KMS key can seal it: then a copy of the file opens only for a machine that may use that key.
You don't need this to run kelso, and you can go back at any time. The steps below are for the gateway; a
[broker or a broker pool](#a-broker-or-a-broker-pool) has a keyring of its own.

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

## A broker or a broker pool

A broker's keyring opens the credentials stored on it, and a pool's keyring those of all its stores. It is set up like the
gateway's, with these differences:

1. Use **another KMS key and another role** than the gateway's, with `"kms:EncryptionContext:kelso:role": "broker"` in the policy. If
   both run on one machine they share its role, and the gateway's user can then ask KMS for the broker's key too; it still has to
   get the broker's file.
2. Stop the broker or the pool, seal as its user or as root, and start it again:

   ```sh
   kelso-broker keys seal --kms-key arn:aws:kms:REGION:ACCOUNT:key/ID
   ```

   For a pool, name the pool's folder with `--state-dir`. Its stores have no keyrings of their own, so a start of the pool asks KMS
   once, however many stores it has.
3. A new one can begin sealed: `kelso-broker join --kms-key …` or `kelso-broker pool setup --kms-key …`. The KMS key is tried
   before the join token is used.

What is different from the gateway:

- **There is no export.** A copy of the folder works only together with the KMS key. If that key is lost, the host needs
  a new broker, and every account has to be connected again.
- **The identity file is sealed with it,** and those of a pool's stores. So whoever has a copy of the folder can't
  [connect as that broker](../design/04-threat-model.md#tb2--tb3-gateway-to-broker) either. `status` still says who the broker is,
  without asking KMS. After `keys unseal` the identity file needs the keyring beside it.
- **Older copies of the plain files** still open the credentials stored until then, and connect as the broker. Delete them. If
  somebody else may have one, revoke the broker, end those credentials at their services and connect the accounts again.
- **A destroyed credential** is destroyed at once, also while KMS is away. An older copy of a pool's folder still opens what it held,
  for whoever may use the KMS key. So [keep a pool's keyring out of its stores' backup](../design/37-managed-workspaces.md#after-a-restore),
  sealed or not.

## Who else on the machine can use the role

Every program that reaches the instance metadata service gets the role's credentials. They open nothing without the file, but
keep others away from them: run nothing else on the machine, or let your firewall pass `169.254.169.254` only for the users of
the gateway and the broker.

## When KMS doesn't answer

- A running gateway, broker or pool goes on. It doesn't ask KMS again until its next start.
- At a start it tries for two minutes and then ends, and your service manager starts it again. A host command
  tries for 15 seconds.
- If KMS refuses (the key is disabled, the role may not use it), both end at once and name KMS's error.

Disabling the key therefore doesn't stop a running program. Stop the program itself.

## Changing and leaving

The same commands exist as `kelso-broker keys …`, for a stopped broker.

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
