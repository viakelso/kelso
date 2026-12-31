# ADR-0067: Keep an audit entry's content apart from its evidence

- Status: proposed; the readers and the entry in two parts are built
- Date: 2026-12-31
- Deciders: owner, maintainers
- Related: [12 Audit log](../design/12-audit-log.md#deleting-content-while-the-evidence-stays) (the design), [40 Whose
  OAuth app, and for whom](../design/40-oauth-app-use.md#what-may-stay-afterwards), [06
  Receipts](../design/06-broker-protocol-and-grants.md#receipts), [ADR-0013](0013-audit-log-chain-merkle-witness.md),
  [ADR-0065](0065-oauth-app-and-consumer.md)

## Context

When an authorization ends, content from the service must go and operational data may stay (ADR-0065). An audit entry is
one body under one commitment, so today it can only go whole. Reconciliation needs the entry's grants, call, operation,
connection and outcome. Without them every receipt of the connection is a finding, and a call that a gateway hides looks
like a deleted one.

The broker's receipts are signed and chained on another host. They hold plain hashes of the request and the answer, and
the account's id. A plain hash lets anyone confirm a guess.

An entry or a receipt can't be split after it was written.

## Decision

Two formats, before the first stable release:

1. **An entry has two parts.** The first holds what may stay and a salted commitment to the second, the content. The
   chain is computed over the first, as today. The content's salt goes with the content.
2. **What stays is a list of single members.** It starts with what is shown of others' personal connections and what
   reconciliation reads. What isn't listed is content, hosts included.
3. **A receipt holds one salted commitment** instead of the hash of the request, the hash of the answer, the account's id
   and the hosts of a file step. The broker hands the salt and the values to the gateway and keeps neither; the gateway
   stores them in the entry's content. A poll's receipt has no commitment and says only whether it was empty.
4. **An entry that names a receipt with a commitment must have its content,** or a record of the deletion must follow.
   Checks name deleted content as that: not as fine, and not as a mismatch.

The deletion is built later. The design lists what it has to fulfil. A service that demands such a deletion is not
switched on before nothing derived from content is left behind, at the broker too.

## Consequences

- After a deletion the log still proves which calls ran, of which operation, for whom and how they ended.
- Lost with the content: comparing a file's bytes and hosts with the receipt, and proving what an approval said.
- The broker's log alone no longer shows the account or where a file went, and can't confirm a known request or document,
  also when nothing was deleted.
- Receipts from before, and the broker's change log, keep their hashes. While they do, a deletion isn't complete.
- A batch of approvals has one signature. For a connection whose content will have to go, a batch holds only its
  approvals; for others the evidence of the whole batch is lost.
- Older CLIs don't read new exports and new receipts. The CLI is updated first.
- **Accepted:** earlier exports, copies at a sink, and backups until they run out still hold the content.
- **Accepted:** a gateway that lies can delete content to avoid the comparison of a file. The deletion is in the log.

## Alternatives considered

- **Delete the whole body** and say that reconciliation is lost for these calls. Less work, but it loses what may stay,
  and whoever may end an authorization could remove the traces of its use. The broker's receipts would keep their hashes
  all the same. It stays the way for old entries.
- **Delete the whole body and repeat the operational part in a new entry.** It works for old entries too and needs no
  new format. But the repeated part is what the gateway says at the time of the deletion, not what it committed to when
  the call ran, and the members have to be sorted all the same.
- **Split the entry and leave the receipts.** Reconciliation would work, but unsalted hashes and the account's id would
  stay at the broker for as long as its log does.
- **Keep the values at the broker and delete them there on an order.** Brokers are offline for weeks, and each deletion
  would need an answer, repeats and a record on both sides. Rejected.
- **Encrypt each connection's content with a key of its own, and destroy the key.** It would reach backups that don't
  hold the key. But the commitment in the entry still needs a salt, and the keys lie in the same database and the same
  backups. It can be added later without a change of the format.
- **Leave content out of the log altogether.** Nobody could then see what a call did, or prove what was approved.
  Rejected.
- **Sign a batch as a list of hashes,** so that one approval's evidence can go alone. It changes a public format and
  every place that signs or verifies, for a case that a rule for batches covers.
