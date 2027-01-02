import type { Schemas } from "@kelso/sdk-ts";
import { Alert } from "@kelso/ui";

/** lacksSlot reports whether the connection gets this credential slot only with the update to its connector's present version. */
export const lacksSlot = (c: Pick<Schemas["Connection"], "update_first">, slot: string): boolean => !!c.update_first?.slots.includes(slot);

/** UpdateFirst stands where a connection from an older connector version can't do something yet, with the way to the update. */
export function UpdateFirst() {
  return (
    <Alert data-testid="update-first">
      Update the connector first: this connection is from before its connector had this.{" "}
      <a href="#connector-updates" className="font-medium underline underline-offset-2">
        Go to Connector updates
      </a>
    </Alert>
  );
}
