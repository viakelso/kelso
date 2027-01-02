// The sample's options from the info.json of the fake gateway (conformance/managed/README.md). For tests: a real product
// has its own two keys, and their private halves never leave its server or its secret store.

import { readFileSync } from "node:fs";

import { importClientKey, type PrivateJWK } from "../src/app";
import { createDPoPKey } from "../src/dpop";
import { Product, type ProductOptions, type Store } from "./managed-product";

interface Info {
  gateway: string;
  client_id: string;
  manage_key: PrivateJWK;
  act_key: PrivateJWK;
  return_url: string;
}

export async function productFromInfo(file: string, store: Store, more: Partial<ProductOptions> = {}): Promise<Product> {
  const info = JSON.parse(readFileSync(file, "utf8")) as Info;
  return new Product({
    issuer: info.gateway,
    clientId: info.client_id,
    returnUrl: info.return_url,
    manageKey: await importClientKey(info.manage_key),
    actKey: await importClientKey(info.act_key),
    manageDPoP: await createDPoPKey(),
    actDPoP: await createDPoPKey(),
    store,
    poll: 50,
    ...more,
  });
}
