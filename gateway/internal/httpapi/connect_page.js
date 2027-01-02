(function() {
	// ../../packages/sdk-ts/src/b64url.ts
	var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	var lookup = (/* @__PURE__ */ new Int16Array(128)).fill(-1);
	for (let i = 0; i < 64; i++) lookup[alphabet.charCodeAt(i)] = i;
	/** encode returns the unpadded base64url form of bytes. */
	function encode(bytes) {
		let out = "";
		let i = 0;
		for (; i + 2 < bytes.length; i += 3) {
			const n = bytes[i] << 16 | bytes[i + 1] << 8 | bytes[i + 2];
			out += alphabet[n >> 18] + alphabet[n >> 12 & 63] + alphabet[n >> 6 & 63] + alphabet[n & 63];
		}
		const rest = bytes.length - i;
		if (rest === 1) {
			const n = bytes[i] << 16;
			out += alphabet[n >> 18] + alphabet[n >> 12 & 63];
		} else if (rest === 2) {
			const n = bytes[i] << 16 | bytes[i + 1] << 8;
			out += alphabet[n >> 18] + alphabet[n >> 12 & 63] + alphabet[n >> 6 & 63];
		}
		return out;
	}
	/** Base64urlError reports malformed input. It never echoes the input, which may be a secret. */
	var Base64urlError = class extends Error {
		constructor(reason) {
			super(`base64url: ${reason}`);
			this.name = "Base64urlError";
		}
	};
	/** decode parses unpadded base64url strictly. */
	function decode(s) {
		if (s.length % 4 === 1) throw new Base64urlError("bad length");
		const out = new Uint8Array(Math.floor(s.length * 3 / 4));
		let o = 0;
		let acc = 0;
		let bits = 0;
		for (let i = 0; i < s.length; i++) {
			const c = s.charCodeAt(i);
			const v = c < 128 ? lookup[c] : -1;
			if (v < 0) throw new Base64urlError("character outside the alphabet");
			acc = acc << 6 | v;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				out[o++] = acc >> bits & 255;
				acc &= (1 << bits) - 1;
			}
		}
		if (acc !== 0) throw new Base64urlError("non-zero trailing bits");
		return out;
	}
	// ../../packages/sdk-ts/src/brokerkey.ts
	var base32 = "abcdefghijklmnopqrstuvwxyz234567";
	/** sealingKeyTag is pkg/sas.SealingKeyTag. */
	var sealingKeyTag = "kelso-sealing-key-v1";
	function base32Lower(b) {
		let out = "";
		let acc = 0;
		let bits = 0;
		for (const x of b) {
			acc = acc << 8 | x;
			bits += 8;
			while (bits >= 5) {
				bits -= 5;
				out += base32[acc >> bits & 31];
			}
			acc &= (1 << bits) - 1;
		}
		if (bits > 0) out += base32[acc << 5 - bits & 31];
		return out;
	}
	/** brokerIDFromKey derives the broker id from its Ed25519 identity public key (ids.BrokerIDFromKey). */
	async function brokerIDFromKey(identityPub) {
		return "brk_" + base32Lower(new Uint8Array(await crypto.subtle.digest("SHA-256", identityPub))).slice(0, 26);
	}
	/** sealingKeyMessage returns the bytes the identity key signs over the sealing key (pkg/sas.SealingKeyMessage). */
	function sealingKeyMessage(sealingPub) {
		const tag = new TextEncoder().encode(sealingKeyTag);
		const out = new Uint8Array(tag.length + 4 + sealingPub.length);
		out.set(tag);
		new DataView(out.buffer).setUint32(tag.length, sealingPub.length);
		out.set(sealingPub, tag.length + 4);
		return out;
	}
	/** BrokerKeyError says why a seal target was refused. */
	var BrokerKeyError = class extends Error {
		constructor(reason) {
			super(`broker key: ${reason}`);
			this.name = "BrokerKeyError";
		}
	};
	/** verifySealTarget checks the broker id and the sealing-key signature and returns the raw sealing key. */
	async function verifySealTarget(t) {
		let idPub, sealPub, sig;
		try {
			idPub = decode(t.identity_pub);
			sealPub = decode(t.sealing_pub);
			sig = decode(t.sealing_pub_sig);
		} catch {
			throw new BrokerKeyError("malformed key encoding");
		}
		if (idPub.length !== 32 || sealPub.length !== 32 || sig.length !== 64) throw new BrokerKeyError("wrong key or signature size");
		if (await brokerIDFromKey(idPub) !== t.broker) throw new BrokerKeyError("broker id does not match its identity key");
		let ok;
		try {
			const key = await crypto.subtle.importKey("raw", idPub, { name: "Ed25519" }, false, ["verify"]);
			ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sig, sealingKeyMessage(sealPub));
		} catch {
			ok = false;
		}
		if (!ok) throw new BrokerKeyError("the identity key did not sign this sealing key");
		return sealPub;
	}
	/** The info domain-separation prefix (pkg/hpke.EntryTag). */
	var infoTag = "kelso-entry-v1";
	var Nsecret = 32;
	var Nk = 32;
	var Nn = 12;
	var Nenc = 32;
	var te = new TextEncoder();
	function i2osp(n, w) {
		const out = new Uint8Array(w);
		for (let i = w - 1, x = n; i >= 0; i--, x = Math.floor(x / 256)) out[i] = x & 255;
		return out;
	}
	function concat(...parts) {
		const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
		let o = 0;
		for (const p of parts) {
			out.set(p, o);
			o += p.length;
		}
		return out;
	}
	/** info returns the HPKE info for a sealed credential, byte-identical to pkg/hpke.EntryInfo. */
	function info(number, ten, brk, con, slot, ...destination) {
		const parts = [
			te.encode(infoTag),
			i2osp(number.length, 4),
			number
		];
		for (const s of [
			ten,
			brk,
			con,
			slot,
			...destination
		]) {
			const b = te.encode(s);
			parts.push(i2osp(b.length, 4), b);
		}
		return concat(...parts);
	}
	var kemSuite = concat(te.encode("KEM"), i2osp(32, 2));
	var hpkeSuite = concat(te.encode("HPKE"), i2osp(32, 2), i2osp(1, 2), i2osp(2, 2));
	var version = te.encode("HPKE-v1");
	async function hmac(key, msg) {
		const k = await crypto.subtle.importKey("raw", key.length ? key : /* @__PURE__ */ new Uint8Array(32), {
			name: "HMAC",
			hash: "SHA-256"
		}, false, ["sign"]);
		return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
	}
	async function expand(prk, inf, L) {
		const out = new Uint8Array(L);
		let t = /* @__PURE__ */ new Uint8Array(0);
		for (let i = 1, o = 0; o < L; i++) {
			t = await hmac(prk, concat(t, inf, Uint8Array.of(i)));
			out.set(t.subarray(0, Math.min(t.length, L - o)), o);
			o += t.length;
		}
		return out;
	}
	var labeledExtract = (suite, salt, label, ikm) => hmac(salt, concat(version, suite, te.encode(label), ikm));
	var labeledExpand = (suite, prk, label, inf, L) => expand(prk, concat(i2osp(L, 2), version, suite, te.encode(label), inf), L);
	async function dh(sk, pkRaw) {
		const pk = await crypto.subtle.importKey("raw", pkRaw, { name: "X25519" }, false, []);
		return new Uint8Array(await crypto.subtle.deriveBits({
			name: "X25519",
			public: pk
		}, sk, 256));
	}
	async function sharedSecret(dhOut, enc, pkR) {
		return labeledExpand(kemSuite, await labeledExtract(kemSuite, /* @__PURE__ */ new Uint8Array(0), "eae_prk", dhOut), "shared_secret", concat(enc, pkR), Nsecret);
	}
	async function keySchedule(ss, inf) {
		const empty = /* @__PURE__ */ new Uint8Array(0);
		const pskIDHash = await labeledExtract(hpkeSuite, empty, "psk_id_hash", empty);
		const infoHash = await labeledExtract(hpkeSuite, empty, "info_hash", inf);
		const ctx = concat(Uint8Array.of(0), pskIDHash, infoHash);
		const secret = await labeledExtract(hpkeSuite, ss, "secret", empty);
		return {
			key: await labeledExpand(hpkeSuite, secret, "key", ctx, Nk),
			nonce: await labeledExpand(hpkeSuite, secret, "base_nonce", ctx, Nn)
		};
	}
	async function aesGCM(op, key, nonce, aad, data) {
		const k = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, [op]);
		const p = {
			name: "AES-GCM",
			iv: nonce,
			additionalData: aad,
			tagLength: 128
		};
		return new Uint8Array(op === "encrypt" ? await crypto.subtle.encrypt(p, k, data) : await crypto.subtle.decrypt(p, k, data));
	}
	/** HPKEError reports a bad key, a wrong info or a tampered blob. It never carries key or plaintext bytes. */
	var HPKEError = class extends Error {
		constructor(reason) {
			super(`hpke: ${reason}`);
			this.name = "HPKEError";
		}
	};
	async function freshEphemeral() {
		const kp = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
		return {
			privateKey: kp.privateKey,
			publicRaw: new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))
		};
	}
	/**
	* sealCredential seals a credential the way pkg/hpke.SealEntry does: every binding value set, the plaintext at most
	* maxPlaintext bytes, info = info(number, ten, brk, con, slot, ...destination), no AAD. The broker opens it with pkg/hpke.OpenEntry,
	* under its own record's destination: pass the one the person saw when typing the credential (SealTarget.destination), and
	* the number of a target fetched just before.
	*/
	async function sealCredential(pkR, number, ten, brk, con, slot, destination, plaintext) {
		if (!ten || !brk || !con || !slot || !destination.length) throw new HPKEError("every binding value must be set");
		if (number.length !== 16) throw new HPKEError("the seal target's number is malformed");
		if (plaintext.length > 65536) throw new HPKEError("the credential is larger than 64 KiB");
		return seal$1(pkR, info(number, ten, brk, con, slot, ...destination), plaintext);
	}
	/** isAppSlot reports whether slot holds an OAuth app's client id and secret: the connection's, or its MCP servers' own. */
	var isAppSlot = (slot) => slot === "app" || slot === "mcp_app";
	/**
	* destinationServers are the URL prefixes a seal target's destination sends slot's credential to, as sdk/go/seal's
	* Target.Servers: the slot's own fence entries (the token endpoint's for an OAuth app), or all of them for a slot that
	* has none. The page shows them, with destinationFileServers, where the credential is typed. It throws when there is none
	* to show, or when one holds a character that could make it look like another.
	*/
	function destinationServers(destination, slot) {
		const all = destinationLines(destination, "fence");
		if (!all.length) throw new HPKEError("the seal target names no server");
		const own = all.filter((l) => l.slot === ownSlot(slot));
		return [...new Set((own.length ? own : all).map((l) => l.url))];
	}
	var ownSlot = (slot) => isAppSlot(slot) ? "oauth" : slot;
	function destinationLines(destination, kind) {
		return destination.flatMap((l) => {
			const m = /^([a-z]+) ([^ ]*) (.*)$/su.exec(l);
			if (m?.[1] !== kind) return [];
			if (!/^[\x21-\x7e]+$/.test(m[3])) throw new HPKEError("the seal target's destination is malformed");
			return [{
				slot: m[2],
				url: m[3]
			}];
		});
	}
	async function seal$1(pkR, inf, plaintext, aad = /* @__PURE__ */ new Uint8Array(0), ephemeral) {
		if (pkR.length !== Nenc) throw new HPKEError("recipient key is not 32 bytes");
		const e = ephemeral ?? await freshEphemeral();
		let dhOut;
		try {
			dhOut = await dh(e.privateKey, pkR);
		} catch {
			throw new HPKEError("invalid recipient key");
		}
		if (dhOut.every((x) => x === 0)) throw new HPKEError("invalid recipient key");
		const ss = await sharedSecret(dhOut, e.publicRaw, pkR);
		const { key, nonce } = await keySchedule(ss, inf);
		const ct = await aesGCM("encrypt", key, nonce, aad, plaintext);
		key.fill(0);
		ss.fill(0);
		dhOut.fill(0);
		return concat(e.publicRaw, ct);
	}
	// src/connect-page/seal.ts
	/** Fault is a sentence for the person. Nothing of it comes from the secret. */
	var Fault = class extends Error {};
	/** tokenOf is the token in what was pasted: blanks around it come with the copying, one inside means that it isn't a token alone. */
	function tokenOf(pasted) {
		const token = pasted.trim();
		if (!token) throw new Fault("Paste the token first.");
		if (!/^[\x21-\x7e]+$/.test(token)) throw new Fault("That isn't only a token: it has a blank or another character that tokens don't have. Copy it again.");
		if (token.length > 4096) throw new Fault("That is too long for a token. Copy it again.");
		return new TextEncoder().encode(token);
	}
	/** passwordOf is the password as it was typed: blanks and letters of every language belong to it. */
	function passwordOf(typed) {
		if (!typed) throw new Fault("Type the password first.");
		if (/[\0\r\n]/.test(typed)) throw new Fault("A password can't have a line break. Type it again.");
		const password = new TextEncoder().encode(typed);
		if (password.length <= 4096) return password;
		password.fill(0);
		throw new Fault("That is too long for a password. Type it again.");
	}
	/** secretOf is tokenOf or passwordOf. */
	var secretOf = (kind, typed) => kind === "password" ? passwordOf(typed) : tokenOf(typed);
	/** seal encrypts the secret for target, if that is a broker's own key and goes only where the page said. It clears secret. */
	async function seal(target, servers, secret) {
		try {
			if (target.suite !== "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM") throw new Fault("kelso asks for an encryption that this page doesn't know. Reload the page.");
			const key = await verifySealTarget(target);
			if (JSON.stringify(destinationServers(target.destination, target.slot)) !== JSON.stringify(servers)) throw new Fault("The server that this goes to has changed. Reload the page and look at it again.");
			return encode(await sealCredential(key, decode(target.number), target.workspace, target.broker, target.connection, target.slot, target.destination, secret));
		} finally {
			secret.fill(0);
		}
	}
	/** canSeal reports a browser that has all that sealing needs. */
	async function canSeal() {
		try {
			await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
			await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["verify", "sign"]);
			return true;
		} catch {
			return false;
		}
	}
	// src/connect-page/main.ts
	/** run makes the page's form work: it stays off without this script, and the field has no name, so nothing else can send what is typed there. */
	async function run(page, at) {
		const form = page.querySelector("#seal");
		const field = form.querySelector("#secret");
		const button = form.querySelector("button");
		const fault = form.querySelector("#fault");
		const hidden = (name) => form.querySelector(`input[name="${name}"]`);
		const kind = form.dataset["what"];
		const label = button.textContent;
		const busy = (now) => {
			button.disabled = now;
			button.textContent = now ? "One moment…" : label;
		};
		async function target() {
			let r;
			try {
				r = await fetch(at.pathname, {
					method: "POST",
					redirect: "error",
					body: new URLSearchParams({
						do: "prepare",
						try: hidden("try").value
					})
				});
			} catch {
				throw new Fault("This page can't reach kelso right now. Nothing was sent; please try again.");
			}
			if (r.ok) return await r.json();
			if (r.status === 409 || r.status === 404 || r.status === 403) {
				field.value = "";
				at.replace(at.pathname + "?again");
			}
			throw new Fault("kelso can't answer right now. Nothing was sent; please try again in a moment.");
		}
		form.addEventListener("submit", (e) => {
			e.preventDefault();
			if (button.disabled) return;
			busy(true);
			fault.textContent = "";
			(async () => {
				secretOf(kind, field.value).fill(0);
				const to = await target();
				hidden("sealed").value = await seal(to, JSON.parse(form.dataset["servers"]), secretOf(kind, field.value));
				field.value = "";
				form.submit();
			})().catch((e) => {
				busy(false);
				fault.textContent = e instanceof Fault ? e.message : `The ${kind} couldn't be encrypted safely, so nothing was sent. Reload the page and try again.`;
				field.focus();
			});
		});
		const forget = () => {
			field.value = "";
			hidden("sealed").value = "";
		};
		addEventListener("pagehide", forget);
		addEventListener("pageshow", (e) => {
			if (e.persisted) at.replace(at.pathname);
		});
		if (!await canSeal()) {
			fault.textContent = `This browser can't encrypt the ${kind}, so this page can't take it. Use a current version of Chrome, Edge, Firefox or Safari.`;
			return;
		}
		forget();
		field.disabled = false;
		button.disabled = false;
	}
	// src/connect-page/index.ts
	run(document, location);
})();
