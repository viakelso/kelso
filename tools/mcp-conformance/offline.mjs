// Loaded through NODE_OPTIONS=--import before the conformance suite (conformance/mcp Runner), so child processes and
// workers load it too. It refuses every TCP connection, UDP send and DNS query that doesn't stay on loopback, and
// reports each refusal on stderr with the marker below. The suite then runs as it would on a machine with no network,
// and a run that tried to reach the network fails and says so (the suite runs offline after install).
import dgram from 'node:dgram';
import dns from 'node:dns';
import net from 'node:net';

const marker = 'kelso-offline: refused';
const loopbackNames = new Set(['localhost', 'localhost.']);

function isLoopback(host) {
  if (host === undefined || host === null || host === '') return true; // node's default host is localhost
  let h = String(host).replace(/^\[|\]$/g, '').toLowerCase();
  if (h.startsWith('::ffff:')) h = h.slice(7); // IPv4-mapped
  if (loopbackNames.has(h) || h === '::1') return true;
  if (net.isIPv4(h)) return h.startsWith('127.');
  return false;
}

function refuse(what) {
  process.stderr.write(`${marker} ${what}\n`);
  return Object.assign(new Error(`${marker} ${what}: the conformance suite runs offline`), { code: 'ECONNREFUSED' });
}

// TCP (http, https, tls, undici fetch all connect through net.Socket).
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  let opts = args[0];
  if (Array.isArray(opts)) opts = opts[0]; // internal normalized form
  let host;
  let path;
  if (opts !== null && typeof opts === 'object') {
    host = opts.host;
    path = opts.path;
  } else if (typeof args[1] === 'string') {
    host = args[1];
  } else if (typeof opts === 'string' && Number.isNaN(Number(opts))) {
    path = opts; // a pipe
  }
  if (path === undefined && !isLoopback(host)) {
    const err = refuse(`connection to ${host}`);
    process.nextTick(() => this.destroy(err));
    return this;
  }
  return connect.apply(this, args);
};

// UDP.
const send = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function (msg, ...rest) {
  const host = rest.find((a) => typeof a === 'string');
  if (host !== undefined && !isLoopback(host)) {
    const cb = rest[rest.length - 1];
    const err = refuse(`UDP send to ${host}`);
    if (typeof cb === 'function') process.nextTick(() => cb(err));
    return;
  }
  return send.call(this, msg, ...rest);
};
const dconnect = dgram.Socket.prototype.connect;
dgram.Socket.prototype.connect = function (port, address, cb) {
  if (typeof address === 'string' && !isLoopback(address)) {
    throw refuse(`UDP connect to ${address}`);
  }
  return dconnect.call(this, port, address, cb);
};

// DNS: lookup (getaddrinfo) and every resolver query (c-ares sends its own UDP).
function guardCallback(name, orig) {
  return function (hostname, ...rest) {
    if (!isLoopback(hostname)) {
      const cb = rest[rest.length - 1];
      const err = refuse(`${name} of ${hostname}`);
      if (typeof cb === 'function') process.nextTick(() => cb(err));
      return {};
    }
    return orig.call(this, hostname, ...rest);
  };
}
function guardPromise(name, orig) {
  return function (hostname, ...rest) {
    if (!isLoopback(hostname)) return Promise.reject(refuse(`${name} of ${hostname}`));
    return orig.call(this, hostname, ...rest);
  };
}
const queries = ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx',
  'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt', 'reverse'];
dns.lookup = guardCallback('lookup', dns.lookup);
dns.promises.lookup = guardPromise('lookup', dns.promises.lookup);
for (const q of queries) {
  if (typeof dns[q] === 'function') dns[q] = guardCallback(q, dns[q]);
  if (typeof dns.Resolver.prototype[q] === 'function') dns.Resolver.prototype[q] = guardCallback(q, dns.Resolver.prototype[q]);
  if (typeof dns.promises[q] === 'function') dns.promises[q] = guardPromise(q, dns.promises[q]);
  const PR = dns.promises.Resolver.prototype;
  if (typeof PR[q] === 'function') PR[q] = guardPromise(q, PR[q]);
}
