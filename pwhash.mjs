#!/usr/bin/env node
// tedaz: hash and verify passwords with scrypt from node:crypto.
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";

const derive = promisify(scrypt);
export const DEFAULTS = Object.freeze({ ln: 17, r: 8, p: 1, keylen: 32 });

function options({ ln, r, p }) {
  const ok = Number.isInteger(ln) && ln >= 10 && ln <= 20 && Number.isInteger(r) && r >= 1 && r <= 32 &&
    Number.isInteger(p) && p >= 1 && p <= 16;
  if (!ok) throw new RangeError("scrypt parameters out of range (ln 10-20, r 1-32, p 1-16)");
  return { N: 2 ** ln, r, p, maxmem: 128 * r * (2 ** ln + p + 2) };
}

function checkPassword(password) {
  if (typeof password !== "string" || password.length === 0) throw new TypeError("password must be a non-empty string");
  if (Buffer.byteLength(password) > 1024) throw new RangeError("password is longer than 1024 bytes");
  return password.normalize("NFKC");
}

export async function hashPassword(password, params = {}) {
  const cfg = { ...DEFAULTS, ...params };
  const salt = randomBytes(16);
  const key = await derive(checkPassword(password), salt, cfg.keylen, options(cfg));
  const b64 = (buf) => buf.toString("base64").replace(/=+$/, "");
  return `$scrypt$ln=${cfg.ln},r=${cfg.r},p=${cfg.p}$${b64(salt)}$${b64(key)}`;
}

export function parseHash(stored) {
  const m = /^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(stored);
  if (!m) throw new Error("not a scrypt hash string");
  const [ln, r, p] = m.slice(1, 4).map(Number);
  const salt = Buffer.from(m[4], "base64");
  const key = Buffer.from(m[5], "base64");
  if (salt.length < 8 || key.length < 16 || key.length > 64) throw new Error("salt or key has a bad length");
  return { ln, r, p, salt, key };
}

export async function verifyPassword(password, stored) {
  const h = parseHash(stored);
  const key = await derive(checkPassword(password), h.salt, h.key.length, options(h));
  return timingSafeEqual(key, h.key);
}

export function needsRehash(stored, params = {}) {
  const want = { ...DEFAULTS, ...params };
  const h = parseHash(stored);
  return h.ln < want.ln || h.r < want.r || h.p < want.p || h.key.length < want.keylen;
}

// The password comes from stdin so it never shows up in the process list.
async function readPassword() {
  if (process.stdin.isTTY) process.stderr.write("password (shown as typed), then Ctrl-D:\n");
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
}

async function main([command, stored, ...rest]) {
  if (command === "hash" && rest.length === 0) {
    const ln = stored?.startsWith("--ln=") ? Number(stored.slice(5)) : DEFAULTS.ln;
    if (stored && !stored.startsWith("--ln=")) throw new Error("hash takes only --ln=N; send the password on stdin");
    console.log(await hashPassword(await readPassword(), { ln }));
    return 0;
  }
  if (command === "verify" && stored && rest.length === 0) {
    parseHash(stored);
    const ok = await verifyPassword(await readPassword(), stored);
    console.log(ok ? (needsRehash(stored) ? "match (rehash recommended)" : "match") : "no match");
    return ok ? 0 : 1;
  }
  throw new Error("usage: pwhash.mjs hash [--ln=N] | pwhash.mjs verify '<hash>'   (password on stdin)");
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (err) => {
      console.error(`error: ${err.message}`);
      process.exitCode = 2;
    },
  );
}
