// The approval mailbox: where the controller leaves approval requests and where
// approvers leave their signed answers.
//
// The mailbox is a plain store, trusted for nothing.  Every signoff and denial
// in it is verified against the pinned approver keys before it counts, and every
// approver recomputes a request's hashes on their own machine before signing.
// Someone who can write to the mailbox can at most delay a request or leave
// junk that verification refuses.
//
// Layout (the same keys in a local folder or an S3 bucket):
//
//   requests/<receipt_id>.json          { schema, request, requested_by, published_at }
//   signoffs/<receipt_id>/<role>.json   ec528.approver-signoff.v1
//   denials/<receipt_id>/<role>.json    ec528.approver-denial.v1
//   status/<receipt_id>.json            { schema, receipt_id, status, closed_at, ... }
//
// A mailbox is named by a folder path or by s3://bucket[/prefix].
import crypto from 'node:crypto';
import { link, mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export const MAILBOX_REQUEST_SCHEMA = 'ec528.mailbox-request.v1';
export const MAILBOX_STATUS_SCHEMA = 'ec528.mailbox-status.v1';
export const CLOSED_STATUSES = Object.freeze(['approved', 'denied', 'expired', 'abandoned']);

const RECEIPT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ROLE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const KEY_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAXIMUM_OBJECT_BYTES = 64 * 1024;

export class MailboxConflict extends Error {
  constructor(key) {
    super(`mailbox entry already exists: ${key}`);
    this.name = 'MailboxConflict';
    this.key = key;
  }
}

function checkKey(key) {
  const segments = String(key).split('/');
  if (segments.length === 0 || !segments.every((segment) => KEY_SEGMENT.test(segment))) {
    throw new TypeError(`invalid mailbox key: ${key}`);
  }
  return segments;
}

function checkReceiptId(receiptId) {
  if (typeof receiptId !== 'string' || !RECEIPT_ID.test(receiptId)) {
    throw new TypeError('invalid receipt id');
  }
  return receiptId;
}

function checkRole(role) {
  if (typeof role !== 'string' || !ROLE.test(role)) throw new TypeError('invalid approver role');
  return role;
}

// --- stores -----------------------------------------------------------------

// A folder on this machine (or a shared drive).  Writes are atomic and
// never replace an existing entry.
export function createFolderStore(root) {
  const base = path.resolve(root);
  const fileFor = (key) => path.join(base, ...checkKey(key));
  return Object.freeze({
    describe: () => base,
    async put(key, text) {
      const file = fileFor(key);
      await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
      const temporary = `${file}.${crypto.randomBytes(8).toString('hex')}.tmp`;
      await writeFile(temporary, text, { mode: 0o644 });
      try {
        // A hard link appears complete and atomically, and fails if the entry
        // exists, so readers never see half a file and nothing is replaced.
        await link(temporary, file);
      } catch (error) {
        if (error.code === 'EEXIST') throw new MailboxConflict(key);
        throw error;
      } finally {
        await rm(temporary, { force: true });
      }
    },
    async get(key) {
      try {
        const text = await readFile(fileFor(key), 'utf8');
        if (Buffer.byteLength(text) > MAXIMUM_OBJECT_BYTES) throw new Error(`mailbox entry too large: ${key}`);
        return text;
      } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
      }
    },
    // Keys directly under `prefix` (one level), ending in .json.
    async list(prefix) {
      const directory = path.join(base, ...checkKey(prefix.replace(/\/$/, '')));
      let entries;
      try {
        entries = await readdir(directory, { withFileTypes: true });
      } catch (error) {
        if (error.code === 'ENOENT') return [];
        throw error;
      }
      return entries
        .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
        .map((entry) => `${prefix.replace(/\/$/, '')}/${entry.name}`)
        .sort();
    },
  });
}

// An S3 bucket.  The SDK is loaded only when an s3:// mailbox is used, and a
// test can pass its own `client` with a send(command) method.
export async function createS3Store({
  bucket, prefix = '', region, profile, client = null,
}) {
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket || '')) throw new TypeError('invalid S3 bucket name');
  const base = prefix.replace(/^\/+|\/+$/g, '');
  if (base) checkKey(base);
  const sdk = await import('@aws-sdk/client-s3');
  const s3 = client || new sdk.S3Client({
    region: region || process.env.AWS_REGION || 'us-east-2',
    ...(profile ? { profile } : {}),
  });
  const full = (key) => {
    checkKey(key);
    return base ? `${base}/${key}` : key;
  };
  const strip = (key) => (base ? key.slice(base.length + 1) : key);
  return Object.freeze({
    describe: () => `s3://${bucket}${base ? `/${base}` : ''}`,
    async put(key, text) {
      try {
        await s3.send(new sdk.PutObjectCommand({
          Bucket: bucket,
          Key: full(key),
          Body: text,
          ContentType: 'application/json',
          // Never replace an entry: S3 refuses the write if the key exists.
          IfNoneMatch: '*',
        }));
      } catch (error) {
        if (error?.name === 'PreconditionFailed' || error?.$metadata?.httpStatusCode === 412) {
          throw new MailboxConflict(key);
        }
        throw error;
      }
    },
    async get(key) {
      try {
        const response = await s3.send(new sdk.GetObjectCommand({ Bucket: bucket, Key: full(key) }));
        if (Number(response.ContentLength) > MAXIMUM_OBJECT_BYTES) throw new Error(`mailbox entry too large: ${key}`);
        return await response.Body.transformToString('utf8');
      } catch (error) {
        if (error?.name === 'NoSuchKey' || error?.$metadata?.httpStatusCode === 404) return null;
        throw error;
      }
    },
    async list(prefix) {
      const listPrefix = `${full(prefix.replace(/\/$/, ''))}/`;
      const keys = [];
      let token;
      do {
        const response = await s3.send(new sdk.ListObjectsV2Command({
          Bucket: bucket,
          Prefix: listPrefix,
          Delimiter: '/',
          ContinuationToken: token,
        }));
        for (const entry of response.Contents || []) {
          if (entry.Key.endsWith('.json')) keys.push(strip(entry.Key));
        }
        token = response.IsTruncated ? response.NextContinuationToken : undefined;
      } while (token);
      return keys.sort();
    },
  });
}

// "s3://bucket/prefix" or a folder path.
export async function openStore(spec, { region, profile, client } = {}) {
  if (typeof spec !== 'string' || spec === '') throw new TypeError('give a mailbox: a folder or s3://bucket');
  if (spec.startsWith('s3://')) {
    const [bucket, ...rest] = spec.slice('s3://'.length).split('/');
    return createS3Store({ bucket, prefix: rest.join('/'), region, profile, client });
  }
  return createFolderStore(spec);
}

// --- the mailbox ------------------------------------------------------------

function parse(text) {
  if (text === null) return null;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

const encode = (value) => `${JSON.stringify(value, null, 2)}\n`;
const roleFromKey = (key) => path.posix.basename(key, '.json');

export function createMailbox(store) {
  return Object.freeze({
    describe: () => store.describe(),

    async publishRequest(request, requestedBy = {}) {
      const receiptId = checkReceiptId(request?.receipt_id);
      const envelope = {
        schema: MAILBOX_REQUEST_SCHEMA,
        request,
        requested_by: requestedBy,
        published_at: new Date().toISOString(),
      };
      await store.put(`requests/${receiptId}.json`, encode(envelope));
      return envelope;
    },

    // Receipt ids of every request in the mailbox (open and closed).
    async listRequests() {
      return (await store.list('requests'))
        .map((key) => roleFromKey(key))
        .filter((id) => RECEIPT_ID.test(id));
    },

    // The stored envelope, `null` if absent, `undefined` if unreadable.
    async getRequest(receiptId) {
      return parse(await store.get(`requests/${checkReceiptId(receiptId)}.json`));
    },

    async putSignoff(receiptId, role, envelope) {
      await store.put(`signoffs/${checkReceiptId(receiptId)}/${checkRole(role)}.json`, encode(envelope));
    },

    async putDenial(receiptId, role, envelope) {
      await store.put(`denials/${checkReceiptId(receiptId)}/${checkRole(role)}.json`, encode(envelope));
    },

    // { signoffs: [{ key, role }], denials: [{ key, role }] } for one request.
    async listDecisions(receiptId) {
      checkReceiptId(receiptId);
      const [signoffs, denials] = await Promise.all([
        store.list(`signoffs/${receiptId}`),
        store.list(`denials/${receiptId}`),
      ]);
      const named = (keys) => keys.map((key) => ({ key, role: roleFromKey(key) }));
      return { signoffs: named(signoffs), denials: named(denials) };
    },

    async getEntry(key) {
      return parse(await store.get(key));
    },

    async putStatus(receiptId, status, details = {}) {
      if (!CLOSED_STATUSES.includes(status)) throw new TypeError('invalid mailbox status');
      const record = {
        schema: MAILBOX_STATUS_SCHEMA,
        receipt_id: checkReceiptId(receiptId),
        status,
        closed_at: new Date().toISOString(),
        ...details,
      };
      await store.put(`status/${receiptId}.json`, encode(record));
      return record;
    },

    async getStatus(receiptId) {
      const status = parse(await store.get(`status/${checkReceiptId(receiptId)}.json`));
      return status?.schema === MAILBOX_STATUS_SCHEMA && CLOSED_STATUSES.includes(status.status) ? status : null;
    },
  });
}

export async function openMailbox(spec, options) {
  return createMailbox(await openStore(spec, options));
}

// What the requester reports about itself.  None of it is signed: approvers
// see it labelled as reported by the requester.
export function requesterIdentity(program, extra = {}) {
  let user = null;
  try {
    user = os.userInfo().username;
  } catch {
    // Some sandboxes have no passwd entry.
  }
  return {
    program,
    host: os.hostname(),
    user,
    platform: `${os.platform()} ${os.release()}`,
    ...extra,
  };
}

// The mailbox the experiments use: --mailbox, else EC528_APPROVAL_MAILBOX,
// else the local folder.  The AWS profile and region for an s3:// mailbox come
// from EC528_MAILBOX_PROFILE / EC528_MAILBOX_REGION (or the usual AWS_*).
export function mailboxFromArguments(argv, fallbackFolder) {
  const index = argv.indexOf('--mailbox');
  const spec = index >= 0 && index + 1 < argv.length
    ? argv[index + 1]
    : (process.env.EC528_APPROVAL_MAILBOX || fallbackFolder);
  return openMailbox(spec, {
    profile: process.env.EC528_MAILBOX_PROFILE || process.env.AWS_PROFILE || undefined,
    region: process.env.EC528_MAILBOX_REGION || process.env.AWS_REGION || undefined,
  });
}
