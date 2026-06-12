const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { ensureDir, formatBytes } = require('./utils');
const { logOperation } = require('./logger');

const DEFAULT_KEYSTORE_DIR = path.join(os.homedir(), '.cryptobox');
const KEYSTORE_DIR = process.env.CRYPTOBOX_KEYSTORE_DIR || DEFAULT_KEYSTORE_DIR;
const KEYSTORE_FILE = path.join(KEYSTORE_DIR, 'keystore.json');
const KEYSTORE_LOCK_FILE = path.join(KEYSTORE_DIR, 'keystore.lock');

const MAGIC_BYTES = Buffer.from('KEYS', 'utf8');
const VERSION = 0x01;
const PBKDF2_ITERATIONS = 200000;
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const ALGORITHM = 'aes-256-gcm';

const MAX_ATTEMPTS = 3;
const LOCK_DURATION_MS = 5 * 60 * 1000;

const RSA_KEY_SIZE = 4096;
const AES_KEY_SIZE = 32;

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
}

function encryptData(data, password) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);
  const key = deriveKey(password, salt);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const plaintext = Buffer.from(JSON.stringify(data), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const header = Buffer.concat([
    MAGIC_BYTES,
    Buffer.from([VERSION]),
    Buffer.alloc(2).fill(0),
    salt,
    Buffer.alloc(2).fill(0),
    iv,
    authTag,
  ]);

  let offset = 5;
  header.writeUInt16BE(salt.length, offset);
  offset += 2 + salt.length;
  header.writeUInt16BE(iv.length, offset);

  return Buffer.concat([header, encrypted]);
}

function decryptData(encryptedBuffer, password) {
  if (encryptedBuffer.length < MAGIC_BYTES.length + 1) {
    throw new Error('无效的密钥库文件：文件太小');
  }

  const magic = encryptedBuffer.slice(0, MAGIC_BYTES.length);
  if (!magic.equals(MAGIC_BYTES)) {
    throw new Error('无效的密钥库文件：magic bytes 不匹配');
  }

  let offset = MAGIC_BYTES.length;
  const version = encryptedBuffer[offset];
  offset += 1;

  if (version !== VERSION) {
    throw new Error(`不支持的密钥库版本: ${version}`);
  }

  const saltLength = encryptedBuffer.readUInt16BE(offset);
  offset += 2;
  const salt = encryptedBuffer.slice(offset, offset + saltLength);
  offset += saltLength;

  const ivLength = encryptedBuffer.readUInt16BE(offset);
  offset += 2;
  const iv = encryptedBuffer.slice(offset, offset + ivLength);
  offset += ivLength;

  const authTag = encryptedBuffer.slice(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;

  const encrypted = encryptedBuffer.slice(offset);

  const key = deriveKey(password, salt);

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  let decrypted;
  try {
    decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  } catch (err) {
    throw new Error('主密码错误');
  }

  return JSON.parse(decrypted.toString('utf8'));
}

function readLockState() {
  try {
    if (fs.existsSync(KEYSTORE_LOCK_FILE)) {
      const data = JSON.parse(fs.readFileSync(KEYSTORE_LOCK_FILE, 'utf8'));
      return data;
    }
  } catch (err) {
    // ignore
  }
  return { attempts: 0, lockedUntil: null };
}

function writeLockState(state) {
  try {
    ensureDir(KEYSTORE_DIR);
    fs.writeFileSync(KEYSTORE_LOCK_FILE, JSON.stringify(state), 'utf8');
  } catch (err) {
    // ignore
  }
}

function checkLock() {
  const state = readLockState();
  if (state.lockedUntil && Date.now() < state.lockedUntil) {
    const remaining = Math.ceil((state.lockedUntil - Date.now()) / 1000);
    const mins = Math.floor(remaining / 60);
    const secs = remaining % 60;
    throw new Error(`密钥库已锁定，请在 ${mins}分${secs}秒 后再试`);
  }
  if (state.lockedUntil && Date.now() >= state.lockedUntil) {
    state.attempts = 0;
    state.lockedUntil = null;
    writeLockState(state);
  }
  return state;
}

function recordFailedAttempt() {
  const state = readLockState();
  state.attempts = (state.attempts || 0) + 1;
  if (state.attempts >= MAX_ATTEMPTS) {
    state.lockedUntil = Date.now() + LOCK_DURATION_MS;
    state.attempts = 0;
  }
  writeLockState(state);
  return state;
}

function recordSuccess() {
  const state = readLockState();
  state.attempts = 0;
  state.lockedUntil = null;
  writeLockState(state);
}

function keystoreExists() {
  return fs.existsSync(KEYSTORE_FILE);
}

function initKeystore(password) {
  if (keystoreExists()) {
    throw new Error('密钥库已存在');
  }

  const keystoreData = {
    version: 1,
    createdAt: new Date().toISOString(),
    keys: {},
  };

  const encrypted = encryptData(keystoreData, password);
  ensureDir(KEYSTORE_DIR);
  fs.writeFileSync(KEYSTORE_FILE, encrypted);

  logOperation('keystore-init', { status: 'success' });

  return { keystoreFile: KEYSTORE_FILE };
}

function loadKeystore(password) {
  checkLock();

  if (!keystoreExists()) {
    throw new Error('密钥库不存在，请先使用 keystore init 初始化');
  }

  const encrypted = fs.readFileSync(KEYSTORE_FILE);
  try {
    const data = decryptData(encrypted, password);
    recordSuccess();
    return data;
  } catch (err) {
    if (err.message === '主密码错误') {
      const state = recordFailedAttempt();
      const remaining = MAX_ATTEMPTS - state.attempts;
      if (remaining > 0) {
        throw new Error(`主密码错误，还剩 ${remaining} 次尝试机会`);
      } else {
        throw new Error('主密码错误次数过多，密钥库已锁定5分钟');
      }
    }
    throw err;
  }
}

function saveKeystore(keystoreData, password) {
  const encrypted = encryptData(keystoreData, password);
  ensureDir(KEYSTORE_DIR);
  fs.writeFileSync(KEYSTORE_FILE, encrypted);
}

function generateKeyFingerprint(keyData, type) {
  let data;
  if (type === 'rsa') {
    data = keyData.publicKey || keyData.privateKey;
  } else {
    data = keyData.key;
  }
  const hash = crypto.createHash('sha256');
  hash.update(Buffer.from(data, typeof data === 'string' ? 'utf8' : undefined));
  return hash.digest('hex').slice(0, 16);
}

function addKey(name, type, password, options = {}) {
  const keystore = loadKeystore(password);

  if (keystore.keys[name]) {
    throw new Error(`密钥 "${name}" 已存在`);
  }

  let keyData;
  if (type === 'rsa') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: RSA_KEY_SIZE,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    keyData = { publicKey, privateKey };
  } else if (type === 'aes') {
    const key = crypto.randomBytes(AES_KEY_SIZE);
    keyData = { key: key.toString('hex') };
  } else {
    throw new Error(`不支持的密钥类型: ${type}。支持的类型: rsa, aes`);
  }

  const fingerprint = generateKeyFingerprint(keyData, type);
  const now = new Date().toISOString();

  keystore.keys[name] = {
    name,
    type,
    createdAt: now,
    fingerprint,
    data: keyData,
  };

  saveKeystore(keystore, password);

  logOperation('keystore-add', { keyName: name, type, status: 'success' });

  return { name, type, createdAt: now, fingerprint };
}

function listKeys(password) {
  const keystore = loadKeystore(password);
  const keys = Object.values(keystore.keys).map(k => ({
    name: k.name,
    type: k.type,
    createdAt: k.createdAt,
    fingerprint: k.fingerprint,
  }));

  logOperation('keystore-list', { count: keys.length, status: 'success' });

  return {
    keys,
    total: keys.length,
    keystoreFile: KEYSTORE_FILE,
  };
}

function getKey(name, password) {
  const keystore = loadKeystore(password);
  const key = keystore.keys[name];
  if (!key) {
    throw new Error(`密钥 "${name}" 不存在`);
  }
  return key;
}

function exportKey(name, password, outputDir = '.') {
  const key = getKey(name, password);
  ensureDir(outputDir);

  const results = [];

  if (key.type === 'rsa') {
    const pubPath = path.join(outputDir, `${name}_public.pem`);
    const privPath = path.join(outputDir, `${name}_private.pem`);
    fs.writeFileSync(pubPath, key.data.publicKey);
    fs.writeFileSync(privPath, key.data.privateKey);
    results.push({ type: 'public', path: pubPath });
    results.push({ type: 'private', path: privPath });
  } else if (key.type === 'aes') {
    const keyPath = path.join(outputDir, `${name}.key`);
    fs.writeFileSync(keyPath, key.data.key);
    results.push({ type: 'aes', path: keyPath });
  }

  logOperation('keystore-export', { keyName: name, type: key.type, status: 'success' });

  return { name, type: key.type, files: results };
}

function removeKey(name, password) {
  const keystore = loadKeystore(password);

  if (!keystore.keys[name]) {
    throw new Error(`密钥 "${name}" 不存在`);
  }

  const key = keystore.keys[name];
  delete keystore.keys[name];
  saveKeystore(keystore, password);

  logOperation('keystore-remove', { keyName: name, type: key.type, status: 'success' });

  return { name, type: key.type };
}

module.exports = {
  keystoreExists,
  initKeystore,
  loadKeystore,
  addKey,
  listKeys,
  getKey,
  exportKey,
  removeKey,
  KEYSTORE_FILE,
  KEYSTORE_DIR,
};
