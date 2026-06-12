const crypto = require('crypto');
const { Transform, PassThrough } = require('stream');
const { formatBytes } = require('./utils');
const { logOperation } = require('./logger');

const MAGIC_BYTES = Buffer.from('PIPE', 'utf8');
const VERSION = 0x01;
const PBKDF2_ITERATIONS = 100000;
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const ALGORITHM = 'aes-256-gcm';

function deriveKey(password, salt) {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH, 'sha256');
}

class ProgressStream extends Transform {
  constructor(options = {}) {
    super();
    this.bytesProcessed = 0;
    this.startTime = Date.now();
    this.lastUpdate = 0;
    this.updateInterval = options.updateInterval || 500;
    this.totalSize = options.totalSize || null;
    this.label = options.label || '处理中';
    this.stream = options.stream || process.stderr;
  }

  _transform(chunk, encoding, callback) {
    this.bytesProcessed += chunk.length;
    const now = Date.now();

    if (now - this.lastUpdate >= this.updateInterval) {
      this.printProgress();
      this.lastUpdate = now;
    }

    this.push(chunk);
    callback();
  }

  _flush(callback) {
    this.printProgress();
    if (this.stream && this.stream !== process.stdout) {
      this.stream.write('\n');
    }
    callback();
  }

  printProgress() {
    if (!this.stream) return;

    const elapsed = (Date.now() - this.startTime) / 1000;
    const speed = elapsed > 0 ? this.bytesProcessed / elapsed : 0;
    const speedStr = formatBytes(speed) + '/s';

    let progressStr = '';
    if (this.totalSize) {
      const percent = ((this.bytesProcessed / this.totalSize) * 100).toFixed(1);
      progressStr = `${percent}% `;
    }

    const line = `\r${this.label}: ${progressStr}${formatBytes(this.bytesProcessed)} (${speedStr})`;

    try {
      this.stream.write(line);
    } catch (err) {
      // ignore
    }
  }
}

class EncryptStream extends Transform {
  constructor(passwordOrKey, options = {}) {
    super();
    this.useKey = !!options.useKey;
    this.iv = crypto.randomBytes(IV_LENGTH);
    this.headerWritten = false;
    this.authTag = null;

    if (this.useKey) {
      this.salt = Buffer.alloc(0);
      const key = Buffer.from(passwordOrKey, 'hex');
      if (key.length !== KEY_LENGTH) {
        throw new Error(`无效的密钥长度，期望 ${KEY_LENGTH * 2} 位十六进制`);
      }
      this.cipher = crypto.createCipheriv(ALGORITHM, key, this.iv);
    } else {
      this.password = passwordOrKey;
      this.salt = crypto.randomBytes(SALT_LENGTH);
      const key = deriveKey(passwordOrKey, this.salt);
      this.cipher = crypto.createCipheriv(ALGORITHM, key, this.iv);
    }
  }

  _transform(chunk, encoding, callback) {
    if (!this.headerWritten) {
      const header = this.buildHeader();
      this.push(header);
      this.headerWritten = true;
    }

    const encrypted = this.cipher.update(chunk);
    if (encrypted.length > 0) {
      this.push(encrypted);
    }
    callback();
  }

  _flush(callback) {
    try {
      const final = this.cipher.final();
      if (final.length > 0) {
        this.push(final);
      }
      this.authTag = this.cipher.getAuthTag();
      this.push(this.authTag);
      callback();
    } catch (err) {
      callback(err);
    }
  }

  buildHeader() {
    const header = Buffer.alloc(4 + 1 + 2 + this.salt.length + 2 + IV_LENGTH);
    let offset = 0;

    MAGIC_BYTES.copy(header, offset);
    offset += 4;

    header[offset] = VERSION;
    offset += 1;

    header.writeUInt16BE(this.salt.length, offset);
    offset += 2;
    if (this.salt.length > 0) {
      this.salt.copy(header, offset);
    }
    offset += this.salt.length;

    header.writeUInt16BE(this.iv.length, offset);
    offset += 2;
    this.iv.copy(header, offset);

    return header;
  }
}

class DecryptStream extends Transform {
  constructor(passwordOrKey, options = {}) {
    super();
    this.useKey = !!options.useKey;
    if (this.useKey) {
      this.keyHex = passwordOrKey;
    } else {
      this.password = passwordOrKey;
    }
    this.headerBuffer = Buffer.alloc(0);
    this.headerParsed = false;
    this.decipher = null;
    this.tailBuffer = Buffer.alloc(0);
    this.authTagLength = AUTH_TAG_LENGTH;
    this.errorOccurred = false;
  }

  _transform(chunk, encoding, callback) {
    if (this.errorOccurred) {
      callback();
      return;
    }

    if (!this.headerParsed) {
      this.headerBuffer = Buffer.concat([this.headerBuffer, chunk]);
      const minHeaderSize = 4 + 1 + 2 + 2 + this.authTagLength;

      if (this.headerBuffer.length < minHeaderSize) {
        callback();
        return;
      }

      try {
        this.parseHeader();
        const remaining = this.headerBuffer;
        this.headerBuffer = null;

        if (remaining.length > 0) {
          this.processData(remaining, callback);
        } else {
          callback();
        }
      } catch (err) {
        this.errorOccurred = true;
        callback(err);
      }
      return;
    }

    this.processData(chunk, callback);
  }

  processData(chunk, callback) {
    this.tailBuffer = Buffer.concat([this.tailBuffer, chunk]);

    if (this.tailBuffer.length > this.authTagLength) {
      const toDecrypt = this.tailBuffer.slice(0, this.tailBuffer.length - this.authTagLength);
      this.tailBuffer = this.tailBuffer.slice(this.tailBuffer.length - this.authTagLength);

      try {
        const decrypted = this.decipher.update(toDecrypt);
        if (decrypted.length > 0) {
          this.push(decrypted);
        }
        callback();
      } catch (err) {
        this.errorOccurred = true;
        callback(err);
      }
    } else {
      callback();
    }
  }

  _flush(callback) {
    if (this.errorOccurred) {
      callback();
      return;
    }

    if (!this.headerParsed) {
      callback(new Error('无效的加密流：数据不完整'));
      return;
    }

    if (this.tailBuffer.length < this.authTagLength) {
      callback(new Error('无效的加密流：缺少认证标签'));
      return;
    }

    const authTag = this.tailBuffer.slice(0, this.authTagLength);

    try {
      this.decipher.setAuthTag(authTag);
      const final = this.decipher.final();
      if (final.length > 0) {
        this.push(final);
      }
      callback();
    } catch (err) {
      callback(new Error('解密失败：密码错误或数据已损坏'));
    }
  }

  parseHeader() {
    const buf = this.headerBuffer;
    let offset = 0;

    const magic = buf.slice(offset, offset + 4);
    if (!magic.equals(MAGIC_BYTES)) {
      throw new Error('无效的加密流：magic bytes 不匹配');
    }
    offset += 4;

    const version = buf[offset];
    offset += 1;
    if (version !== VERSION) {
      throw new Error(`不支持的流版本: ${version}`);
    }

    const saltLength = buf.readUInt16BE(offset);
    offset += 2;
    const salt = buf.slice(offset, offset + saltLength);
    offset += saltLength;

    const ivLength = buf.readUInt16BE(offset);
    offset += 2;
    const iv = buf.slice(offset, offset + ivLength);
    offset += ivLength;

    let key;
    if (this.useKey) {
      key = Buffer.from(this.keyHex, 'hex');
      if (key.length !== KEY_LENGTH) {
        throw new Error(`无效的密钥长度，期望 ${KEY_LENGTH * 2} 位十六进制`);
      }
    } else {
      key = deriveKey(this.password, salt);
    }
    this.decipher = crypto.createDecipheriv(ALGORITHM, key, iv);

    this.headerBuffer = buf.slice(offset);
    this.headerParsed = true;
  }
}

function createEncryptStream(password, options = {}) {
  const encryptStream = new EncryptStream(password, options);

  if (options.progress) {
    const progressStream = new ProgressStream({
      label: options.progressLabel || '加密中',
      stream: process.stderr,
    });
    return {
      stream: encryptStream.pipe(progressStream),
      encryptStream,
      progressStream,
    };
  }

  return { stream: encryptStream, encryptStream };
}

function createDecryptStream(password, options = {}) {
  const decryptStream = new DecryptStream(password, options);

  if (options.progress) {
    const progressStream = new ProgressStream({
      label: options.progressLabel || '解密中',
      stream: process.stderr,
    });
    return {
      stream: decryptStream.pipe(progressStream),
      decryptStream,
      progressStream,
    };
  }

  return { stream: decryptStream, decryptStream };
}

function createHashStream(algorithm = 'sha256', options = {}) {
  const hash = crypto.createHash(algorithm);
  let bytesProcessed = 0;
  let startTime = Date.now();
  let lastUpdate = 0;
  const showProgress = options.progress;
  const updateInterval = 500;

  const stream = new Transform({
    transform(chunk, encoding, callback) {
      bytesProcessed += chunk.length;
      hash.update(chunk);

      if (showProgress) {
        const now = Date.now();
        if (now - lastUpdate >= updateInterval) {
          const elapsed = (now - startTime) / 1000;
          const speed = elapsed > 0 ? bytesProcessed / elapsed : 0;
          const line = `\r哈希计算中: ${formatBytes(bytesProcessed)} (${formatBytes(speed)}/s)`;
          try {
            process.stderr.write(line);
          } catch (err) {}
          lastUpdate = now;
        }
      }

      callback();
    },
    flush(callback) {
      if (showProgress) {
        try {
          process.stderr.write('\n');
        } catch (err) {}
      }
      this.push(hash.digest('hex'));
      callback();
    },
  });

  return { stream, hash };
}

function pipeEncrypt(password, options = {}) {
  return new Promise((resolve, reject) => {
    const { stream } = createEncryptStream(password, options);

    stream.on('error', (err) => {
      reject(err);
    });

    stream.on('end', () => {
      logOperation('pipe-encrypt', { algorithm: 'AES-256-GCM', status: 'success' });
      resolve();
    });

    process.stdin.pipe(stream).pipe(process.stdout);
  });
}

function pipeDecrypt(password, options = {}) {
  return new Promise((resolve, reject) => {
    const { stream } = createDecryptStream(password, options);

    stream.on('error', (err) => {
      reject(err);
    });

    stream.on('end', () => {
      logOperation('pipe-decrypt', { algorithm: 'AES-256-GCM', status: 'success' });
      resolve();
    });

    process.stdin.pipe(stream).pipe(process.stdout);
  });
}

function pipeHash(algorithm = 'sha256', options = {}) {
  return new Promise((resolve, reject) => {
    const { stream } = createHashStream(algorithm, options);

    stream.on('error', (err) => {
      reject(err);
    });

    let result = '';
    stream.on('data', (chunk) => {
      result += chunk.toString();
    });

    stream.on('end', () => {
      logOperation('pipe-hash', { algorithm, status: 'success' });
      resolve(result);
    });

    process.stdin.pipe(stream);
  });
}

module.exports = {
  EncryptStream,
  DecryptStream,
  ProgressStream,
  createEncryptStream,
  createDecryptStream,
  createHashStream,
  pipeEncrypt,
  pipeDecrypt,
  pipeHash,
  MAGIC_BYTES,
  VERSION,
  PBKDF2_ITERATIONS,
  ALGORITHM,
};
