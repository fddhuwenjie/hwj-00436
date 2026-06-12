const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { 
  fileExists, 
  isDirectory, 
  getFilesRecursive, 
  ensureDir,
  formatBytes 
} = require('./utils');
const { encryptLog, decryptLog } = require('./logger');

const MAGIC_BYTES = Buffer.from('CBOX', 'utf8');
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

function encryptFile(inputPath, password, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  
  const plaintext = fs.readFileSync(inputPath);
  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);
  const key = deriveKey(password, salt);
  
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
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
  
  const result = Buffer.concat([header, encrypted]);
  
  const finalOutput = outputPath || (inputPath + '.enc');
  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, result);
  
  encryptLog(inputPath, 'AES-256-GCM', 'success', finalOutput);
  
  return {
    input: inputPath,
    output: finalOutput,
    size: result.length,
  };
}

function decryptFile(inputPath, password, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  
  const data = fs.readFileSync(inputPath);
  
  if (data.length < MAGIC_BYTES.length + 1) {
    throw new Error('无效的加密文件：文件太小');
  }
  
  const magic = data.slice(0, MAGIC_BYTES.length);
  if (!magic.equals(MAGIC_BYTES)) {
    throw new Error('无效的加密文件：magic bytes 不匹配');
  }
  
  let offset = MAGIC_BYTES.length;
  const version = data[offset];
  offset += 1;
  
  if (version !== VERSION) {
    throw new Error(`不支持的文件版本: ${version}`);
  }
  
  const saltLength = data.readUInt16BE(offset);
  offset += 2;
  const salt = data.slice(offset, offset + saltLength);
  offset += saltLength;
  
  const ivLength = data.readUInt16BE(offset);
  offset += 2;
  const iv = data.slice(offset, offset + ivLength);
  offset += ivLength;
  
  const authTag = data.slice(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;
  
  const encrypted = data.slice(offset);
  
  const key = deriveKey(password, salt);
  
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  
  let decrypted;
  try {
    decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  } catch (err) {
    decryptLog(inputPath, 'AES-256-GCM', 'failed');
    throw new Error('解密失败：密码错误或文件已损坏');
  }
  
  let finalOutput = outputPath;
  if (!finalOutput) {
    if (inputPath.endsWith('.enc')) {
      finalOutput = inputPath.slice(0, -4);
    } else {
      finalOutput = inputPath + '.decrypted';
    }
  }
  
  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, decrypted);
  
  decryptLog(inputPath, 'AES-256-GCM', 'success', finalOutput);
  
  return {
    input: inputPath,
    output: finalOutput,
    size: decrypted.length,
  };
}

function encryptDirectory(dirPath, password, outputDir = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }
  
  const files = getFilesRecursive(dirPath);
  const results = [];
  
  for (const filePath of files) {
    let outputPath;
    if (outputDir) {
      const relativePath = path.relative(dirPath, filePath);
      outputPath = path.join(outputDir, relativePath + '.enc');
    } else {
      outputPath = filePath + '.enc';
    }
    
    const result = encryptFile(filePath, password, outputPath);
    results.push(result);
  }
  
  return {
    files: results.length,
    results,
  };
}

function decryptDirectory(dirPath, password, outputDir = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }
  
  const files = getFilesRecursive(dirPath).filter(f => f.endsWith('.enc'));
  const results = [];
  
  for (const filePath of files) {
    let outputPath;
    if (outputDir) {
      const relativePath = path.relative(dirPath, filePath);
      outputPath = path.join(outputDir, relativePath.slice(0, -4));
    } else {
      outputPath = filePath.slice(0, -4);
    }
    
    const result = decryptFile(filePath, password, outputPath);
    results.push(result);
  }
  
  return {
    files: results.length,
    results,
  };
}

function encryptFileWithKey(inputPath, keyHex, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }

  const plaintext = fs.readFileSync(inputPath);
  const key = Buffer.from(keyHex, 'hex');
  if (key.length !== KEY_LENGTH) {
    throw new Error(`无效的密钥长度，期望 ${KEY_LENGTH * 2} 位十六进制`);
  }

  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const header = Buffer.concat([
    MAGIC_BYTES,
    Buffer.from([VERSION]),
    Buffer.alloc(2).fill(0),
    Buffer.alloc(0),
    Buffer.alloc(2).fill(0),
    iv,
    authTag,
  ]);

  let offset = 5;
  header.writeUInt16BE(0, offset);
  offset += 2;
  header.writeUInt16BE(iv.length, offset);

  const keyMarker = Buffer.from('KEY0');
  const result = Buffer.concat([keyMarker, header, encrypted]);

  const finalOutput = outputPath || (inputPath + '.enc');
  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, result);

  encryptLog(inputPath, 'AES-256-GCM (key)', 'success', finalOutput);

  return {
    input: inputPath,
    output: finalOutput,
    size: result.length,
  };
}

function decryptFileWithKey(inputPath, keyHex, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }

  let data = fs.readFileSync(inputPath);
  const key = Buffer.from(keyHex, 'hex');
  if (key.length !== KEY_LENGTH) {
    throw new Error(`无效的密钥长度，期望 ${KEY_LENGTH * 2} 位十六进制`);
  }

  const keyMarker = Buffer.from('KEY0');
  if (data.slice(0, 4).equals(keyMarker)) {
    data = data.slice(4);
  }

  if (data.length < MAGIC_BYTES.length + 1) {
    throw new Error('无效的加密文件：文件太小');
  }

  const magic = data.slice(0, MAGIC_BYTES.length);
  if (!magic.equals(MAGIC_BYTES)) {
    throw new Error('无效的加密文件：magic bytes 不匹配');
  }

  let offset = MAGIC_BYTES.length;
  const version = data[offset];
  offset += 1;

  if (version !== VERSION) {
    throw new Error(`不支持的文件版本: ${version}`);
  }

  const saltLength = data.readUInt16BE(offset);
  offset += 2;
  if (saltLength > 0) {
    offset += saltLength;
  }

  const ivLength = data.readUInt16BE(offset);
  offset += 2;
  const iv = data.slice(offset, offset + ivLength);
  offset += ivLength;

  const authTag = data.slice(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;

  const encrypted = data.slice(offset);

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  let decrypted;
  try {
    decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  } catch (err) {
    decryptLog(inputPath, 'AES-256-GCM (key)', 'failed');
    throw new Error('解密失败：密钥错误或文件已损坏');
  }

  let finalOutput = outputPath;
  if (!finalOutput) {
    if (inputPath.endsWith('.enc')) {
      finalOutput = inputPath.slice(0, -4);
    } else {
      finalOutput = inputPath + '.decrypted';
    }
  }

  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, decrypted);

  decryptLog(inputPath, 'AES-256-GCM (key)', 'success', finalOutput);

  return {
    input: inputPath,
    output: finalOutput,
    size: decrypted.length,
  };
}

function encryptDirectoryWithKey(dirPath, keyHex, outputDir = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }

  const files = getFilesRecursive(dirPath);
  const results = [];

  for (const filePath of files) {
    let outputPath;
    if (outputDir) {
      const relativePath = path.relative(dirPath, filePath);
      outputPath = path.join(outputDir, relativePath + '.enc');
    } else {
      outputPath = filePath + '.enc';
    }

    const result = encryptFileWithKey(filePath, keyHex, outputPath);
    results.push(result);
  }

  return {
    files: results.length,
    results,
  };
}

function decryptDirectoryWithKey(dirPath, keyHex, outputDir = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }

  const files = getFilesRecursive(dirPath).filter(f => f.endsWith('.enc'));
  const results = [];

  for (const filePath of files) {
    let outputPath;
    if (outputDir) {
      const relativePath = path.relative(dirPath, filePath);
      outputPath = path.join(outputDir, relativePath.slice(0, -4));
    } else {
      outputPath = filePath.slice(0, -4);
    }

    const result = decryptFileWithKey(filePath, keyHex, outputPath);
    results.push(result);
  }

  return {
    files: results.length,
    results,
  };
}

module.exports = {
  encryptFile,
  decryptFile,
  encryptDirectory,
  decryptDirectory,
  encryptFileWithKey,
  decryptFileWithKey,
  encryptDirectoryWithKey,
  decryptDirectoryWithKey,
  ALGORITHM,
  PBKDF2_ITERATIONS,
};
