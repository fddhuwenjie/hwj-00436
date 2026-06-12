const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { fileExists, isDirectory, getFilesRecursive, ensureDir } = require('./utils');
const { encryptLog, decryptLog, logOperation } = require('./logger');

const RSA_KEY_SIZE = 4096;
const RSA_PADDING = crypto.constants.RSA_PKCS1_OAEP_PADDING;
const AES_ALGORITHM = 'aes-256-gcm';
const AES_KEY_LENGTH = 32;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const MAGIC_BYTES = Buffer.from('CRSA', 'utf8');
const VERSION = 0x01;
const SIGN_MAGIC = Buffer.from('CSIG', 'utf8');

function generateKeyPair(outputDir = '.', namePrefix = 'rsa') {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair('rsa', {
      modulusLength: RSA_KEY_SIZE,
      publicKeyEncoding: {
        type: 'spki',
        format: 'pem',
      },
      privateKeyEncoding: {
        type: 'pkcs8',
        format: 'pem',
      },
    }, (err, publicKey, privateKey) => {
      if (err) {
        reject(err);
        return;
      }
      
      ensureDir(outputDir);
      const pubPath = path.join(outputDir, `${namePrefix}_public.pem`);
      const privPath = path.join(outputDir, `${namePrefix}_private.pem`);
      
      fs.writeFileSync(pubPath, publicKey);
      fs.writeFileSync(privPath, privateKey);
      
      logOperation('keygen', {
        algorithm: 'RSA-4096',
        publicKey: pubPath,
        privateKey: privPath,
        status: 'success',
      });
      
      resolve({
        publicKeyPath: pubPath,
        privateKeyPath: privPath,
      });
    });
  });
}

function generateKeyPairSync(outputDir = '.', namePrefix = 'rsa') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: RSA_KEY_SIZE,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem',
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem',
    },
  });
  
  ensureDir(outputDir);
  const pubPath = path.join(outputDir, `${namePrefix}_public.pem`);
  const privPath = path.join(outputDir, `${namePrefix}_private.pem`);
  
  fs.writeFileSync(pubPath, publicKey);
  fs.writeFileSync(privPath, privateKey);
  
  logOperation('keygen', {
    algorithm: 'RSA-4096',
    publicKey: pubPath,
    privateKey: privPath,
    status: 'success',
  });
  
  return {
    publicKeyPath: pubPath,
    privateKeyPath: privPath,
  };
}

function encryptRsaFile(inputPath, publicKeyPath, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  if (!fileExists(publicKeyPath)) {
    throw new Error(`公钥文件不存在: ${publicKeyPath}`);
  }

  const publicKey = fs.readFileSync(publicKeyPath, 'utf8');
  return encryptRsaFileWithKey(inputPath, publicKey, outputPath);
}

function encryptRsaFileWithKey(inputPath, publicKey, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }

  const plaintext = fs.readFileSync(inputPath);

  const aesKey = crypto.randomBytes(AES_KEY_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(AES_ALGORITHM, aesKey, iv);
  const encryptedData = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const encryptedKey = crypto.publicEncrypt(
    { key: publicKey, padding: RSA_PADDING },
    aesKey
  );

  const header = Buffer.concat([
    MAGIC_BYTES,
    Buffer.from([VERSION]),
    Buffer.alloc(2).fill(0),
    encryptedKey,
    iv,
    authTag,
  ]);

  header.writeUInt16BE(encryptedKey.length, 5);

  const result = Buffer.concat([header, encryptedData]);

  const finalOutput = outputPath || (inputPath + '.rsaenc');
  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, result);

  encryptLog(inputPath, 'RSA-4096+AES-256-GCM', 'success', finalOutput);

  return {
    input: inputPath,
    output: finalOutput,
    size: result.length,
  };
}

function decryptRsaFile(inputPath, privateKeyPath, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  if (!fileExists(privateKeyPath)) {
    throw new Error(`私钥文件不存在: ${privateKeyPath}`);
  }

  const privateKey = fs.readFileSync(privateKeyPath, 'utf8');
  return decryptRsaFileWithKey(inputPath, privateKey, outputPath);
}

function decryptRsaFileWithKey(inputPath, privateKey, outputPath = null) {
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

  const encKeyLength = data.readUInt16BE(offset);
  offset += 2;

  const encryptedKey = data.slice(offset, offset + encKeyLength);
  offset += encKeyLength;

  const iv = data.slice(offset, offset + IV_LENGTH);
  offset += IV_LENGTH;

  const authTag = data.slice(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;

  const encryptedData = data.slice(offset);

  let aesKey;
  try {
    aesKey = crypto.privateDecrypt(
      { key: privateKey, padding: RSA_PADDING },
      encryptedKey
    );
  } catch (err) {
    decryptLog(inputPath, 'RSA-4096+AES-256-GCM', 'failed');
    throw new Error('解密失败：私钥错误或文件已损坏');
  }

  const decipher = crypto.createDecipheriv(AES_ALGORITHM, aesKey, iv);
  decipher.setAuthTag(authTag);

  let decrypted;
  try {
    decrypted = Buffer.concat([decipher.update(encryptedData), decipher.final()]);
  } catch (err) {
    decryptLog(inputPath, 'RSA-4096+AES-256-GCM', 'failed');
    throw new Error('解密失败：认证失败，文件可能已被篡改');
  }

  let finalOutput = outputPath;
  if (!finalOutput) {
    if (inputPath.endsWith('.rsaenc')) {
      finalOutput = inputPath.slice(0, -7);
    } else {
      finalOutput = inputPath + '.decrypted';
    }
  }

  ensureDir(path.dirname(finalOutput));
  fs.writeFileSync(finalOutput, decrypted);

  decryptLog(inputPath, 'RSA-4096+AES-256-GCM', 'success', finalOutput);

  return {
    input: inputPath,
    output: finalOutput,
    size: decrypted.length,
  };
}

function signFile(inputPath, privateKeyPath, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  if (!fileExists(privateKeyPath)) {
    throw new Error(`私钥文件不存在: ${privateKeyPath}`);
  }

  const data = fs.readFileSync(inputPath);
  const privateKey = fs.readFileSync(privateKeyPath, 'utf8');

  return signDataWithKey(data, privateKey, inputPath, outputPath);
}

function signFileWithKey(inputPath, privateKey, outputPath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }

  const data = fs.readFileSync(inputPath);
  return signDataWithKey(data, privateKey, inputPath, outputPath);
}

function signDataWithKey(data, privateKey, inputPath = 'data', outputPath = null) {
  const sign = crypto.createSign('SHA256');
  sign.update(data);
  sign.end();

  const signature = sign.sign(privateKey);

  const sigFile = Buffer.concat([
    SIGN_MAGIC,
    Buffer.from([VERSION]),
    Buffer.alloc(4).fill(0),
    signature,
  ]);
  sigFile.writeUInt32BE(signature.length, 5);

  const finalOutput = outputPath || (inputPath + '.sig');
  fs.writeFileSync(finalOutput, sigFile);

  logOperation('sign', {
    file: inputPath,
    algorithm: 'RSA-SHA256',
    signatureFile: finalOutput,
    status: 'success',
  });

  return {
    input: inputPath,
    signature: finalOutput,
  };
}

function verifyFile(inputPath, publicKeyPath, signaturePath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }
  if (!fileExists(publicKeyPath)) {
    throw new Error(`公钥文件不存在: ${publicKeyPath}`);
  }

  const publicKey = fs.readFileSync(publicKeyPath, 'utf8');
  return verifyDataWithKey(inputPath, publicKey, signaturePath);
}

function verifyFileWithKey(inputPath, publicKey, signaturePath = null) {
  if (!fileExists(inputPath)) {
    throw new Error(`文件不存在: ${inputPath}`);
  }

  return verifyDataWithKey(inputPath, publicKey, signaturePath);
}

function verifyDataWithKey(inputPath, publicKey, signaturePath = null) {
  const sigPath = signaturePath || (inputPath + '.sig');
  if (!fileExists(sigPath)) {
    throw new Error(`签名文件不存在: ${sigPath}`);
  }

  const data = fs.readFileSync(inputPath);
  const sigFileData = fs.readFileSync(sigPath);

  if (sigFileData.length < SIGN_MAGIC.length + 5) {
    throw new Error('无效的签名文件');
  }

  const magic = sigFileData.slice(0, SIGN_MAGIC.length);
  if (!magic.equals(SIGN_MAGIC)) {
    throw new Error('无效的签名文件：magic bytes 不匹配');
  }

  const sigLength = sigFileData.readUInt32BE(5);
  const signature = sigFileData.slice(9, 9 + sigLength);

  const verify = crypto.createVerify('SHA256');
  verify.update(data);
  verify.end();

  const isValid = verify.verify(publicKey, signature);

  logOperation('verify', {
    file: inputPath,
    algorithm: 'RSA-SHA256',
    valid: isValid,
    status: isValid ? 'success' : 'failed',
  });

  return {
    file: inputPath,
    valid: isValid,
  };
}

module.exports = {
  generateKeyPair,
  generateKeyPairSync,
  encryptRsaFile,
  encryptRsaFileWithKey,
  decryptRsaFile,
  decryptRsaFileWithKey,
  signFile,
  signFileWithKey,
  verifyFile,
  verifyFileWithKey,
  RSA_KEY_SIZE,
};
