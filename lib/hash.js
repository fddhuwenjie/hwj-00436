const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { fileExists, isDirectory, getFilesRecursive } = require('./utils');
const { logOperation } = require('./logger');

const SUPPORTED_ALGORITHMS = ['md5', 'sha1', 'sha256', 'sha512'];

function computeHash(filePath, algorithm = 'sha256') {
  if (!fileExists(filePath)) {
    throw new Error(`文件不存在: ${filePath}`);
  }
  
  const algo = algorithm.toLowerCase();
  if (!SUPPORTED_ALGORITHMS.includes(algo)) {
    throw new Error(`不支持的哈希算法: ${algorithm}。支持的算法: ${SUPPORTED_ALGORITHMS.join(', ')}`);
  }
  
  const content = fs.readFileSync(filePath);
  const hash = crypto.createHash(algo);
  hash.update(content);
  const digest = hash.digest('hex');
  
  logOperation('hash', {
    file: filePath,
    algorithm: algo.toUpperCase(),
    hash: digest,
    status: 'success',
  });
  
  return {
    file: filePath,
    algorithm: algo,
    hash: digest,
  };
}

function verifyHash(filePath, expectedHash, algorithm = null) {
  if (!fileExists(filePath)) {
    throw new Error(`文件不存在: ${filePath}`);
  }
  
  let algo = algorithm;
  if (!algo) {
    const len = expectedHash.length;
    if (len === 32) algo = 'md5';
    else if (len === 40) algo = 'sha1';
    else if (len === 64) algo = 'sha256';
    else if (len === 128) algo = 'sha512';
    else throw new Error('无法自动识别哈希算法，请指定算法');
  }
  
  const result = computeHash(filePath, algo);
  const isValid = result.hash.toLowerCase() === expectedHash.toLowerCase();
  
  logOperation('checksum', {
    file: filePath,
    algorithm: algo.toUpperCase(),
    expected: expectedHash,
    actual: result.hash,
    valid: isValid,
    status: isValid ? 'success' : 'failed',
  });
  
  return {
    file: filePath,
    algorithm: algo,
    expected: expectedHash,
    actual: result.hash,
    valid: isValid,
  };
}

function hashDirectory(dirPath, algorithm = 'sha256', outputFile = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }
  
  const algo = algorithm.toLowerCase();
  if (!SUPPORTED_ALGORITHMS.includes(algo)) {
    throw new Error(`不支持的哈希算法: ${algorithm}`);
  }
  
  const files = getFilesRecursive(dirPath).sort();
  const results = [];
  
  for (const filePath of files) {
    const result = computeHash(filePath, algo);
    results.push(result);
  }
  
  if (outputFile) {
    const lines = results.map(r => {
      const relativePath = path.relative(dirPath, r.file);
      return `${r.hash}  ${relativePath}`;
    });
    fs.writeFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
  }
  
  return {
    directory: dirPath,
    algorithm: algo,
    fileCount: results.length,
    outputFile,
    results,
  };
}

function verifyChecksumFile(checksumFilePath, baseDir = '.') {
  if (!fileExists(checksumFilePath)) {
    throw new Error(`校验和文件不存在: ${checksumFilePath}`);
  }
  
  const content = fs.readFileSync(checksumFilePath, 'utf8');
  const lines = content.trim().split('\n').filter(Boolean);
  
  let algorithm = 'sha256';
  const firstHash = lines[0] ? lines[0].split(/\s+/)[0] : '';
  if (firstHash.length === 32) algorithm = 'md5';
  else if (firstHash.length === 40) algorithm = 'sha1';
  else if (firstHash.length === 64) algorithm = 'sha256';
  else if (firstHash.length === 128) algorithm = 'sha512';
  
  const results = [];
  let allValid = true;
  
  for (const line of lines) {
    const match = line.match(/^([a-fA-F0-9]+)\s+(.+)$/);
    if (!match) continue;
    
    const expectedHash = match[1];
    const relativePath = match[2];
    const filePath = path.join(baseDir, relativePath);
    
    if (!fileExists(filePath)) {
      results.push({
        file: filePath,
        expected: expectedHash,
        actual: null,
        valid: false,
        missing: true,
      });
      allValid = false;
      continue;
    }
    
    const result = verifyHash(filePath, expectedHash, algorithm);
    results.push(result);
    if (!result.valid) allValid = false;
  }
  
  return {
    checksumFile: checksumFilePath,
    algorithm,
    total: results.length,
    valid: results.filter(r => r.valid).length,
    invalid: results.filter(r => !r.valid && !r.missing).length,
    missing: results.filter(r => r.missing).length,
    allValid,
    results,
  };
}

module.exports = {
  computeHash,
  verifyHash,
  hashDirectory,
  verifyChecksumFile,
  SUPPORTED_ALGORITHMS,
};
