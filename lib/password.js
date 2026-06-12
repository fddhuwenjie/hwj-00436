const crypto = require('crypto');
const fs = require('fs');
const { fileExists, formatTime } = require('./utils');

const CHAR_SETS = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  numbers: '0123456789',
  symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?/~',
};

const DEFAULT_LENGTH = 16;

function generatePassword(length = DEFAULT_LENGTH, options = {}) {
  let charset = '';
  const sets = [];
  
  if (options.lowercase !== false) {
    charset += CHAR_SETS.lowercase;
    sets.push(CHAR_SETS.lowercase);
  }
  if (options.uppercase !== false) {
    charset += CHAR_SETS.uppercase;
    sets.push(CHAR_SETS.uppercase);
  }
  if (options.numbers !== false) {
    charset += CHAR_SETS.numbers;
    sets.push(CHAR_SETS.numbers);
  }
  if (options.symbols) {
    charset += CHAR_SETS.symbols;
    sets.push(CHAR_SETS.symbols);
  }
  
  if (options.custom) {
    charset += options.custom;
    sets.push(options.custom);
  }
  
  if (charset.length === 0) {
    throw new Error('字符集不能为空');
  }
  
  if (length < sets.length) {
    throw new Error(`密码长度至少需要 ${sets.length} 位（每个字符集至少一位）`);
  }
  
  const password = [];
  
  for (const set of sets) {
    const idx = crypto.randomInt(set.length);
    password.push(set[idx]);
  }
  
  for (let i = password.length; i < length; i++) {
    const idx = crypto.randomInt(charset.length);
    password.push(charset[idx]);
  }
  
  for (let i = password.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [password[i], password[j]] = [password[j], password[i]];
  }
  
  const result = password.join('');
  const entropy = calculatePasswordEntropy(result);
  
  return {
    password: result,
    length,
    entropy: entropy.entropy,
    charsetSize: charset.length,
  };
}

function calculatePasswordEntropy(password) {
  if (!password || password.length === 0) {
    return { entropy: 0, charsetSize: 0 };
  }
  
  let hasLower = false;
  let hasUpper = false;
  let hasNumber = false;
  let hasSymbol = false;
  const uniqueChars = new Set();
  
  for (const char of password) {
    uniqueChars.add(char);
    if (/[a-z]/.test(char)) hasLower = true;
    else if (/[A-Z]/.test(char)) hasUpper = true;
    else if (/[0-9]/.test(char)) hasNumber = true;
    else hasSymbol = true;
  }
  
  let charsetSize = 0;
  if (hasLower) charsetSize += 26;
  if (hasUpper) charsetSize += 26;
  if (hasNumber) charsetSize += 10;
  if (hasSymbol) charsetSize += 32;
  
  if (charsetSize === 0) {
    charsetSize = uniqueChars.size;
  }
  
  const entropy = password.length * Math.log2(charsetSize);
  
  return {
    entropy: Math.round(entropy * 100) / 100,
    charsetSize,
    length: password.length,
  };
}

function calculateFileEntropy(filePath) {
  if (!fileExists(filePath)) {
    throw new Error(`文件不存在: ${filePath}`);
  }
  
  const data = fs.readFileSync(filePath);
  const freq = new Map();
  
  for (const byte of data) {
    freq.set(byte, (freq.get(byte) || 0) + 1);
  }
  
  let entropy = 0;
  const total = data.length;
  
  for (const count of freq.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  
  return {
    file: filePath,
    size: total,
    entropy: Math.round(entropy * 1000) / 1000,
    maxEntropy: 8,
    uniqueBytes: freq.size,
    bits: Math.round(entropy * total),
  };
}

function estimateBruteforce(password, options = {}) {
  const { entropy, charsetSize, length } = typeof password === 'string'
    ? calculatePasswordEntropy(password)
    : password;
  
  const guessesPerSecond = options.guessesPerSecond || 1e9;
  
  const totalCombinations = Math.pow(charsetSize, length);
  const averageAttempts = totalCombinations / 2;
  const seconds = averageAttempts / guessesPerSecond;
  
  let strength = '极弱';
  if (entropy >= 128) strength = '极强';
  else if (entropy >= 100) strength = '强';
  else if (entropy >= 64) strength = '中等';
  else if (entropy >= 40) strength = '弱';
  
  return {
    entropy,
    charsetSize,
    length,
    totalCombinations,
    guessesPerSecond,
    averageAttempts,
    estimatedTime: seconds,
    estimatedTimeFormatted: formatTime(seconds),
    strength,
  };
}

module.exports = {
  generatePassword,
  calculatePasswordEntropy,
  calculateFileEntropy,
  estimateBruteforce,
  CHAR_SETS,
  DEFAULT_LENGTH,
};
