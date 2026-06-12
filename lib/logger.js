const fs = require('fs');
const path = require('path');
const { ensureDir } = require('./utils');

const LOG_DIR = path.join(process.cwd(), '.cryptobox-logs');
const LOG_FILE = path.join(LOG_DIR, 'operations.log');

function getTimestamp() {
  const now = new Date();
  return now.toISOString();
}

function logOperation(operation, details) {
  try {
    ensureDir(LOG_DIR);
    
    const logEntry = {
      timestamp: getTimestamp(),
      operation,
      ...details,
    };
    
    const logLine = JSON.stringify(logEntry) + '\n';
    fs.appendFileSync(LOG_FILE, logLine, 'utf8');
  } catch (err) {
    // 静默失败，日志不应阻塞主操作
  }
}

function encryptLog(file, algorithm, status, outputFile = null) {
  logOperation('encrypt', {
    file,
    algorithm,
    status,
    outputFile,
  });
}

function decryptLog(file, algorithm, status, outputFile = null) {
  logOperation('decrypt', {
    file,
    algorithm,
    status,
    outputFile,
  });
}

function getLogs(limit = 50) {
  try {
    if (!fs.existsSync(LOG_FILE)) {
      return [];
    }
    const content = fs.readFileSync(LOG_FILE, 'utf8');
    const lines = content.trim().split('\n').filter(Boolean);
    const recent = lines.slice(-limit);
    return recent.map(line => {
      try {
        return JSON.parse(line);
      } catch {
        return { raw: line };
      }
    });
  } catch (err) {
    return [];
  }
}

module.exports = {
  logOperation,
  encryptLog,
  decryptLog,
  getLogs,
  LOG_FILE,
};
