const fs = require('fs');
const path = require('path');

function fileExists(filePath) {
  try {
    return fs.existsSync(filePath);
  } catch (err) {
    return false;
  }
}

function isDirectory(filePath) {
  try {
    return fs.statSync(filePath).isDirectory();
  } catch (err) {
    return false;
  }
}

function isFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (err) {
    return false;
  }
}

function getFileSize(filePath) {
  try {
    return fs.statSync(filePath).size;
  } catch (err) {
    return 0;
  }
}

function walkDirectory(dirPath, callback) {
  const items = fs.readdirSync(dirPath);
  for (const item of items) {
    const fullPath = path.join(dirPath, item);
    const stat = fs.statSync(fullPath);
    if (stat.isDirectory()) {
      walkDirectory(fullPath, callback);
    } else if (stat.isFile()) {
      callback(fullPath);
    }
  }
}

function getFilesRecursive(dirPath) {
  const files = [];
  walkDirectory(dirPath, (filePath) => {
    files.push(filePath);
  });
  return files;
}

function ensureDir(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatTime(seconds) {
  if (seconds < 60) return seconds.toFixed(2) + ' 秒';
  if (seconds < 3600) return (seconds / 60).toFixed(2) + ' 分钟';
  if (seconds < 86400) return (seconds / 3600).toFixed(2) + ' 小时';
  if (seconds < 31536000) return (seconds / 86400).toFixed(2) + ' 天';
  return (seconds / 31536000).toFixed(2) + ' 年';
}

function resolvePath(inputPath) {
  return path.resolve(process.cwd(), inputPath);
}

module.exports = {
  fileExists,
  isDirectory,
  isFile,
  getFileSize,
  walkDirectory,
  getFilesRecursive,
  ensureDir,
  formatBytes,
  formatTime,
  resolvePath,
};
