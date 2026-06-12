const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { fileExists, isDirectory, formatBytes } = require('./utils');
const { logOperation } = require('./logger');

const BASELINE_FILENAME = '.cryptobox-baseline.json';
const WATCHIGNORE_FILENAME = '.watchignore';

function parseWatchignore(dirPath) {
  const ignorePath = path.join(dirPath, WATCHIGNORE_FILENAME);
  const patterns = [];

  if (fileExists(ignorePath)) {
    const content = fs.readFileSync(ignorePath, 'utf8');
    const lines = content.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    for (const line of lines) {
      patterns.push(line);
    }
  }

  patterns.push(BASELINE_FILENAME);
  patterns.push(WATCHIGNORE_FILENAME);
  patterns.push('.cryptobox-logs/**');
  patterns.push('.git/**');
  patterns.push('node_modules/**');

  return patterns;
}

function matchIgnorePattern(relativePath, patterns) {
  const normalized = relativePath.replace(/\\/g, '/');
  const parts = normalized.split('/');

  for (const pattern of patterns) {
    let pat = pattern;
    let negated = false;

    if (pat.startsWith('!')) {
      negated = true;
      pat = pat.slice(1);
    }

    const regex = patternToRegex(pat);
    let matched = false;

    if (pat.startsWith('**/') || pat.endsWith('/**')) {
      if (regex.test(normalized)) {
        matched = true;
      }
    } else if (pat.includes('/')) {
      if (regex.test(normalized)) {
        matched = true;
      }
    } else {
      for (const part of parts) {
        if (regex.test(part)) {
          matched = true;
          break;
        }
      }
    }

    if (matched) {
      return !negated;
    }
  }

  return false;
}

function patternToRegex(pattern) {
  let regexStr = pattern
    .replace(/\./g, '\\.')
    .replace(/\*\*/g, '::::DOUBLE_STAR::::')
    .replace(/\*/g, '[^/]*')
    .replace(/::::DOUBLE_STAR::::/g, '.*')
    .replace(/\?/g, '[^/]');

  if (pattern.endsWith('/')) {
    regexStr += '.*';
  }

  return new RegExp('^' + regexStr + '$');
}

function getFilesForWatch(dirPath, patterns) {
  const results = [];
  const absDir = path.resolve(dirPath);

  function walk(currentPath) {
    const items = fs.readdirSync(currentPath);
    for (const item of items) {
      const fullPath = path.join(currentPath, item);
      const relativePath = path.relative(absDir, fullPath).replace(/\\/g, '/');

      if (matchIgnorePattern(relativePath, patterns)) {
        continue;
      }

      const stat = fs.statSync(fullPath);
      if (stat.isDirectory()) {
        walk(fullPath);
      } else if (stat.isFile()) {
        results.push({ fullPath, relativePath, stat });
      }
    }
  }

  walk(absDir);
  return results;
}

function computeFileHash(filePath) {
  const content = fs.readFileSync(filePath);
  const hash = crypto.createHash('sha256');
  hash.update(content);
  return hash.digest('hex');
}

function createBaseline(dirPath) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }

  const patterns = parseWatchignore(dirPath);
  const files = getFilesForWatch(dirPath, patterns);
  const baseline = {
    version: 1,
    createdAt: new Date().toISOString(),
    directory: path.resolve(dirPath),
    files: {},
  };

  for (const file of files) {
    const hash = computeFileHash(file.fullPath);
    baseline.files[file.relativePath] = {
      path: file.relativePath,
      size: file.stat.size,
      sha256: hash,
      modifiedAt: file.stat.mtime.toISOString(),
    };
  }

  const baselinePath = path.join(dirPath, BASELINE_FILENAME);
  fs.writeFileSync(baselinePath, JSON.stringify(baseline, null, 2), 'utf8');

  logOperation('watch-init', {
    directory: dirPath,
    fileCount: Object.keys(baseline.files).length,
    status: 'success',
  });

  return {
    baselinePath,
    fileCount: Object.keys(baseline.files).length,
    createdAt: baseline.createdAt,
  };
}

function loadBaseline(dirPath) {
  const baselinePath = path.join(dirPath, BASELINE_FILENAME);
  if (!fileExists(baselinePath)) {
    throw new Error('基线文件不存在，请先使用 watch init 创建基线');
  }
  return JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
}

function checkDirectory(dirPath) {
  const baseline = loadBaseline(dirPath);
  const patterns = parseWatchignore(dirPath);
  const currentFiles = getFilesForWatch(dirPath, patterns);

  const baselinePaths = new Set(Object.keys(baseline.files));
  const currentPaths = new Set(currentFiles.map(f => f.relativePath));

  const added = [];
  const removed = [];
  const modified = [];
  const unchanged = [];

  for (const file of currentFiles) {
    if (!baselinePaths.has(file.relativePath)) {
      const hash = computeFileHash(file.fullPath);
      added.push({
        path: file.relativePath,
        size: file.stat.size,
        sha256: hash,
        modifiedAt: file.stat.mtime.toISOString(),
      });
    } else {
      const baselineEntry = baseline.files[file.relativePath];
      const currentHash = computeFileHash(file.fullPath);
      if (currentHash !== baselineEntry.sha256) {
        const diffSummary = computeDiffSummary(
          baselineEntry.sha256,
          currentHash,
          baselineEntry.size,
          file.stat.size
        );
        modified.push({
          path: file.relativePath,
          oldSize: baselineEntry.size,
          newSize: file.stat.size,
          oldSha256: baselineEntry.sha256,
          newSha256: currentHash,
          oldModifiedAt: baselineEntry.modifiedAt,
          newModifiedAt: file.stat.mtime.toISOString(),
          diffSummary,
        });
      } else {
        unchanged.push({
          path: file.relativePath,
          size: file.stat.size,
          sha256: currentHash,
        });
      }
    }
  }

  for (const baselinePath of baselinePaths) {
    if (!currentPaths.has(baselinePath)) {
      const entry = baseline.files[baselinePath];
      removed.push({
        path: baselinePath,
        size: entry.size,
        sha256: entry.sha256,
        modifiedAt: entry.modifiedAt,
      });
    }
  }

  logOperation('watch-check', {
    directory: dirPath,
    added: added.length,
    removed: removed.length,
    modified: modified.length,
    unchanged: unchanged.length,
    status: 'success',
  });

  return {
    directory: dirPath,
    checkedAt: new Date().toISOString(),
    baselineCreatedAt: baseline.createdAt,
    totalFiles: currentFiles.length,
    baselineFiles: baselinePaths.size,
    added,
    removed,
    modified,
    unchanged,
    hasChanges: added.length > 0 || removed.length > 0 || modified.length > 0,
  };
}

function computeDiffSummary(oldHash, newHash, oldSize, newSize) {
  const sizeDiff = newSize - oldSize;
  const sizeDiffStr = sizeDiff >= 0 ? `+${formatBytes(sizeDiff)}` : `-${formatBytes(Math.abs(sizeDiff))}`;

  let changes = 0;
  const minLen = Math.min(oldHash.length, newHash.length);
  for (let i = 0; i < minLen; i++) {
    if (oldHash[i] !== newHash[i]) {
      changes++;
    }
  }
  changes += Math.abs(oldHash.length - newHash.length);
  const changePercent = ((changes / Math.max(oldHash.length, newHash.length)) * 100).toFixed(1);

  return {
    sizeChange: sizeDiffStr,
    hashChanges: changes,
    hashChangePercent: changePercent + '%',
    sizeDifference: sizeDiff,
  };
}

function formatAlert(result) {
  const lines = [];
  const now = new Date().toLocaleString('zh-CN');

  lines.push(`[${now}] ⚠️  检测到文件变更！`);
  lines.push(`  目录: ${result.directory}`);

  if (result.added.length > 0) {
    lines.push(`  新增文件 (${result.added.length}):`);
    for (const f of result.added) {
      lines.push(`    + ${f.path} (${formatBytes(f.size)})`);
    }
  }

  if (result.removed.length > 0) {
    lines.push(`  删除文件 (${result.removed.length}):`);
    for (const f of result.removed) {
      lines.push(`    - ${f.path}`);
    }
  }

  if (result.modified.length > 0) {
    lines.push(`  修改文件 (${result.modified.length}):`);
    for (const f of result.modified) {
      lines.push(`    * ${f.path} (大小变化: ${f.diffSummary.sizeChange})`);
    }
  }

  return lines.join('\n');
}

function autoWatch(dirPath, intervalSeconds = 30, logCallback = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }

  const logDir = path.join(dirPath, '.cryptobox-logs');
  const logFile = path.join(logDir, 'watch.log');

  function writeLog(message) {
    try {
      if (!fs.existsSync(logDir)) {
        fs.mkdirSync(logDir, { recursive: true });
      }
      const timestamp = new Date().toISOString();
      fs.appendFileSync(logFile, `[${timestamp}] ${message}\n`, 'utf8');
    } catch (err) {
      // ignore
    }
  }

  let lastCheckResult = null;
  let isRunning = true;

  function doCheck() {
    if (!isRunning) return;

    try {
      const result = checkDirectory(dirPath);
      if (result.hasChanges) {
        const alertMsg = formatAlert(result);
        console.log('\n' + alertMsg);
        writeLog(alertMsg);
        if (logCallback) {
          logCallback(result);
        }
        lastCheckResult = result;
      }
    } catch (err) {
      const errMsg = `检查失败: ${err.message}`;
      console.error(`[${new Date().toLocaleString('zh-CN')}] ${errMsg}`);
      writeLog(errMsg);
    }
  }

  console.log(`开始监控目录: ${dirPath}`);
  console.log(`检查间隔: ${intervalSeconds} 秒`);
  console.log(`日志文件: ${logFile}`);
  console.log('按 Ctrl+C 停止监控\n');

  writeLog(`开始监控目录: ${dirPath}，间隔 ${intervalSeconds} 秒`);

  doCheck();
  const interval = setInterval(doCheck, intervalSeconds * 1000);

  function stop() {
    isRunning = false;
    clearInterval(interval);
    writeLog('监控已停止');
    console.log('\n监控已停止');
  }

  return {
    stop,
    getLastResult: () => lastCheckResult,
    logFile,
  };
}

module.exports = {
  createBaseline,
  checkDirectory,
  autoWatch,
  loadBaseline,
  BASELINE_FILENAME,
  WATCHIGNORE_FILENAME,
};
