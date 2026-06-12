const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { fileExists, isDirectory, isFile, getFileSize, getFilesRecursive, formatBytes } = require('./utils');
const { logOperation } = require('./logger');

const DEFAULT_PASSES = 3;
const CHUNK_SIZE = 64 * 1024;

function shredFile(filePath, passes = DEFAULT_PASSES, onProgress = null) {
  if (!fileExists(filePath)) {
    throw new Error(`文件不存在: ${filePath}`);
  }
  if (!isFile(filePath)) {
    throw new Error(`不是文件: ${filePath}`);
  }
  
  const fileSize = getFileSize(filePath);
  const fd = fs.openSync(filePath, 'r+');
  
  try {
    for (let pass = 1; pass <= passes; pass++) {
      let position = 0;
      
      while (position < fileSize) {
        const remaining = fileSize - position;
        const writeSize = Math.min(CHUNK_SIZE, remaining);
        const randomData = crypto.randomBytes(writeSize);
        
        fs.writeSync(fd, randomData, 0, writeSize, position);
        position += writeSize;
        
        if (onProgress) {
          const totalProgress = ((pass - 1) + (position / fileSize)) / passes;
          onProgress({
            file: filePath,
            pass,
            totalPasses: passes,
            position,
            fileSize,
            progress: totalProgress,
          });
        }
      }
      
      fs.fsyncSync(fd);
    }
    
    fs.closeSync(fd);
    fs.unlinkSync(filePath);
    
    logOperation('shred', {
      file: filePath,
      size: fileSize,
      passes,
      status: 'success',
    });
    
    return {
      file: filePath,
      size: fileSize,
      passes,
      deleted: true,
    };
  } catch (err) {
    try { fs.closeSync(fd); } catch (e) {}
    throw err;
  }
}

function shredFiles(filePaths, passes = DEFAULT_PASSES, onProgress = null) {
  const results = [];
  let totalSize = 0;
  let processedSize = 0;
  
  for (const filePath of filePaths) {
    if (fileExists(filePath) && isFile(filePath)) {
      totalSize += getFileSize(filePath);
    }
  }
  
  for (const filePath of filePaths) {
    if (!fileExists(filePath) || !isFile(filePath)) {
      results.push({
        file: filePath,
        error: '文件不存在或不是普通文件',
        deleted: false,
      });
      continue;
    }
    
    const fileSize = getFileSize(filePath);
    let fileStartSize = processedSize;
    
    const result = shredFile(filePath, passes, (progress) => {
      if (onProgress) {
        const overallProgress = totalSize > 0 
          ? (fileStartSize + progress.position) / totalSize 
          : 0;
        onProgress({
          ...progress,
          overallProgress,
          totalFiles: filePaths.length,
          currentFileIndex: results.length,
        });
      }
    });
    
    processedSize += fileSize;
    results.push(result);
  }
  
  return {
    files: results.length,
    deleted: results.filter(r => r.deleted).length,
    totalSize,
    results,
  };
}

function shredDirectory(dirPath, passes = DEFAULT_PASSES, recursive = true, onProgress = null) {
  if (!isDirectory(dirPath)) {
    throw new Error(`不是目录: ${dirPath}`);
  }
  
  const files = recursive ? getFilesRecursive(dirPath) : 
    fs.readdirSync(dirPath)
      .map(f => path.join(dirPath, f))
      .filter(f => isFile(f));
  
  return shredFiles(files, passes, onProgress);
}

function shredByPattern(pattern, baseDir = '.', passes = DEFAULT_PASSES, onProgress = null) {
  const files = matchFiles(pattern, baseDir);
  return shredFiles(files, passes, onProgress);
}

function matchFiles(pattern, baseDir = '.') {
  const matched = [];
  const regex = globToRegex(pattern);
  
  function search(dir) {
    const items = fs.readdirSync(dir);
    for (const item of items) {
      const fullPath = path.join(dir, item);
      const stat = fs.statSync(fullPath);
      
      if (stat.isFile()) {
        const relativePath = path.relative(baseDir, fullPath);
        if (regex.test(relativePath) || regex.test(item)) {
          matched.push(fullPath);
        }
      } else if (stat.isDirectory()) {
        search(fullPath);
      }
    }
  }
  
  search(baseDir);
  return matched;
}

function globToRegex(pattern) {
  let regexStr = '^';
  let i = 0;
  
  while (i < pattern.length) {
    const char = pattern[i];
    
    if (char === '*') {
      if (pattern[i + 1] === '*') {
        regexStr += '.*';
        i += 2;
      } else {
        regexStr += '[^/\\\\]*';
        i += 1;
      }
    } else if (char === '?') {
      regexStr += '[^/\\\\]';
      i += 1;
    } else if ('.+^$(){}[]|\\'.includes(char)) {
      regexStr += '\\' + char;
      i += 1;
    } else {
      regexStr += char;
      i += 1;
    }
  }
  
  regexStr += '$';
  return new RegExp(regexStr);
}

module.exports = {
  shredFile,
  shredFiles,
  shredDirectory,
  shredByPattern,
  matchFiles,
  DEFAULT_PASSES,
};
