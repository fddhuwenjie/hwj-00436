const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');
const { 
  encryptFile, 
  decryptFile, 
  encryptDirectory, 
  decryptDirectory 
} = require('./symmetric');
const { 
  encryptRsaFile, 
  decryptRsaFile,
  signFile,
  verifyFile,
} = require('./asymmetric');
const { 
  computeHash, 
  hashDirectory,
  verifyChecksumFile,
} = require('./hash');
const { 
  shredFile, 
  shredFiles,
  shredDirectory,
  shredByPattern,
} = require('./shred');
const { fileExists, isDirectory, resolvePath, ensureDir } = require('./utils');
const { logOperation } = require('./logger');

function loadBatchConfig(configPath) {
  if (!fileExists(configPath)) {
    throw new Error(`配置文件不存在: ${configPath}`);
  }
  
  const content = fs.readFileSync(configPath, 'utf8');
  const config = yaml.load(content);
  
  if (!config || typeof config !== 'object') {
    throw new Error('配置文件格式无效');
  }
  
  if (!config.tasks || !Array.isArray(config.tasks)) {
    throw new Error('配置文件必须包含 tasks 数组');
  }
  
  return config;
}

function resolveBatchPaths(config, configDir) {
  const resolve = (p) => {
    if (!p) return p;
    if (path.isAbsolute(p)) return p;
    return path.resolve(configDir, p);
  };
  
  if (config.output) {
    config.output = resolve(config.output);
  }
  
  if (config.passwordFile) {
    config.passwordFile = resolve(config.passwordFile);
  }
  
  for (const task of config.tasks) {
    if (task.input) {
      task.input = resolve(task.input);
    }
    if (task.output) {
      task.output = resolve(task.output);
    }
    if (task.publicKey) {
      task.publicKey = resolve(task.publicKey);
    }
    if (task.privateKey) {
      task.privateKey = resolve(task.privateKey);
    }
    if (task.signature) {
      task.signature = resolve(task.signature);
    }
    if (task.checksumFile) {
      task.checksumFile = resolve(task.checksumFile);
    }
    if (task.baseDir) {
      task.baseDir = resolve(task.baseDir);
    }
  }
  
  return config;
}

function getPassword(task, config) {
  if (task.password) {
    return task.password;
  }
  if (config.password) {
    return config.password;
  }
  if (task.passwordFile) {
    return fs.readFileSync(task.passwordFile, 'utf8').trim();
  }
  if (config.passwordFile) {
    return fs.readFileSync(config.passwordFile, 'utf8').trim();
  }
  return null;
}

function executeTask(task, config) {
  const action = task.action || task.type;
  
  switch (action) {
    case 'encrypt':
      return executeEncryptTask(task, config);
    case 'decrypt':
      return executeDecryptTask(task, config);
    case 'encrypt-rsa':
    case 'encrypt_rsa':
      return executeEncryptRsaTask(task, config);
    case 'decrypt-rsa':
    case 'decrypt_rsa':
      return executeDecryptRsaTask(task, config);
    case 'sign':
      return executeSignTask(task, config);
    case 'verify':
      return executeVerifyTask(task, config);
    case 'hash':
      return executeHashTask(task, config);
    case 'checksum':
      return executeChecksumTask(task, config);
    case 'shred':
      return executeShredTask(task, config);
    default:
      throw new Error(`未知的任务类型: ${action}`);
  }
}

function executeEncryptTask(task, config) {
  const password = getPassword(task, config);
  if (!password) {
    throw new Error('加密任务需要密码');
  }
  
  const input = task.input;
  const output = task.output;
  
  if (isDirectory(input)) {
    return encryptDirectory(input, password, output);
  } else {
    return encryptFile(input, password, output);
  }
}

function executeDecryptTask(task, config) {
  const password = getPassword(task, config);
  if (!password) {
    throw new Error('解密任务需要密码');
  }
  
  const input = task.input;
  const output = task.output;
  
  if (isDirectory(input)) {
    return decryptDirectory(input, password, output);
  } else {
    return decryptFile(input, password, output);
  }
}

function executeEncryptRsaTask(task, config) {
  const publicKey = task.publicKey || config.publicKey;
  if (!publicKey) {
    throw new Error('RSA加密任务需要公钥');
  }
  
  return encryptRsaFile(task.input, publicKey, task.output);
}

function executeDecryptRsaTask(task, config) {
  const privateKey = task.privateKey || config.privateKey;
  if (!privateKey) {
    throw new Error('RSA解密任务需要私钥');
  }
  
  return decryptRsaFile(task.input, privateKey, task.output);
}

function executeSignTask(task, config) {
  const privateKey = task.privateKey || config.privateKey;
  if (!privateKey) {
    throw new Error('签名任务需要私钥');
  }
  
  return signFile(task.input, privateKey, task.output || task.signature);
}

function executeVerifyTask(task, config) {
  const publicKey = task.publicKey || config.publicKey;
  if (!publicKey) {
    throw new Error('验证任务需要公钥');
  }
  
  return verifyFile(task.input, publicKey, task.signature);
}

function executeHashTask(task, config) {
  const algorithm = task.algorithm || 'sha256';
  
  if (isDirectory(task.input)) {
    return hashDirectory(task.input, algorithm, task.output);
  } else {
    const result = computeHash(task.input, algorithm);
    if (task.output) {
      fs.writeFileSync(task.output, `${result.hash}  ${path.basename(task.input)}\n`);
    }
    return result;
  }
}

function executeChecksumTask(task, config) {
  return verifyChecksumFile(task.checksumFile, task.baseDir || path.dirname(task.checksumFile));
}

function executeShredTask(task, config) {
  const passes = task.passes || 3;
  
  if (task.pattern) {
    return shredByPattern(task.pattern, task.baseDir || '.', passes);
  }
  
  if (isDirectory(task.input)) {
    return shredDirectory(task.input, passes, task.recursive !== false);
  } else if (Array.isArray(task.files)) {
    return shredFiles(task.files, passes);
  } else {
    return shredFile(task.input, passes);
  }
}

function runBatch(configPath) {
  const configDir = path.dirname(path.resolve(configPath));
  let config = loadBatchConfig(configPath);
  config = resolveBatchPaths(config, configDir);
  
  const results = [];
  const startTime = Date.now();
  
  logOperation('batch_start', {
    configFile: configPath,
    taskCount: config.tasks.length,
  });
  
  for (let i = 0; i < config.tasks.length; i++) {
    const task = config.tasks[i];
    let taskResult = {
      index: i + 1,
      action: task.action || task.type,
      input: task.input || task.pattern,
      status: 'success',
    };
    
    try {
      const result = executeTask(task, config);
      taskResult.result = result;
    } catch (err) {
      taskResult.status = 'failed';
      taskResult.error = err.message;
      
      if (task.continueOnError === false || config.stopOnError) {
        taskResult.stopped = true;
        results.push(taskResult);
        
        logOperation('batch_end', {
          configFile: configPath,
          taskCount: config.tasks.length,
          completed: i + 1,
          failed: 1,
          duration: Date.now() - startTime,
          status: 'stopped',
        });
        
        return {
          total: config.tasks.length,
          completed: i + 1,
          failed: 1,
          success: i,
          duration: Date.now() - startTime,
          stopped: true,
          results,
        };
      }
    }
    
    results.push(taskResult);
  }
  
  const successCount = results.filter(r => r.status === 'success').length;
  const failedCount = results.filter(r => r.status === 'failed').length;
  
  logOperation('batch_end', {
    configFile: configPath,
    taskCount: config.tasks.length,
    completed: results.length,
    success: successCount,
    failed: failedCount,
    duration: Date.now() - startTime,
    status: failedCount === 0 ? 'success' : 'partial',
  });
  
  return {
    total: config.tasks.length,
    completed: results.length,
    success: successCount,
    failed: failedCount,
    duration: Date.now() - startTime,
    results,
  };
}

module.exports = {
  loadBatchConfig,
  runBatch,
  executeTask,
};
