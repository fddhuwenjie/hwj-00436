#!/usr/bin/env node

const path = require('path');
const readline = require('readline');
const {
  encryptFile,
  decryptFile,
  encryptDirectory,
  decryptDirectory,
  ALGORITHM,
  PBKDF2_ITERATIONS,
} = require('./lib/symmetric');
const {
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
} = require('./lib/asymmetric');
const {
  computeHash,
  verifyHash,
  hashDirectory,
  verifyChecksumFile,
  SUPPORTED_ALGORITHMS,
} = require('./lib/hash');
const {
  shredFile,
  shredFiles,
  shredDirectory,
  shredByPattern,
  matchFiles,
  DEFAULT_PASSES,
} = require('./lib/shred');
const {
  generatePassword,
  calculatePasswordEntropy,
  calculateFileEntropy,
  estimateBruteforce,
  DEFAULT_LENGTH,
} = require('./lib/password');
const { runBatch } = require('./lib/batch');
const { fileExists, isDirectory, formatBytes, formatTime } = require('./lib/utils');
const { getLogs, LOG_FILE } = require('./lib/logger');
const {
  keystoreExists,
  initKeystore,
  addKey,
  listKeys,
  getKey,
  exportKey,
  removeKey,
  KEYSTORE_FILE,
} = require('./lib/keystore');
const {
  createBaseline,
  checkDirectory,
  autoWatch,
  BASELINE_FILENAME,
} = require('./lib/watch');
const {
  pipeEncrypt,
  pipeDecrypt,
  pipeHash,
} = require('./lib/pipe');

function parseArgs(args) {
  const result = {
    command: null,
    subcommand: null,
    args: [],
    file: null,
    secondArg: null,
    options: {},
  };
  
  if (args.length === 0) {
    return result;
  }
  
  let i = 0;
  let positional = [];
  
  if (!args[0].startsWith('-')) {
    result.command = args[0];
    i = 1;
  }
  
  while (i < args.length) {
    const arg = args[i];
    
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const value = arg.slice(eqIdx + 1);
        result.options[key] = value;
      } else if (args[i + 1] && !args[i + 1].startsWith('--') && !args[i + 1].startsWith('-')) {
        const key = arg.slice(2);
        result.options[key] = args[i + 1];
        i += 2;
        continue;
      } else {
        const key = arg.slice(2);
        result.options[key] = true;
      }
    } else if (arg.startsWith('-')) {
      const key = arg.slice(1);
      result.options[key] = true;
    } else {
      positional.push(arg);
    }
    
    i++;
  }
  
  result.args = positional;
  
  const commandsWithSubcommand = ['keystore', 'watch', 'pipe'];
  if (commandsWithSubcommand.includes(result.command) && positional.length >= 1) {
    result.subcommand = positional[0];
    if (positional.length >= 2) {
      result.file = positional[1];
    }
    if (positional.length >= 3) {
      result.secondArg = positional[2];
    }
  } else {
    if (positional.length >= 1) {
      result.file = positional[0];
    }
    if (positional.length >= 2) {
      result.secondArg = positional[1];
    }
  }
  
  return result;
}

function printHelp() {
  console.log(`
CryptoBox - 终端文件加密/解密工具箱

使用方法: node cryptobox.js <command> [file] [options]

命令列表:

  对称加密:
    encrypt <file>           加密文件 (AES-256-GCM + PBKDF2)
    decrypt <file>           解密文件

  非对称加密:
    keygen [dir]             生成 RSA-4096 密钥对
    encrypt-rsa <file>       用公钥加密文件
    decrypt-rsa <file>       用私钥解密文件
    sign <file>              对文件签名
    verify <file>            验证文件签名

  密钥管理:
    keystore init            初始化密钥库 (设置主密码)
    keystore add <name>      生成并存入命名密钥 (--type rsa|aes)
    keystore list            列出所有已存密钥
    keystore export <name>   导出指定密钥
    keystore remove <name>   删除指定密钥

  文件完整性监控:
    watch init <dir>         生成目录基线快照
    watch check <dir>        对比当前状态与基线
    watch auto <dir>         自动监控目录变更 (--interval 30)

  流式管道:
    pipe encrypt             从 stdin 流式加密到 stdout
    pipe decrypt             从 stdin 流式解密到 stdout
    pipe hash                从 stdin 流式计算哈希 (--algo sha256)

  哈希校验:
    hash <file>              计算文件哈希
    checksum <file>          验证文件哈希

  安全删除:
    shred <file>             安全删除文件 (覆写3次)

  密码工具:
    genpass                  生成随机密码
    entropy <file|text>      计算信息熵
    bruteforce-estimate <text>  估算暴力破解时间

  批量操作:
    batch <config.yaml>      从YAML配置文件执行批量任务

  其他:
    logs                     查看操作日志
    help                     显示帮助信息

常用选项:
  --password <pwd>           指定密码
  --keyname <name>           从密钥库引用密钥 (encrypt/decrypt/sign/verify)
  --output <path>            指定输出路径
  --algorithm <algo>         指定哈希算法 (md5/sha1/sha256/sha512)
  --public-key <path>        公钥文件路径
  --private-key <path>       私钥文件路径
  --passes <n>               覆写次数 (默认3)
  --length <n>               密码长度 (默认16)
  --symbols                  密码包含特殊符号
  --recursive                递归处理目录
  --progress                 显示处理进度 (pipe 命令)
  --interval <seconds>       自动检查间隔秒数 (watch auto)
  --type <rsa|aes>           密钥类型 (keystore add)
  --yes, -y                  跳过确认提示

示例:
  node cryptobox.js encrypt document.txt --password mySecret
  node cryptobox.js decrypt document.txt.enc --password mySecret
  node cryptobox.js keygen ./keys
  node cryptobox.js hash document.txt --algorithm sha256
  node cryptobox.js shred old_data.txt --passes 7
  node cryptobox.js genpass --length 32 --symbols
  node cryptobox.js batch tasks.yaml
  node cryptobox.js keystore init
  node cryptobox.js keystore add mykey --type rsa
  node cryptobox.js keystore list
  node cryptobox.js encrypt file.txt --keyname myAesKey
  node cryptobox.js watch init ./mydir
  node cryptobox.js watch check ./mydir
  node cryptobox.js watch auto ./mydir --interval 60
  cat file | node cryptobox.js pipe encrypt --password xxx > file.enc
  cat file.enc | node cryptobox.js pipe decrypt --password xxx > file
  cat bigfile | node cryptobox.js pipe hash --algo sha256 --progress
`);
}

function askQuestion(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

async function askPassword(confirm = false) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  
  return new Promise((resolve) => {
    let password = '';
    let confirmed = '';
    let step = 0;
    
    rl._writeToOutput = function _writeToOutput(stringToWrite) {
      if (step === 0) {
        rl.output.write(stringToWrite);
      }
    };
    
    rl.question('请输入密码: ', (pwd) => {
      password = pwd;
      if (!confirm) {
        rl.close();
        resolve(password);
        return;
      }
      step = 1;
      rl.question('请再次输入密码: ', (pwd2) => {
        confirmed = pwd2;
        rl.close();
        if (password === confirmed) {
          resolve(password);
        } else {
          console.log('两次输入的密码不一致！');
          resolve(null);
        }
      });
    });
    
    rl.stdoutMuted = true;
  });
}

function printProgressBar(progress, label = '') {
  const width = 40;
  const filled = Math.round(progress * width);
  const empty = width - filled;
  const bar = '█'.repeat(filled) + '░'.repeat(empty);
  const percent = (progress * 100).toFixed(1);
  process.stdout.write(`\r${label} [${bar}] ${percent}%`);
}

async function cmdEncrypt(parsed) {
  const input = parsed.file;
  const keyname = parsed.options.keyname;
  if (!input) {
    console.error('错误: 请指定要加密的文件或目录');
    process.exit(1);
  }

  if (!fileExists(input)) {
    console.error(`错误: 文件不存在: ${input}`);
    process.exit(1);
  }

  let password = parsed.options.password;
  let keyHex = null;

  if (keyname) {
    try {
      const key = await loadKeyFromKeystore(keyname, 'aes', parsed);
      keyHex = key.data.key;
    } catch (err) {
      console.error(`✗ 加载密钥失败: ${err.message}`);
      process.exit(1);
    }
  } else if (!password) {
    password = await askPassword(true);
    if (!password) process.exit(1);
  }

  const output = parsed.options.output;

  console.log(`正在加密 ${input} ...`);
  if (keyHex) {
    console.log(`算法: AES-256-GCM (密钥: ${keyname})`);
  } else {
    console.log(`算法: AES-256-GCM (PBKDF2, ${PBKDF2_ITERATIONS} iterations)`);
  }

  try {
    let result;
    if (isDirectory(input)) {
      if (keyHex) {
        const { encryptDirectoryWithKey } = require('./lib/symmetric');
        result = encryptDirectoryWithKey(input, keyHex, output);
      } else {
        result = encryptDirectory(input, password, output);
      }
      console.log(`✓ 加密完成，共 ${result.files} 个文件`);
      for (const r of result.results) {
        console.log(`  ${r.input} -> ${r.output} (${formatBytes(r.size)})`);
      }
    } else {
      if (keyHex) {
        const { encryptFileWithKey } = require('./lib/symmetric');
        result = encryptFileWithKey(input, keyHex, output);
      } else {
        result = encryptFile(input, password, output);
      }
      console.log(`✓ 加密成功`);
      console.log(`  输入: ${result.input}`);
      console.log(`  输出: ${result.output}`);
      console.log(`  大小: ${formatBytes(result.size)}`);
    }
  } catch (err) {
    console.error(`✗ 加密失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdDecrypt(parsed) {
  const input = parsed.file;
  const keyname = parsed.options.keyname;
  if (!input) {
    console.error('错误: 请指定要解密的文件或目录');
    process.exit(1);
  }

  if (!fileExists(input)) {
    console.error(`错误: 文件不存在: ${input}`);
    process.exit(1);
  }

  let password = parsed.options.password;
  let keyHex = null;

  if (keyname) {
    try {
      const key = await loadKeyFromKeystore(keyname, 'aes', parsed);
      keyHex = key.data.key;
    } catch (err) {
      console.error(`✗ 加载密钥失败: ${err.message}`);
      process.exit(1);
    }
  } else if (!password) {
    password = await askPassword(false);
    if (!password) process.exit(1);
  }

  const output = parsed.options.output;

  console.log(`正在解密 ${input} ...`);

  try {
    let result;
    if (isDirectory(input)) {
      if (keyHex) {
        const { decryptDirectoryWithKey } = require('./lib/symmetric');
        result = decryptDirectoryWithKey(input, keyHex, output);
      } else {
        result = decryptDirectory(input, password, output);
      }
      console.log(`✓ 解密完成，共 ${result.files} 个文件`);
      for (const r of result.results) {
        console.log(`  ${r.input} -> ${r.output} (${formatBytes(r.size)})`);
      }
    } else {
      if (keyHex) {
        const { decryptFileWithKey } = require('./lib/symmetric');
        result = decryptFileWithKey(input, keyHex, output);
      } else {
        result = decryptFile(input, password, output);
      }
      console.log(`✓ 解密成功`);
      console.log(`  输入: ${result.input}`);
      console.log(`  输出: ${result.output}`);
      console.log(`  大小: ${formatBytes(result.size)}`);
    }
  } catch (err) {
    console.error(`✗ 解密失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdKeygen(parsed) {
  const outputDir = parsed.file || '.';
  const namePrefix = parsed.options.name || 'rsa';
  
  console.log(`正在生成 RSA-${RSA_KEY_SIZE} 密钥对...`);
  console.log(`输出目录: ${outputDir}`);
  
  try {
    const result = generateKeyPairSync(outputDir, namePrefix);
    console.log('✓ 密钥对生成成功');
    console.log(`  公钥: ${result.publicKeyPath}`);
    console.log(`  私钥: ${result.privateKeyPath}`);
    console.log('  ⚠️  请妥善保管私钥，丢失后无法恢复！');
  } catch (err) {
    console.error(`✗ 密钥生成失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdEncryptRsa(parsed) {
  const input = parsed.file;
  const publicKeyPath = parsed.options['public-key'] || parsed.options.publicKey;
  const keyname = parsed.options.keyname;

  if (!input) {
    console.error('错误: 请指定要加密的文件');
    process.exit(1);
  }
  if (!publicKeyPath && !keyname) {
    console.error('错误: 请指定公钥文件 (--public-key) 或密钥库密钥名 (--keyname)');
    process.exit(1);
  }

  const output = parsed.options.output;

  console.log(`正在用RSA加密 ${input} ...`);

  try {
    let result;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'rsa', parsed);
      console.log(`公钥: 密钥库 "${keyname}"`);
      result = encryptRsaFileWithKey(input, key.data.publicKey, output);
    } else {
      console.log(`公钥: ${publicKeyPath}`);
      result = encryptRsaFile(input, publicKeyPath, output);
    }
    console.log('✓ 加密成功');
    console.log(`  输入: ${result.input}`);
    console.log(`  输出: ${result.output}`);
    console.log(`  大小: ${formatBytes(result.size)}`);
  } catch (err) {
    console.error(`✗ 加密失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdDecryptRsa(parsed) {
  const input = parsed.file;
  const privateKeyPath = parsed.options['private-key'] || parsed.options.privateKey;
  const keyname = parsed.options.keyname;

  if (!input) {
    console.error('错误: 请指定要解密的文件');
    process.exit(1);
  }
  if (!privateKeyPath && !keyname) {
    console.error('错误: 请指定私钥文件 (--private-key) 或密钥库密钥名 (--keyname)');
    process.exit(1);
  }

  const output = parsed.options.output;

  console.log(`正在用RSA解密 ${input} ...`);

  try {
    let result;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'rsa', parsed);
      console.log(`私钥: 密钥库 "${keyname}"`);
      result = decryptRsaFileWithKey(input, key.data.privateKey, output);
    } else {
      console.log(`私钥: ${privateKeyPath}`);
      result = decryptRsaFile(input, privateKeyPath, output);
    }
    console.log('✓ 解密成功');
    console.log(`  输入: ${result.input}`);
    console.log(`  输出: ${result.output}`);
    console.log(`  大小: ${formatBytes(result.size)}`);
  } catch (err) {
    console.error(`✗ 解密失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdSign(parsed) {
  const input = parsed.file;
  const privateKeyPath = parsed.options['private-key'] || parsed.options.privateKey;
  const keyname = parsed.options.keyname;

  if (!input) {
    console.error('错误: 请指定要签名的文件');
    process.exit(1);
  }
  if (!privateKeyPath && !keyname) {
    console.error('错误: 请指定私钥文件 (--private-key) 或密钥库密钥名 (--keyname)');
    process.exit(1);
  }

  const output = parsed.options.output;

  console.log(`正在对文件签名...`);
  console.log(`文件: ${input}`);

  try {
    let result;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'rsa', parsed);
      result = signFileWithKey(input, key.data.privateKey, output);
    } else {
      result = signFile(input, privateKeyPath, output);
    }
    console.log('✓ 签名成功');
    console.log(`  签名文件: ${result.signature}`);
  } catch (err) {
    console.error(`✗ 签名失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdVerify(parsed) {
  const input = parsed.file;
  const publicKeyPath = parsed.options['public-key'] || parsed.options.publicKey;
  const keyname = parsed.options.keyname;
  const signature = parsed.options.signature;

  if (!input) {
    console.error('错误: 请指定要验证的文件');
    process.exit(1);
  }
  if (!publicKeyPath && !keyname) {
    console.error('错误: 请指定公钥文件 (--public-key) 或密钥库密钥名 (--keyname)');
    process.exit(1);
  }

  console.log(`正在验证签名...`);
  console.log(`文件: ${input}`);

  try {
    let result;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'rsa', parsed);
      result = verifyFileWithKey(input, key.data.publicKey, signature);
    } else {
      result = verifyFile(input, publicKeyPath, signature);
    }
    if (result.valid) {
      console.log('✓ 签名有效 - 文件未被篡改');
    } else {
      console.log('✗ 签名无效 - 文件可能已被篡改');
      process.exit(1);
    }
  } catch (err) {
    console.error(`✗ 验证失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdHash(parsed) {
  const input = parsed.file;
  const algorithm = (parsed.options.algorithm || 'sha256').toLowerCase();
  
  if (!input) {
    console.error('错误: 请指定文件或目录');
    process.exit(1);
  }
  
  if (!SUPPORTED_ALGORITHMS.includes(algorithm)) {
    console.error(`错误: 不支持的算法: ${algorithm}`);
    console.error(`支持的算法: ${SUPPORTED_ALGORITHMS.join(', ')}`);
    process.exit(1);
  }
  
  const output = parsed.options.output;
  
  const formatAlgo = (algo) => {
    const upper = algo.toUpperCase();
    if (upper.startsWith('SHA') && upper.length > 3) {
      return 'SHA-' + upper.slice(3);
    }
    return upper;
  };
  
  try {
    if (isDirectory(input)) {
      const result = hashDirectory(input, algorithm, output);
      console.log(`目录: ${result.directory}`);
      console.log(`算法: ${formatAlgo(result.algorithm)}`);
      console.log(`文件数: ${result.fileCount}`);
      if (output) {
        console.log(`输出: ${output}`);
      }
      console.log('');
      for (const r of result.results) {
        console.log(`${r.hash}  ${path.relative(input, r.file)}`);
      }
    } else {
      const result = computeHash(input, algorithm);
      console.log(`${formatAlgo(result.algorithm)} (${path.basename(result.file)}) = ${result.hash}`);
    }
  } catch (err) {
    console.error(`✗ 哈希计算失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdChecksum(parsed) {
  const input = parsed.file;
  const expectedHash = parsed.options.hash || parsed.options.expected;
  const algorithm = parsed.options.algorithm;
  
  if (!input) {
    console.error('错误: 请指定文件');
    process.exit(1);
  }
  
  try {
    if (!expectedHash && fileExists(input) && input.match(/\.(sha256|sha512|sha1|md5)sum$/i)) {
      const result = verifyChecksumFile(input, parsed.options['base-dir'] || '.');
      console.log(`校验文件: ${result.checksumFile}`);
      console.log(`算法: ${result.algorithm.toUpperCase()}`);
      console.log(`总计: ${result.total}`);
      console.log(`通过: ${result.valid}`);
      console.log(`失败: ${result.invalid}`);
      console.log(`缺失: ${result.missing}`);
      console.log('');
      for (const r of result.results) {
        const status = r.valid ? '✓' : (r.missing ? '?' : '✗');
        const file = r.file || r.missing;
        console.log(`${status} ${r.file}`);
      }
      if (!result.allValid) {
        process.exit(1);
      }
    } else if (expectedHash) {
      const result = verifyHash(input, expectedHash, algorithm);
      if (result.valid) {
        console.log(`✓ 哈希匹配`);
        console.log(`  算法: ${result.algorithm.toUpperCase()}`);
        console.log(`  预期: ${result.expected}`);
        console.log(`  实际: ${result.actual}`);
      } else {
        console.log(`✗ 哈希不匹配`);
        console.log(`  算法: ${result.algorithm.toUpperCase()}`);
        console.log(`  预期: ${result.expected}`);
        console.log(`  实际: ${result.actual}`);
        process.exit(1);
      }
    } else {
      console.error('错误: 请提供预期哈希值 (--hash) 或指定校验和文件');
      process.exit(1);
    }
  } catch (err) {
    console.error(`✗ 校验失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdShred(parsed) {
  const input = parsed.file;
  const passes = parseInt(parsed.options.passes) || DEFAULT_PASSES;
  
  if (!input && !parsed.options.pattern) {
    console.error('错误: 请指定文件、目录或通配符模式');
    process.exit(1);
  }
  
  const recursive = parsed.options.recursive !== false;
  const pattern = parsed.options.pattern;
  
  let filesToShred = [];
  let isDir = false;
  
  if (pattern) {
    filesToShred = matchFiles(pattern, '.');
    if (filesToShred.length === 0) {
      console.log(`没有匹配到文件: ${pattern}`);
      return;
    }
  } else if (isDirectory(input)) {
    isDir = true;
  } else if (fileExists(input)) {
    filesToShred = [input];
  } else {
    console.error(`错误: 文件不存在: ${input}`);
    process.exit(1);
  }
  
  if (!parsed.options.yes && !parsed.options.y) {
    let confirmMsg;
    if (isDir) {
      confirmMsg = `⚠️  确定要安全删除目录 ${input} 中的所有文件吗？此操作不可恢复！(yes/N) `;
    } else {
      confirmMsg = `⚠️  确定要安全删除 ${filesToShred.length} 个文件吗？此操作不可恢复！(yes/N) `;
    }
    const answer = await askQuestion(confirmMsg);
    if (answer.toLowerCase() !== 'yes' && answer.toLowerCase() !== 'y') {
      console.log('操作已取消');
      return;
    }
  }
  
  console.log(`正在安全删除 (覆写 ${passes} 次)...`);
  
  try {
    let result;
    
    const onProgress = (progress) => {
      if (progress.overallProgress !== undefined) {
        printProgressBar(progress.overallProgress, '进度');
      }
    };
    
    if (isDir) {
      result = shredDirectory(input, passes, recursive, onProgress);
    } else if (pattern) {
      result = shredByPattern(pattern, '.', passes, onProgress);
    } else {
      result = shredFile(input, passes, onProgress);
    }
    
    process.stdout.write('\n');
    
    if (result.files !== undefined) {
      console.log(`✓ 已安全删除 ${result.deleted} 个文件 (共 ${formatBytes(result.totalSize)})`);
    } else {
      console.log(`✓ 文件已安全删除`);
      console.log(`  文件: ${result.file}`);
      console.log(`  大小: ${formatBytes(result.size)}`);
      console.log(`  覆写次数: ${result.passes}`);
    }
  } catch (err) {
    process.stdout.write('\n');
    console.error(`✗ 删除失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdGenpass(parsed) {
  const length = parseInt(parsed.options.length) || DEFAULT_LENGTH;
  const options = {
    lowercase: parsed.options.lowercase !== false,
    uppercase: parsed.options.uppercase !== false,
    numbers: parsed.options.numbers !== false,
    symbols: !!parsed.options.symbols,
  };
  
  if (parsed.options['no-lower'] || parsed.options.noLower) {
    options.lowercase = false;
  }
  if (parsed.options['no-upper'] || parsed.options.noUpper) {
    options.uppercase = false;
  }
  if (parsed.options['no-numbers'] || parsed.options.noNumbers) {
    options.numbers = false;
  }
  
  const count = parseInt(parsed.options.count) || 1;
  
  for (let i = 0; i < count; i++) {
    try {
      const result = generatePassword(length, options);
      if (count === 1) {
        console.log(`密码: ${result.password}`);
        console.log(`长度: ${result.length} 位`);
        console.log(`信息熵: ${result.entropy} 位`);
        console.log(`字符集大小: ${result.charsetSize}`);
      } else {
        console.log(result.password);
      }
    } catch (err) {
      console.error(`✗ 生成失败: ${err.message}`);
      process.exit(1);
    }
  }
}

function cmdEntropy(parsed) {
  const input = parsed.file;
  
  if (!input) {
    console.error('错误: 请指定文件或文本');
    process.exit(1);
  }
  
  try {
    if (fileExists(input) && !parsed.options.text) {
      const result = calculateFileEntropy(input);
      console.log(`文件: ${result.file}`);
      console.log(`大小: ${formatBytes(result.size)}`);
      console.log(`信息熵: ${result.entropy} 位/字节`);
      console.log(`总熵: ${formatBytes(result.bits / 8)} (${result.bits} 位)`);
      console.log(`唯一字节数: ${result.uniqueBytes}/256`);
      console.log(`最大理论熵: ${result.maxEntropy} 位/字节`);
      
      const ratio = (result.entropy / result.maxEntropy * 100).toFixed(1);
      console.log(`熵利用率: ${ratio}%`);
    } else {
      const result = calculatePasswordEntropy(input);
      console.log(`文本: ${input}`);
      console.log(`长度: ${result.length} 字符`);
      console.log(`信息熵: ${result.entropy} 位`);
      console.log(`字符集大小: ${result.charsetSize}`);
    }
  } catch (err) {
    console.error(`✗ 计算失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdBruteforce(parsed) {
  const input = parsed.file || parsed.options.password;
  
  if (!input) {
    console.error('错误: 请输入密码');
    process.exit(1);
  }
  
  const guessesPerSecond = parseFloat(parsed.options.speed) || 1e9;
  
  const result = estimateBruteforce(input, { guessesPerSecond });
  
  console.log(`密码: ${input}`);
  console.log(`长度: ${result.length} 位`);
  console.log(`信息熵: ${result.entropy} 位`);
  console.log(`字符集大小: ${result.charsetSize}`);
  console.log('');
  console.log(`假设算力: ${guessesPerSecond.toLocaleString()} 次/秒`);
  console.log(`总组合数: ${result.totalCombinations.toExponential(2)}`);
  console.log(`平均尝试次数: ${result.averageAttempts.toExponential(2)}`);
  console.log(`预计破解时间: ${result.estimatedTimeFormatted}`);
  console.log('');
  console.log(`强度评估: ${result.strength}`);
}

function cmdBatch(parsed) {
  const configPath = parsed.file;
  
  if (!configPath) {
    console.error('错误: 请指定YAML配置文件');
    process.exit(1);
  }
  
  if (!fileExists(configPath)) {
    console.error(`错误: 配置文件不存在: ${configPath}`);
    process.exit(1);
  }
  
  console.log(`正在执行批量任务: ${configPath}`);
  console.log('');
  
  try {
    const result = runBatch(configPath);
    
    console.log(`批量任务完成`);
    console.log(`总任务数: ${result.total}`);
    console.log(`成功: ${result.success}`);
    console.log(`失败: ${result.failed}`);
    console.log(`耗时: ${(result.duration / 1000).toFixed(2)} 秒`);
    console.log('');
    
    for (const task of result.results) {
      const status = task.status === 'success' ? '✓' : '✗';
      console.log(`${status} [${task.index}] ${task.action}: ${task.input || ''}`);
      if (task.error) {
        console.log(`   错误: ${task.error}`);
      }
    }
    
    if (result.failed > 0) {
      process.exit(1);
    }
  } catch (err) {
    console.error(`✗ 批量任务失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdLogs(parsed) {
  const limit = parseInt(parsed.options.limit) || 50;
  const logs = getLogs(limit);

  if (logs.length === 0) {
    console.log('暂无操作日志');
    return;
  }

  console.log(`最近 ${logs.length} 条操作日志 (日志文件: ${LOG_FILE})`);
  console.log('');

  for (const log of logs) {
    const time = new Date(log.timestamp).toLocaleString('zh-CN');
    const status = log.status === 'success' ? '✓' : (log.status === 'failed' ? '✗' : '•');
    console.log(`${status} [${time}] ${log.operation}`);
    if (log.file) console.log(`   文件: ${log.file}`);
    if (log.algorithm) console.log(`   算法: ${log.algorithm}`);
    if (log.outputFile) console.log(`   输出: ${log.outputFile}`);
    if (log.status && log.status !== 'success') console.log(`   状态: ${log.status}`);
  }
}

async function getMasterPassword(parsed = null, confirm = false) {
  if (parsed && parsed.options) {
    if (parsed.options['master-password']) {
      return parsed.options['master-password'];
    }
    if (parsed.options.masterPassword) {
      return parsed.options.masterPassword;
    }
  }
  if (process.env.CRYPTOBOX_MASTER_PASSWORD) {
    return process.env.CRYPTOBOX_MASTER_PASSWORD;
  }
  return askPassword(confirm);
}

async function cmdKeystore(parsed) {
  const subcommand = parsed.subcommand;

  if (!subcommand) {
    console.error('错误: 请指定 keystore 子命令 (init/add/list/export/remove)');
    process.exit(1);
  }

  switch (subcommand) {
    case 'init':
      await cmdKeystoreInit(parsed);
      break;
    case 'add':
      await cmdKeystoreAdd(parsed);
      break;
    case 'list':
      await cmdKeystoreList(parsed);
      break;
    case 'export':
      await cmdKeystoreExport(parsed);
      break;
    case 'remove':
      await cmdKeystoreRemove(parsed);
      break;
    default:
      console.error(`未知的 keystore 子命令: ${subcommand}`);
      console.log('支持的子命令: init, add, list, export, remove');
      process.exit(1);
  }
}

async function cmdKeystoreInit(parsed) {
  if (keystoreExists()) {
    console.error('错误: 密钥库已存在');
    process.exit(1);
  }

  const password = await getMasterPassword(parsed, true);
  if (!password) {
    console.error('错误: 密码不能为空');
    process.exit(1);
  }

  try {
    const result = initKeystore(password);
    console.log('✓ 密钥库初始化成功');
    console.log(`  密钥库文件: ${result.keystoreFile}`);
  } catch (err) {
    console.error(`✗ 初始化失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdKeystoreAdd(parsed) {
  const name = parsed.file;
  const type = (parsed.options.type || 'aes').toLowerCase();

  if (!name) {
    console.error('错误: 请指定密钥名称');
    process.exit(1);
  }

  if (!['rsa', 'aes'].includes(type)) {
    console.error(`错误: 不支持的密钥类型: ${type}`);
    console.error('支持的类型: rsa, aes');
    process.exit(1);
  }

  const password = await getMasterPassword(parsed, false);
  if (!password) {
    console.error('错误: 主密码不能为空');
    process.exit(1);
  }

  try {
    const result = addKey(name, type, password);
    console.log('✓ 密钥添加成功');
    console.log(`  名称: ${result.name}`);
    console.log(`  类型: ${result.type.toUpperCase()}`);
    console.log(`  创建时间: ${new Date(result.createdAt).toLocaleString('zh-CN')}`);
    console.log(`  指纹: ${result.fingerprint}`);
  } catch (err) {
    console.error(`✗ 添加失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdKeystoreList(parsed) {
  const password = await getMasterPassword(parsed, false);
  if (!password) {
    console.error('错误: 主密码不能为空');
    process.exit(1);
  }

  try {
    const result = listKeys(password);
    console.log(`密钥库: ${result.keystoreFile}`);
    console.log(`密钥总数: ${result.total}`);
    console.log('');

    if (result.keys.length === 0) {
      console.log('（密钥库为空）');
      return;
    }

    console.log('名称\t类型\t创建时间\t指纹');
    console.log('----\t----\t--------\t----');
    for (const key of result.keys) {
      const time = new Date(key.createdAt).toLocaleString('zh-CN');
      console.log(`${key.name}\t${key.type.toUpperCase()}\t${time}\t${key.fingerprint}`);
    }
  } catch (err) {
    console.error(`✗ 获取列表失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdKeystoreExport(parsed) {
  const name = parsed.file;
  const outputDir = parsed.options.output || '.';

  if (!name) {
    console.error('错误: 请指定要导出的密钥名称');
    process.exit(1);
  }

  const password = await getMasterPassword(parsed, false);
  if (!password) {
    console.error('错误: 主密码不能为空');
    process.exit(1);
  }

  try {
    const result = exportKey(name, password, outputDir);
    console.log('✓ 密钥导出成功');
    console.log(`  名称: ${result.name}`);
    console.log(`  类型: ${result.type.toUpperCase()}`);
    console.log(`  导出文件:`);
    for (const f of result.files) {
      console.log(`    ${f.type}: ${f.path}`);
    }
  } catch (err) {
    console.error(`✗ 导出失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdKeystoreRemove(parsed) {
  const name = parsed.file;

  if (!name) {
    console.error('错误: 请指定要删除的密钥名称');
    process.exit(1);
  }

  if (!parsed.options.yes && !parsed.options.y) {
    const answer = await askQuestion(`⚠️  确定要删除密钥 "${name}" 吗？此操作不可恢复！(yes/N) `);
    if (answer.toLowerCase() !== 'yes' && answer.toLowerCase() !== 'y') {
      console.log('操作已取消');
      return;
    }
  }

  const password = await getMasterPassword(parsed, false);
  if (!password) {
    console.error('错误: 主密码不能为空');
    process.exit(1);
  }

  try {
    const result = removeKey(name, password);
    console.log('✓ 密钥已删除');
    console.log(`  名称: ${result.name}`);
    console.log(`  类型: ${result.type.toUpperCase()}`);
  } catch (err) {
    console.error(`✗ 删除失败: ${err.message}`);
    process.exit(1);
  }
}

async function loadKeyFromKeystore(keyname, expectedType = null, parsed = null) {
  const password = await getMasterPassword(parsed, false);
  if (!password) {
    throw new Error('主密码不能为空');
  }

  const key = getKey(keyname, password);

  if (expectedType && key.type !== expectedType) {
    throw new Error(`密钥 "${keyname}" 类型为 ${key.type}，期望 ${expectedType}`);
  }

  return key;
}

function cmdWatch(parsed) {
  const subcommand = parsed.subcommand;

  if (!subcommand) {
    console.error('错误: 请指定 watch 子命令 (init/check/auto)');
    process.exit(1);
  }

  switch (subcommand) {
    case 'init':
      cmdWatchInit(parsed);
      break;
    case 'check':
      cmdWatchCheck(parsed);
      break;
    case 'auto':
      cmdWatchAuto(parsed);
      break;
    default:
      console.error(`未知的 watch 子命令: ${subcommand}`);
      console.log('支持的子命令: init, check, auto');
      process.exit(1);
  }
}

function cmdWatchInit(parsed) {
  const dir = parsed.file || '.';

  if (!isDirectory(dir)) {
    console.error(`错误: 不是目录: ${dir}`);
    process.exit(1);
  }

  try {
    const result = createBaseline(dir);
    console.log('✓ 基线创建成功');
    console.log(`  目录: ${result.baselinePath}`);
    console.log(`  文件数: ${result.fileCount}`);
    console.log(`  创建时间: ${new Date(result.createdAt).toLocaleString('zh-CN')}`);
  } catch (err) {
    console.error(`✗ 创建基线失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdWatchCheck(parsed) {
  const dir = parsed.file || '.';

  if (!isDirectory(dir)) {
    console.error(`错误: 不是目录: ${dir}`);
    process.exit(1);
  }

  try {
    const result = checkDirectory(dir);
    console.log(`目录: ${result.directory}`);
    console.log(`检查时间: ${new Date(result.checkedAt).toLocaleString('zh-CN')}`);
    console.log(`基线创建时间: ${new Date(result.baselineCreatedAt).toLocaleString('zh-CN')}`);
    console.log(`当前文件数: ${result.totalFiles} (基线: ${result.baselineFiles})`);
    console.log('');

    if (!result.hasChanges) {
      console.log('✓ 未检测到变更，所有文件完整');
      return;
    }

    if (result.added.length > 0) {
      console.log(`新增文件 (${result.added.length}):`);
      for (const f of result.added) {
        console.log(`  + ${f.path} (${formatBytes(f.size)})`);
      }
      console.log('');
    }

    if (result.removed.length > 0) {
      console.log(`删除文件 (${result.removed.length}):`);
      for (const f of result.removed) {
        console.log(`  - ${f.path}`);
      }
      console.log('');
    }

    if (result.modified.length > 0) {
      console.log(`修改文件 (${result.modified.length}):`);
      for (const f of result.modified) {
        console.log(`  * ${f.path}`);
        console.log(`    大小变化: ${f.diffSummary.sizeChange}`);
        console.log(`    旧哈希: ${f.oldSha256}`);
        console.log(`    新哈希: ${f.newSha256}`);
      }
    }

    process.exit(1);
  } catch (err) {
    console.error(`✗ 检查失败: ${err.message}`);
    process.exit(1);
  }
}

function cmdWatchAuto(parsed) {
  const dir = parsed.file || '.';
  const interval = parseInt(parsed.options.interval) || 30;

  if (!isDirectory(dir)) {
    console.error(`错误: 不是目录: ${dir}`);
    process.exit(1);
  }

  try {
    const { stop } = autoWatch(dir, interval);

    process.on('SIGINT', () => {
      stop();
      process.exit(0);
    });
  } catch (err) {
    console.error(`✗ 监控启动失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdPipe(parsed) {
  const subcommand = parsed.subcommand;

  if (!subcommand) {
    console.error('错误: 请指定 pipe 子命令 (encrypt/decrypt/hash)');
    process.exit(1);
  }

  switch (subcommand) {
    case 'encrypt':
      await cmdPipeEncrypt(parsed);
      break;
    case 'decrypt':
      await cmdPipeDecrypt(parsed);
      break;
    case 'hash':
      await cmdPipeHash(parsed);
      break;
    default:
      console.error(`未知的 pipe 子命令: ${subcommand}`);
      console.log('支持的子命令: encrypt, decrypt, hash');
      process.exit(1);
  }
}

async function cmdPipeEncrypt(parsed) {
  let password = parsed.options.password;
  const keyname = parsed.options.keyname;
  const showProgress = !!parsed.options.progress;

  if (!password && !keyname) {
    password = await askPassword(true);
    if (!password) process.exit(1);
  }

  try {
    let keyHex = null;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'aes', parsed);
      keyHex = key.data.key;
    }

    const options = {
      progress: showProgress,
      keyHex,
    };

    if (keyHex) {
      await pipeEncrypt(keyHex, { ...options, useKey: true });
    } else {
      await pipeEncrypt(password, options);
    }
  } catch (err) {
    console.error(`\n✗ 加密失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdPipeDecrypt(parsed) {
  let password = parsed.options.password;
  const keyname = parsed.options.keyname;
  const showProgress = !!parsed.options.progress;

  if (!password && !keyname) {
    password = await askPassword(false);
    if (!password) process.exit(1);
  }

  try {
    let keyHex = null;
    if (keyname) {
      const key = await loadKeyFromKeystore(keyname, 'aes', parsed);
      keyHex = key.data.key;
    }

    const options = {
      progress: showProgress,
      keyHex,
    };

    if (keyHex) {
      await pipeDecrypt(keyHex, { ...options, useKey: true });
    } else {
      await pipeDecrypt(password, options);
    }
  } catch (err) {
    console.error(`\n✗ 解密失败: ${err.message}`);
    process.exit(1);
  }
}

async function cmdPipeHash(parsed) {
  const algorithm = (parsed.options.algo || parsed.options.algorithm || 'sha256').toLowerCase();
  const showProgress = !!parsed.options.progress;

  if (!SUPPORTED_ALGORITHMS.includes(algorithm)) {
    console.error(`错误: 不支持的算法: ${algorithm}`);
    console.error(`支持的算法: ${SUPPORTED_ALGORITHMS.join(', ')}`);
    process.exit(1);
  }

  try {
    const result = await pipeHash(algorithm, { progress: showProgress });
    console.log(result);
  } catch (err) {
    console.error(`\n✗ 哈希计算失败: ${err.message}`);
    process.exit(1);
  }
}

async function main() {
  const args = process.argv.slice(2);
  const parsed = parseArgs(args);
  
  if (!parsed.command || parsed.command === 'help' || parsed.options.help || parsed.options.h) {
    printHelp();
    return;
  }
  
  switch (parsed.command) {
    case 'encrypt':
      await cmdEncrypt(parsed);
      break;
    case 'decrypt':
      await cmdDecrypt(parsed);
      break;
    case 'keygen':
      cmdKeygen(parsed);
      break;
    case 'encrypt-rsa':
    case 'encrypt_rsa':
      await cmdEncryptRsa(parsed);
      break;
    case 'decrypt-rsa':
    case 'decrypt_rsa':
      await cmdDecryptRsa(parsed);
      break;
    case 'sign':
      await cmdSign(parsed);
      break;
    case 'verify':
      await cmdVerify(parsed);
      break;
    case 'hash':
      cmdHash(parsed);
      break;
    case 'checksum':
      cmdChecksum(parsed);
      break;
    case 'shred':
      await cmdShred(parsed);
      break;
    case 'genpass':
      cmdGenpass(parsed);
      break;
    case 'entropy':
      cmdEntropy(parsed);
      break;
    case 'bruteforce-estimate':
    case 'bruteforce':
    case 'bruteforce_estimate':
      cmdBruteforce(parsed);
      break;
    case 'batch':
      cmdBatch(parsed);
      break;
    case 'logs':
      cmdLogs(parsed);
      break;
    case 'keystore':
      await cmdKeystore(parsed);
      break;
    case 'watch':
      cmdWatch(parsed);
      break;
    case 'pipe':
      await cmdPipe(parsed);
      break;
    default:
      console.error(`未知命令: ${parsed.command}`);
      console.log('使用 --help 查看帮助');
      process.exit(1);
  }
}

main().catch(err => {
  console.error(`错误: ${err.message}`);
  process.exit(1);
});
