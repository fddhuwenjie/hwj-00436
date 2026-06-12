
const { execSync, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

// 清理密钥库
const KEYSTORE_DIR = path.join(os.homedir(), '.cryptobox');
const KEYSTORE_FILE = path.join(KEYSTORE_DIR, 'keystore.json');
const KEYSTORE_LOCK_FILE = path.join(KEYSTORE_DIR, 'keystore.lock');
if (fs.existsSync(KEYSTORE_FILE)) fs.unlinkSync(KEYSTORE_FILE);
if (fs.existsSync(KEYSTORE_LOCK_FILE)) fs.unlinkSync(KEYSTORE_LOCK_FILE);

// 初始化并添加密钥
const { initKeystore, addKey } = require('./lib/keystore');
initKeystore('master123');
addKey('encAes', 'aes', 'master123');
console.log('密钥库初始化完成');

// 创建测试文件
const testDir = '/tmp/cryptobox_test';
if (!fs.existsSync(testDir)) fs.mkdirSync(testDir, { recursive: true });
const testFile = path.join(testDir, 'test.txt');
fs.writeFileSync(testFile, 'hello world test content');
console.log('测试文件创建完成:', testFile);

// 尝试用 spawn 来提供密码
console.log('\n=== 测试1: 使用 spawn + stdin 写入密码 ===');
const encFile1 = path.join(testDir, 'test1.enc');
const result1 = spawnSync(
  'node',
  ['cryptobox.js', 'encrypt', testFile, '--keyname', 'encAes', '--output', encFile1],
  {
    cwd: __dirname,
    input: 'master123\n',
    encoding: 'utf8',
    timeout: 5000,
  }
);
console.log('exit code:', result1.status);
console.log('stdout:', result1.stdout.substring(0, 300));
console.log('stderr:', result1.stderr.substring(0, 300));
console.log('加密文件存在:', fs.existsSync(encFile1));

console.log('\n=== 测试2: 检查参数解析 ===');
const parseArgs = require('./cryptobox.js');
// 不行，cryptobox.js 会自动执行

// 直接测试 parseArgs 逻辑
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

const testArgs = ['encrypt', '/path/to/file.txt', '--keyname', 'encAes', '--output', '/path/to/file.enc'];
const parsed = parseArgs(testArgs);
console.log('解析结果:', JSON.stringify(parsed, null, 2));

console.log('\n=== 测试3: 直接用库函数测试加密 ===');
const { getKey } = require('./lib/keystore');
const { encryptFileWithKey, decryptFileWithKey } = require('./lib/symmetric');

try {
  const key = getKey('encAes', 'master123');
  const encFile3 = path.join(testDir, 'test3.enc');
  const decFile3 = path.join(testDir, 'test3.dec');
  
  const encResult = encryptFileWithKey(testFile, key.data.key, encFile3);
  console.log('加密成功:', encResult.output);
  console.log('文件存在:', fs.existsSync(encFile3));
  
  const decResult = decryptFileWithKey(encFile3, key.data.key, decFile3);
  console.log('解密成功:', decResult.output);
  console.log('内容匹配:', fs.readFileSync(testFile, 'utf8') === fs.readFileSync(decFile3, 'utf8'));
} catch (err) {
  console.log('错误:', err.message);
}
