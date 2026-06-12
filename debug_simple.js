
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');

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
const testDir = '/tmp/cryptobox_test2';
if (fs.existsSync(testDir)) fs.rmSync(testDir, { recursive: true, force: true });
fs.mkdirSync(testDir, { recursive: true });
const testFile = path.join(testDir, 'test.txt');
fs.writeFileSync(testFile, 'hello world test content');
console.log('测试文件:', testFile);

// 测试1: 用 echo 管道传递密码
console.log('\n=== 测试1: echo 管道传递密码 ===');
const encFile1 = path.join(testDir, 'test1.enc');
const result1 = spawnSync(
  'sh',
  ['-c', `echo 'master123' | node cryptobox.js encrypt ${testFile} --keyname encAes --output ${encFile1}`],
  {
    cwd: __dirname,
    encoding: 'utf8',
    timeout: 5000,
  }
);
console.log('exit code:', result1.status);
console.log('stdout:', result1.stdout.substring(0, 500));
console.log('stderr:', result1.stderr.substring(0, 500));
console.log('加密文件存在:', fs.existsSync(encFile1));
if (fs.existsSync(encFile1)) {
  console.log('加密文件大小:', fs.statSync(encFile1).size);
}

// 测试2: 直接传递密码（看看是否有 --master-password 或类似选项）
console.log('\n=== 测试2: 检查帮助信息 ===');
const result2 = spawnSync(
  'node',
  ['cryptobox.js', 'help'],
  {
    cwd: __dirname,
    encoding: 'utf8',
    timeout: 3000,
  }
);
console.log('stdout (前1000字符):', result2.stdout.substring(0, 1000));
