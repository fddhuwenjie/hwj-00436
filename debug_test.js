
const fs = require('fs');
const path = require('path');
const os = require('os');

const KEYSTORE_DIR = path.join(os.homedir(), '.cryptobox');
const KEYSTORE_FILE = path.join(KEYSTORE_DIR, 'keystore.json');

// 先清理
if (fs.existsSync(KEYSTORE_FILE)) fs.unlinkSync(KEYSTORE_FILE);
const lockFile = path.join(KEYSTORE_DIR, 'keystore.lock');
if (fs.existsSync(lockFile)) fs.unlinkSync(lockFile);

const { initKeystore, addKey, getKey } = require('./lib/keystore');

console.log('初始化密钥库...');
initKeystore('master123');
console.log('密钥库已初始化');

console.log('\n添加AES密钥...');
addKey('encAes', 'aes', 'master123');
console.log('AES密钥已添加');

console.log('\n获取密钥...');
const key = getKey('encAes', 'master123');
console.log('密钥类型:', key.type);
console.log('密钥数据:', key.data ? '存在' : '不存在');
console.log('密钥key长度:', key.data.key ? key.data.key.length : 'N/A');

// 测试加密
const testFile = '/tmp/debug_test.txt';
const encFile = '/tmp/debug_test.txt.enc';
fs.writeFileSync(testFile, 'hello world test');

const { encryptFileWithKey, decryptFileWithKey } = require('./lib/symmetric');

console.log('\n直接用密钥加密...');
const encResult = encryptFileWithKey(testFile, key.data.key, encFile);
console.log('加密结果:', encResult);
console.log('加密文件存在:', fs.existsSync(encFile));

console.log('\n直接用密钥解密...');
const decFile = '/tmp/debug_test.dec';
const decResult = decryptFileWithKey(encFile, key.data.key, decFile);
console.log('解密结果:', decResult);
console.log('解密内容:', fs.readFileSync(decFile, 'utf8'));

// 测试parseArgs
console.log('\n\n=== 测试参数解析 ===');
const { execSync } = require('child_process');
const testFile2 = '/tmp/debug_test2.txt';
const encFile2 = '/tmp/debug_test2.txt.enc';
fs.writeFileSync(testFile2, 'test content 2');

try {
  const output = execSync(
    `node cryptobox.js encrypt ${testFile2} --keyname encAes --output ${encFile2}`,
    { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 3000 }
  );
  console.log('命令输出:', output);
  console.log('加密文件存在:', fs.existsSync(encFile2));
} catch (err) {
  console.log('命令失败:', err.message);
  console.log('stdout:', err.stdout ? err.stdout.substring(0, 500) : 'N/A');
  console.log('stderr:', err.stderr ? err.stderr.substring(0, 500) : 'N/A');
  console.log('加密文件存在:', fs.existsSync(encFile2));
}
