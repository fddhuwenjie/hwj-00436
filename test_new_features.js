#!/usr/bin/env node

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const TEST_DIR = path.join(__dirname, 'test_new_features');
const LOCAL_KEYSTORE_DIR = path.join(TEST_DIR, '.cryptobox');
process.env.CRYPTOBOX_KEYSTORE_DIR = LOCAL_KEYSTORE_DIR;
process.env.CRYPTOBOX_MASTER_PASSWORD = 'master123';

const KEYSTORE_DIR = LOCAL_KEYSTORE_DIR;
const KEYSTORE_FILE = path.join(KEYSTORE_DIR, 'keystore.json');
const KEYSTORE_LOCK_FILE = path.join(KEYSTORE_DIR, 'keystore.lock');

const WATCH_DIR = path.join(TEST_DIR, 'watch_test');
const PIPE_DIR = path.join(TEST_DIR, 'pipe_test');
const EXPORT_DIR = path.join(TEST_DIR, 'export_test');

let passed = 0;
let failed = 0;

function run(cmd) {
  try {
    return {
      success: true,
      output: execSync(cmd, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }),
    };
  } catch (err) {
    return {
      success: false,
      output: err.stdout || '',
      error: err.stderr || err.message,
    };
  }
}

function test(name, fn) {
  console.log(`\n=== 测试: ${name} ===`);
  try {
    fn();
    console.log(`✓ ${name} - 通过`);
    passed++;
  } catch (err) {
    console.log(`✗ ${name} - 失败: ${err.message}`);
    failed++;
  }
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message || '断言失败');
  }
}

function cleanupKeystore() {
  if (fs.existsSync(KEYSTORE_FILE)) fs.unlinkSync(KEYSTORE_FILE);
  if (fs.existsSync(KEYSTORE_LOCK_FILE)) fs.unlinkSync(KEYSTORE_LOCK_FILE);
}

function cleanupWatchDir(dir) {
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (fs.existsSync(TEST_DIR)) {
  fs.rmSync(TEST_DIR, { recursive: true, force: true });
}
fs.mkdirSync(TEST_DIR, { recursive: true });

console.log('========================================');
console.log('  CryptoBox 新功能测试');
console.log('========================================');

// =============================================
// 1. Keystore Tests
// =============================================
console.log('\n--- 密钥管理器测试 ---');

cleanupKeystore();

test('keystore init - 初始化密钥库', () => {
  const { initKeystore, keystoreExists } = require('./lib/keystore');
  assert(!keystoreExists(), '密钥库不应已存在');
  const result = initKeystore('master123');
  assert(keystoreExists(), '密钥库应已创建');
  assert(result.keystoreFile === KEYSTORE_FILE, '密钥库路径应正确');
});

test('keystore add - 添加AES密钥', () => {
  const { addKey } = require('./lib/keystore');
  const result = addKey('testAes', 'aes', 'master123');
  assert(result.name === 'testAes', '密钥名称应正确');
  assert(result.type === 'aes', '密钥类型应为aes');
  assert(result.fingerprint.length === 16, '指纹应为16字符');
});

test('keystore add - 添加RSA密钥', () => {
  const { addKey } = require('./lib/keystore');
  const result = addKey('testRsa', 'rsa', 'master123');
  assert(result.name === 'testRsa', '密钥名称应正确');
  assert(result.type === 'rsa', '密钥类型应为rsa');
});

test('keystore add - 重复名称应失败', () => {
  const { addKey } = require('./lib/keystore');
  let threw = false;
  try {
    addKey('testAes', 'aes', 'master123');
  } catch (e) {
    threw = true;
    assert(e.message.includes('已存在'), '应提示密钥已存在');
  }
  assert(threw, '应抛出错误');
});

test('keystore list - 列出所有密钥', () => {
  const { listKeys } = require('./lib/keystore');
  const result = listKeys('master123');
  assert(result.total === 2, `应有2个密钥，实际${result.total}`);
  assert(result.keys.length === 2, '密钥列表长度应为2');
  const names = result.keys.map(k => k.name);
  assert(names.includes('testAes'), '应包含testAes');
  assert(names.includes('testRsa'), '应包含testRsa');
  for (const k of result.keys) {
    assert(k.createdAt, '应有创建时间');
    assert(k.fingerprint, '应有指纹');
    assert(k.type, '应有类型');
  }
});

test('keystore getKey - 获取指定密钥', () => {
  const { getKey } = require('./lib/keystore');
  const aesKey = getKey('testAes', 'master123');
  assert(aesKey.name === 'testAes', '名称应正确');
  assert(aesKey.type === 'aes', '类型应正确');
  assert(aesKey.data.key, 'AES密钥应有key数据');
  assert(aesKey.data.key.length === 64, 'AES密钥应为64字符十六进制');

  const rsaKey = getKey('testRsa', 'master123');
  assert(rsaKey.type === 'rsa', '类型应为rsa');
  assert(rsaKey.data.publicKey, 'RSA密钥应有公钥');
  assert(rsaKey.data.privateKey, 'RSA密钥应有私钥');
});

test('keystore export - 导出密钥', () => {
  const { exportKey } = require('./lib/keystore');
  fs.mkdirSync(EXPORT_DIR, { recursive: true });

  const aesExport = exportKey('testAes', 'master123', EXPORT_DIR);
  assert(aesExport.name === 'testAes', '名称应正确');
  assert(fs.existsSync(path.join(EXPORT_DIR, 'testAes.key')), 'AES密钥文件应存在');

  const rsaExport = exportKey('testRsa', 'master123', EXPORT_DIR);
  assert(rsaExport.name === 'testRsa', '名称应正确');
  assert(fs.existsSync(path.join(EXPORT_DIR, 'testRsa_public.pem')), 'RSA公钥文件应存在');
  assert(fs.existsSync(path.join(EXPORT_DIR, 'testRsa_private.pem')), 'RSA私钥文件应存在');
});

test('keystore remove - 删除密钥', () => {
  const { removeKey, listKeys } = require('./lib/keystore');
  const result = removeKey('testAes', 'master123');
  assert(result.name === 'testAes', '删除的密钥名称应正确');
  const list = listKeys('master123');
  assert(list.total === 1, '删除后应剩1个密钥');
});

test('keystore lock - 错误密码3次锁定5分钟', () => {
  const { listKeys } = require('./lib/keystore');
  for (let i = 0; i < 3; i++) {
    try {
      listKeys('wrongpass');
    } catch (e) {
      // expected
    }
  }
  let locked = false;
  try {
    listKeys('master123');
  } catch (e) {
    if (e.message.includes('锁定')) {
      locked = true;
    }
  }
  assert(locked, '3次错误后应锁定');

  // Clean up lock for subsequent tests
  if (fs.existsSync(KEYSTORE_LOCK_FILE)) {
    fs.unlinkSync(KEYSTORE_LOCK_FILE);
  }
});

test('keystore --keyname - 加密使用密钥库密钥', () => {
  const { addKey } = require('./lib/keystore');
  addKey('encAes', 'aes', 'master123');

  const testFile = path.join(TEST_DIR, 'keyname_test.txt');
  fs.writeFileSync(testFile, 'test content for keyname');

  const encResult = run(`node cryptobox.js encrypt ${testFile} --keyname encAes --output ${testFile}.enc`);
  assert(encResult.success, `使用keyname加密应成功: ${encResult.error || ''}`);

  const decResult = run(`node cryptobox.js decrypt ${testFile}.enc --keyname encAes --output ${testFile}.dec`);
  assert(decResult.success, `使用keyname解密应成功: ${decResult.error || ''}`);

  const original = fs.readFileSync(testFile, 'utf8');
  const decrypted = fs.readFileSync(testFile + '.dec', 'utf8');
  assert(original === decrypted, '解密内容应与原文一致');
});

// =============================================
// 2. Watch Tests
// =============================================
console.log('\n--- 文件完整性监控测试 ---');

fs.mkdirSync(WATCH_DIR, { recursive: true });
fs.writeFileSync(path.join(WATCH_DIR, 'file1.txt'), 'hello world');
fs.writeFileSync(path.join(WATCH_DIR, 'file2.txt'), 'another file');
fs.mkdirSync(path.join(WATCH_DIR, 'subdir'), { recursive: true });
fs.writeFileSync(path.join(WATCH_DIR, 'subdir', 'file3.txt'), 'nested file');

test('watch init - 创建基线快照', () => {
  const { createBaseline } = require('./lib/watch');
  const result = createBaseline(WATCH_DIR);
  assert(result.fileCount >= 3, `应有至少3个文件，实际${result.fileCount}`);
  assert(fs.existsSync(path.join(WATCH_DIR, '.cryptobox-baseline.json')), '基线文件应存在');
  assert(result.createdAt, '应有创建时间');
});

test('watch check - 无变更时检测', () => {
  const { checkDirectory } = require('./lib/watch');
  const result = checkDirectory(WATCH_DIR);
  assert(!result.hasChanges, '无变更时不应检测到变化');
  assert(result.added.length === 0, '不应有新增文件');
  assert(result.removed.length === 0, '不应有删除文件');
  assert(result.modified.length === 0, '不应有修改文件');
});

test('watch check - 检测新增文件', () => {
  fs.writeFileSync(path.join(WATCH_DIR, 'new_file.txt'), 'new content');
  const { checkDirectory } = require('./lib/watch');
  const result = checkDirectory(WATCH_DIR);
  assert(result.hasChanges, '应检测到变更');
  assert(result.added.length >= 1, '应检测到新增文件');
  assert(result.added.some(f => f.path.includes('new_file.txt')), '应包含new_file.txt');
});

test('watch check - 检测修改文件', () => {
  fs.writeFileSync(path.join(WATCH_DIR, 'file1.txt'), 'modified content');
  const { checkDirectory } = require('./lib/watch');
  const result = checkDirectory(WATCH_DIR);
  assert(result.hasChanges, '应检测到变更');
  const mod = result.modified.find(f => f.path.includes('file1.txt'));
  assert(mod, '应检测到file1.txt被修改');
  assert(mod.diffSummary, '修改文件应有diff摘要');
  assert(mod.diffSummary.sizeChange, 'diff摘要应有大小变化');
});

test('watch check - 检测删除文件', () => {
  fs.unlinkSync(path.join(WATCH_DIR, 'file2.txt'));
  const { checkDirectory } = require('./lib/watch');
  const result = checkDirectory(WATCH_DIR);
  assert(result.hasChanges, '应检测到变更');
  assert(result.removed.some(f => f.path.includes('file2.txt')), '应检测到file2.txt被删除');
});

test('watch - .watchignore排除模式', () => {
  fs.writeFileSync(path.join(WATCH_DIR, '.watchignore'), '*.log\n temp/');
  fs.writeFileSync(path.join(WATCH_DIR, 'test.log'), 'log content');
  const { createBaseline } = require('./lib/watch');
  const result = createBaseline(WATCH_DIR);
  const baseline = JSON.parse(fs.readFileSync(path.join(WATCH_DIR, '.cryptobox-baseline.json'), 'utf8'));
  assert(!Object.keys(baseline.files).some(p => p.endsWith('.log')), 'log文件应被忽略');
});

// =============================================
// 3. Pipe Tests
// =============================================
console.log('\n--- 加密管道与流式处理测试 ---');

fs.mkdirSync(PIPE_DIR, { recursive: true });

test('pipe hash - 流式哈希计算', () => {
  const testFile = path.join(PIPE_DIR, 'hashtest.txt');
  fs.writeFileSync(testFile, 'hello world');
  const result = run(`cat ${testFile} | node cryptobox.js pipe hash --algo sha256`);
  assert(result.success, `流式哈希应成功: ${result.error || ''}`);
  const hash = result.output.trim();
  assert(hash.length === 64, `SHA-256哈希应为64字符，实际${hash.length}`);
});

test('pipe encrypt/decrypt - 流式加密解密', () => {
  const testFile = path.join(PIPE_DIR, 'pipetest.txt');
  const encFile = path.join(PIPE_DIR, 'pipetest.enc');
  const decFile = path.join(PIPE_DIR, 'pipetest.dec');
  fs.writeFileSync(testFile, 'This is a test for pipe encryption and decryption!');

  const encResult = run(`cat ${testFile} | node cryptobox.js pipe encrypt --password pipepass123 > ${encFile}`);
  assert(encResult.success, `流式加密应成功: ${encResult.error || ''}`);
  assert(fs.existsSync(encFile), '加密文件应存在');
  assert(fs.statSync(encFile).size > 0, '加密文件不应为空');

  const decResult = run(`cat ${encFile} | node cryptobox.js pipe decrypt --password pipepass123 > ${decFile}`);
  assert(decResult.success, `流式解密应成功: ${decResult.error || ''}`);
  assert(fs.existsSync(decFile), '解密文件应存在');

  const original = fs.readFileSync(testFile, 'utf8');
  const decrypted = fs.readFileSync(decFile, 'utf8');
  assert(original === decrypted, '解密内容应与原文一致');
});

test('pipe hash - 多算法支持', () => {
  const testFile = path.join(PIPE_DIR, 'multihash.txt');
  fs.writeFileSync(testFile, 'multi algo test');

  const sha256 = run(`cat ${testFile} | node cryptobox.js pipe hash --algo sha256`);
  assert(sha256.success, 'SHA-256应成功');
  assert(sha256.output.trim().length === 64, 'SHA-256应为64字符');

  const sha512 = run(`cat ${testFile} | node cryptobox.js pipe hash --algo sha512`);
  assert(sha512.success, 'SHA-512应成功');
  assert(sha512.output.trim().length === 128, 'SHA-512应为128字符');

  const md5 = run(`cat ${testFile} | node cryptobox.js pipe hash --algo md5`);
  assert(md5.success, 'MD5应成功');
  assert(md5.output.trim().length === 32, 'MD5应为32字符');
});

test('pipe encrypt - 错误密码解密失败', () => {
  const testFile = path.join(PIPE_DIR, 'wrongpass.txt');
  const encFile = path.join(PIPE_DIR, 'wrongpass.enc');
  const decFile = path.join(PIPE_DIR, 'wrongpass.dec');
  fs.writeFileSync(testFile, 'wrong password test');

  const encResult = run(`cat ${testFile} | node cryptobox.js pipe encrypt --password rightpass > ${encFile}`);
  assert(encResult.success, '加密应成功');

  const decResult = run(`cat ${encFile} | node cryptobox.js pipe decrypt --password wrongpass > ${decFile}`);
  assert(!decResult.success, '错误密码应解密失败');
});

test('pipe - Transform Stream验证（不加载整个文件到内存）', () => {
  const { EncryptStream, DecryptStream } = require('./lib/pipe');
  const stream = require('stream');

  assert(EncryptStream.prototype instanceof stream.Transform, 'EncryptStream应是Transform Stream');
  assert(DecryptStream.prototype instanceof stream.Transform, 'DecryptStream应是Transform Stream');
});

test('pipe - progress选项支持', () => {
  const testFile = path.join(PIPE_DIR, 'progresstest.txt');
  const encFile = path.join(PIPE_DIR, 'progresstest.enc');
  fs.writeFileSync(testFile, 'progress test content');

  const result = run(`cat ${testFile} | node cryptobox.js pipe encrypt --password progpw123 --progress > ${encFile} 2>&1`);
  assert(result.success, '带progress的加密应成功');
  assert(fs.existsSync(encFile), '加密文件应存在');
});

// Cleanup
cleanupKeystore();

console.log('\n========================================');
console.log('  新功能测试结果总结');
console.log('========================================');
console.log(`通过: ${passed}`);
console.log(`失败: ${failed}`);
console.log(`总计: ${passed + failed}`);

if (failed > 0) {
  console.log('\n✗ 部分测试失败！');
  process.exit(1);
} else {
  console.log('\n✓ 所有新功能测试通过！');
  process.exit(0);
}
