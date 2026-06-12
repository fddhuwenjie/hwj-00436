const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const CRYPTOBOX = 'node cryptobox.js';
const TEST_DIR = './test_output';
const EXAMPLES_DIR = './examples';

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

// 清理测试目录
if (fs.existsSync(TEST_DIR)) {
  fs.rmSync(TEST_DIR, { recursive: true, force: true });
}
fs.mkdirSync(TEST_DIR, { recursive: true });

console.log('========================================');
console.log('  CryptoBox 功能测试');
console.log('========================================');

// 1. 帮助信息
test('帮助信息', () => {
  const result = run(`${CRYPTOBOX} --help`);
  assert(result.success, '帮助命令应执行成功');
  assert(result.output.includes('CryptoBox'), '应包含 CryptoBox 标题');
  assert(result.output.includes('encrypt'), '应包含 encrypt 命令');
});

// 2. 密码生成
test('生成随机密码', () => {
  const result = run(`${CRYPTOBOX} genpass --length 20 --symbols`);
  assert(result.success, '密码生成应成功');
  const match = result.output.match(/密码: (.+)/);
  assert(match, '应输出密码');
  const password = match[1];
  assert(password.length === 20, `密码长度应为20，实际为${password.length}`);
});

// 3. 哈希计算
test('计算文件哈希 (SHA-256)', () => {
  const result = run(`${CRYPTOBOX} hash ${EXAMPLES_DIR}/document.txt --algorithm sha256`);
  assert(result.success, '哈希计算应成功');
  assert(result.output.includes('SHA-256'), '应包含 SHA-256');
  const match = result.output.match(/= ([a-f0-9]+)/);
  assert(match, '应包含哈希值');
  assert(match[1].length === 64, 'SHA-256 哈希应为64个字符');
});

test('计算文件哈希 (MD5)', () => {
  const result = run(`${CRYPTOBOX} hash ${EXAMPLES_DIR}/document.txt --algorithm md5`);
  assert(result.success, 'MD5哈希应成功');
  const match = result.output.match(/= ([a-f0-9]+)/);
  assert(match && match[1].length === 32, 'MD5哈希应为32个字符');
});

// 4. 对称加密/解密
test('对称加密文件', () => {
  const result = run(`${CRYPTOBOX} encrypt ${EXAMPLES_DIR}/document.txt --password test123 --output ${TEST_DIR}/doc.enc`);
  assert(result.success, '加密应成功');
  assert(fs.existsSync(`${TEST_DIR}/doc.enc`), '加密文件应存在');
  const encSize = fs.statSync(`${TEST_DIR}/doc.enc`).size;
  assert(encSize > 0, '加密文件不应为空');
});

test('对称解密文件', () => {
  const result = run(`${CRYPTOBOX} decrypt ${TEST_DIR}/doc.enc --password test123 --output ${TEST_DIR}/decrypted.txt`);
  assert(result.success, '解密应成功');
  assert(fs.existsSync(`${TEST_DIR}/decrypted.txt`), '解密文件应存在');
  
  const original = fs.readFileSync(`${EXAMPLES_DIR}/document.txt`, 'utf8');
  const decrypted = fs.readFileSync(`${TEST_DIR}/decrypted.txt`, 'utf8');
  assert(original === decrypted, '解密内容应与原文一致');
});

test('错误密码解密失败', () => {
  const result = run(`${CRYPTOBOX} decrypt ${TEST_DIR}/doc.enc --password wrongpass --output ${TEST_DIR}/wrong.txt`);
  assert(!result.success, '错误密码应解密失败');
});

// 5. 目录加密/解密
test('加密整个目录', () => {
  const result = run(`${CRYPTOBOX} encrypt ${EXAMPLES_DIR} --password dirpass --output ${TEST_DIR}/encrypted_dir`);
  assert(result.success, '目录加密应成功');
  assert(fs.existsSync(`${TEST_DIR}/encrypted_dir/document.txt.enc`), '文件1应被加密');
  assert(fs.existsSync(`${TEST_DIR}/encrypted_dir/data.json.enc`), '文件2应被加密');
});

test('解密整个目录', () => {
  const result = run(`${CRYPTOBOX} decrypt ${TEST_DIR}/encrypted_dir --password dirpass --output ${TEST_DIR}/decrypted_dir`);
  assert(result.success, '目录解密应成功');
  
  const original = fs.readFileSync(`${EXAMPLES_DIR}/document.txt`, 'utf8');
  const decrypted = fs.readFileSync(`${TEST_DIR}/decrypted_dir/document.txt`, 'utf8');
  assert(original === decrypted, '解密内容应一致');
});

// 6. 非对称加密
test('RSA 加密文件', () => {
  const result = run(`${CRYPTOBOX} encrypt-rsa ${EXAMPLES_DIR}/document.txt --public-key ${EXAMPLES_DIR}/keys/test_public.pem --output ${TEST_DIR}/doc.rsaenc`);
  assert(result.success, 'RSA加密应成功');
  assert(fs.existsSync(`${TEST_DIR}/doc.rsaenc`), 'RSA加密文件应存在');
});

test('RSA 解密文件', () => {
  const result = run(`${CRYPTOBOX} decrypt-rsa ${TEST_DIR}/doc.rsaenc --private-key ${EXAMPLES_DIR}/keys/test_private.pem --output ${TEST_DIR}/rsa_decrypted.txt`);
  assert(result.success, 'RSA解密应成功');
  
  const original = fs.readFileSync(`${EXAMPLES_DIR}/document.txt`, 'utf8');
  const decrypted = fs.readFileSync(`${TEST_DIR}/rsa_decrypted.txt`, 'utf8');
  assert(original === decrypted, 'RSA解密内容应一致');
});

// 7. 签名/验证
test('文件签名', () => {
  const result = run(`${CRYPTOBOX} sign ${EXAMPLES_DIR}/document.txt --private-key ${EXAMPLES_DIR}/keys/test_private.pem --output ${TEST_DIR}/doc.sig`);
  assert(result.success, '签名应成功');
  assert(fs.existsSync(`${TEST_DIR}/doc.sig`), '签名文件应存在');
});

test('验证有效签名', () => {
  const result = run(`${CRYPTOBOX} verify ${EXAMPLES_DIR}/document.txt --public-key ${EXAMPLES_DIR}/keys/test_public.pem --signature ${TEST_DIR}/doc.sig`);
  assert(result.success, '有效签名应验证通过');
  assert(result.output.includes('签名有效'), '应显示签名有效');
});

test('验证篡改文件签名失败', () => {
  const tamperedPath = `${TEST_DIR}/tampered.txt`;
  fs.writeFileSync(tamperedPath, '这是被篡改的内容');
  const result = run(`${CRYPTOBOX} verify ${tamperedPath} --public-key ${EXAMPLES_DIR}/keys/test_public.pem --signature ${TEST_DIR}/doc.sig`);
  assert(!result.success, '篡改文件签名应验证失败');
});

// 8. 信息熵
test('密码信息熵', () => {
  const result = run(`${CRYPTOBOX} entropy "MyStr0ng!Passw0rd" --text`);
  assert(result.success, '信息熵计算应成功');
  assert(result.output.includes('信息熵'), '应包含信息熵');
  assert(result.output.includes('位'), '应包含单位');
});

test('文件信息熵', () => {
  const result = run(`${CRYPTOBOX} entropy ${EXAMPLES_DIR}/document.txt`);
  assert(result.success, '文件信息熵应成功');
  assert(result.output.includes('位/字节'), '应包含位/字节');
});

// 9. 暴力破解估算
test('暴力破解估算', () => {
  const result = run(`${CRYPTOBOX} bruteforce-estimate "test123"`);
  assert(result.success, '估算应成功');
  assert(result.output.includes('预计破解时间'), '应包含破解时间');
  assert(result.output.includes('强度评估'), '应包含强度评估');
});

// 10. 目录哈希批量清单
test('目录批量哈希', () => {
  const result = run(`${CRYPTOBOX} hash ${EXAMPLES_DIR} --algorithm sha256 --output ${TEST_DIR}/checksums.sha256sum`);
  assert(result.success, '目录哈希应成功');
  assert(fs.existsSync(`${TEST_DIR}/checksums.sha256sum`), '清单文件应存在');
  
  const content = fs.readFileSync(`${TEST_DIR}/checksums.sha256sum`, 'utf8');
  const lines = content.trim().split('\n');
  assert(lines.length >= 2, '至少应有2个文件的哈希');
});

// 11. 安全删除
test('安全删除文件', () => {
  const testFile = `${TEST_DIR}/to_shred.txt`;
  fs.writeFileSync(testFile, '这是要删除的敏感数据');
  assert(fs.existsSync(testFile), '测试文件应存在');
  
  const result = run(`${CRYPTOBOX} shred ${testFile} --passes 2 --yes`);
  assert(result.success, '安全删除应成功');
  assert(!fs.existsSync(testFile), '文件应已被删除');
});

// 12. 批量操作
test('批量任务执行', () => {
  const absExamplesDir = path.resolve(EXAMPLES_DIR);
  const absTestDir = path.resolve(TEST_DIR);
  const batchOutputDir = `${absTestDir}/batch_output`;
  if (!fs.existsSync(batchOutputDir)) {
    fs.mkdirSync(batchOutputDir, { recursive: true });
  }
  
  const batchConfig = `
tasks:
  - action: encrypt
    input: "${absExamplesDir}/document.txt"
    password: "batchtest123"
    output: "${batchOutputDir}/doc_batch.enc"
  
  - action: hash
    input: "${absExamplesDir}/data.json"
    algorithm: "sha256"
    output: "${batchOutputDir}/data_hash.txt"
`;
  const configPath = `${absTestDir}/batch_test.yaml`;
  fs.writeFileSync(configPath, batchConfig);
  
  const result = run(`${CRYPTOBOX} batch ${configPath}`);
  assert(result.success, '批量任务应成功');
  assert(fs.existsSync(`${batchOutputDir}/doc_batch.enc`), '加密输出应存在');
  assert(fs.existsSync(`${batchOutputDir}/data_hash.txt`), '哈希输出应存在');
});

// 13. 操作日志
test('操作日志记录', () => {
  const result = run(`${CRYPTOBOX} logs --limit 10`);
  assert(result.success, '日志查看应成功');
  assert(result.output.includes('操作日志') || result.output.includes('encrypt') || result.output.includes('hash'), '应包含日志内容');
});

// 总结
console.log('\n========================================');
console.log('  测试结果总结');
console.log('========================================');
console.log(`通过: ${passed}`);
console.log(`失败: ${failed}`);
console.log(`总计: ${passed + failed}`);

if (failed > 0) {
  console.log('\n✗ 部分测试失败！');
  process.exit(1);
} else {
  console.log('\n✓ 所有测试通过！');
  process.exit(0);
}
