const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { parseEnv } = require('node:util');
const jwt = require('jsonwebtoken');

const command = process.argv[2];
const frontend = path.resolve(process.argv[3] || '../nutrihelp-frontend-deployment1');
const keyFile = path.join(__dirname, '.env');
const keyNames = ['REG_AUTH', 'REG_REST', 'REG_DB', 'REG_JWT', 'REG_APP', 'REG_ENCRYPTION'];

function port(name, fallback) {
  const n = Number(process.env[name] || fallback);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error('Invalid port: ' + name);
  return n;
}

const apiPort = port('LOCAL_AUTH_API_PORT', 55420);
const webPort = port('LOCAL_AUTH_WEB_PORT', 3000);
const mailPort = port('LOCAL_AUTH_MAIL_PORT', 55425);
const apiUrl = 'http://127.0.0.1:' + apiPort;
const webUrl = 'http://localhost:' + webPort;

function localKeys() {
  if (command === 'api' && !fs.existsSync(keyFile)) {
    const contents = keyNames
      .map((name) => name + '=' + randomBytes(32).toString('hex'))
      .join('\n');
    fs.writeFileSync(keyFile, contents + '\n', { flag: 'wx', mode: 0o600 });
  }
  if (!fs.existsSync(keyFile)) throw new Error('Run npm run local:auth first.');
  const keys = parseEnv(fs.readFileSync(keyFile, 'utf8'));
  for (const name of keyNames) {
    if (!/^[0-9a-f]{64}$/.test(keys[name] || '')) throw new Error('Missing local key: ' + name);
  }
  return keys;
}

function main() {
  if (!['api', 'web', 'stop'].includes(command)) throw new Error('Expected api, web or stop');
  const keys = localKeys();
  const sign = (role) => jwt.sign({ role }, keys.REG_JWT, { expiresIn: '7d' });
  if (command === 'web') {
    const start = require.resolve('react-scripts/scripts/start', { paths: [frontend] });
    Object.assign(process.env, {
      NODE_ENV: 'development',
      BROWSER: 'none',
      HOST: '127.0.0.1',
      PORT: String(webPort),
      REACT_APP_API_BASE_URL: apiUrl,
      REACT_APP_AI_API_BASE_URL: apiUrl,
      REACT_APP_SUPABASE_URL: apiUrl,
      REACT_APP_SUPABASE_ANON_KEY: sign('anon'),
    });
    process.chdir(frontend);
    require(start);
    return;
  }

  process.chdir(__dirname);
  function compose(args, capture = false) {
    return execFileSync(
      'docker',
      ['compose', '--project-name', 'nutrihelp-dev-auth', '-f', 'compose.yaml', ...args],
      {
        cwd: __dirname,
        env: { ...process.env, ...keys },
        encoding: 'utf8',
        stdio: capture ? 'pipe' : 'inherit',
      }
    );
  }
  if (command === 'stop') {
    compose(['stop']);
    return;
  }
  compose(['up', '-d', '--wait']);
  function hostPort(service, internal) {
    const published = compose(['port', service, String(internal)], true).trim();
    const match = /^127\.0\.0\.1:(\d+)$/.exec(published);
    if (!match) throw new Error('Expected a loopback port for ' + service);
    return Number(match[1]);
  }
  Object.assign(process.env, {
    NODE_ENV: 'development',
    SUPABASE_URL: apiUrl,
    SUPABASE_ANON_KEY: sign('anon'),
    SUPABASE_SERVICE_ROLE_KEY: sign('service_role'),
    APP_ORIGIN: webUrl,
    JWT_TOKEN: keys.REG_APP,
    ENCRYPTION_KEY_SOURCE: 'env',
    ENCRYPTION_KEY_ENV_NAME: 'ENCRYPTION_KEY',
    ENCRYPTION_KEY: keys.REG_ENCRYPTION,
    LOCAL_AUTH_SMTP_PORT: String(hostPort('mail', 1025)),
  });
  require('./api.cjs')({
    apiPort,
    webUrl,
    authPort: hostPort('auth', 9999),
    restPort: hostPort('rest', 3000),
  });
  console.log('Local signup: ' + webUrl + '/signup\nMailpit: http://127.0.0.1:' + mailPort);
}
try {
  main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
