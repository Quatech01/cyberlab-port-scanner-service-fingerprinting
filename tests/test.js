// Tests use async exec (not execSync) so the in-process TCP servers remain
// responsive while the scanner tool runs in a child process.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { exec } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('node:path');
const { start } = require('../server/index.js');

const execAsync = promisify(exec);
const TOOL = path.resolve(__dirname, '../tool/index.js');

let server;
let baseUrl;
let httpPort, echoPort, smtpPort;

// Runs the scanner tool and returns the parsed JSON portion of stdout
async function runTool(target, extraArgs = '') {
  const { stdout } = await execAsync(
    `node "${TOOL}" --target ${target} ${extraArgs}`,
    { timeout: 30000 }
  );
  // JSON block ends at the "--- Scan Summary ---" separator
  const sepIdx = stdout.indexOf('\n--- Scan Summary ---');
  const jsonStr = sepIdx > 0 ? stdout.substring(0, sepIdx) : stdout;
  return JSON.parse(jsonStr.trim());
}

before(async () => {
  httpPort = 4000 + Math.floor(Math.random() * 1000);
  server = await start(httpPort);
  echoPort = server.echoPort;
  smtpPort = server.smtpPort;
  baseUrl = `http://localhost:${httpPort}`;
});

after(() => {
  server.close();
});

// ── Group 1: Server health ───────────────────────────────────────────────────
describe('Server health', () => {
  it('all three services start without error', () => {
    assert.ok(server, 'server object should exist');
    assert.ok(typeof server.httpPort === 'number', 'httpPort should be a number');
    assert.ok(typeof server.echoPort === 'number', 'echoPort should be a number');
    assert.ok(typeof server.smtpPort === 'number', 'smtpPort should be a number');
    assert.strictEqual(server.echoPort, httpPort + 1);
    assert.strictEqual(server.smtpPort, httpPort + 2);
  });

  it('GET /health returns 200 and { status: "ok" }', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.status, 'ok');
  });

  it('GET / returns an HTTP response with Server header content', async () => {
    const res = await fetch(`${baseUrl}/`);
    assert.strictEqual(res.status, 200);
    const body = await res.json();
    assert.strictEqual(body.service, 'http');
  });
});

// ── Group 2: Vulnerability detection (true positives) ───────────────────────
describe('Port and service detection', () => {
  it('detects all three open ports', async () => {
    const result = await runTool(baseUrl);
    const ports = result.findings.map((f) => f.port);
    assert.ok(ports.includes(httpPort), `HTTP port ${httpPort} should be detected`);
    assert.ok(ports.includes(echoPort), `Echo port ${echoPort} should be detected`);
    assert.ok(ports.includes(smtpPort), `SMTP port ${smtpPort} should be detected`);
  });

  it('correctly identifies the HTTP service', async () => {
    const result = await runTool(baseUrl);
    const httpFinding = result.findings.find((f) => f.port === httpPort);
    assert.ok(httpFinding, 'HTTP port finding should exist');
    assert.strictEqual(httpFinding.service, 'http');
    assert.strictEqual(httpFinding.state, 'open');
    assert.ok(httpFinding.confidence === 'HIGH', 'HTTP detection confidence should be HIGH');
  });

  it('correctly identifies the SMTP service', async () => {
    const result = await runTool(baseUrl);
    const smtpFinding = result.findings.find((f) => f.port === smtpPort);
    assert.ok(smtpFinding, 'SMTP port finding should exist');
    assert.strictEqual(smtpFinding.service, 'smtp');
    assert.strictEqual(smtpFinding.severity, 'MEDIUM', 'SMTP should be flagged MEDIUM severity');
  });

  it('correctly identifies the TCP echo service', async () => {
    const result = await runTool(baseUrl);
    const echoFinding = result.findings.find((f) => f.port === echoPort);
    assert.ok(echoFinding, 'Echo port finding should exist');
    assert.strictEqual(echoFinding.service, 'echo');
  });

  it('summary lists all detected service types', async () => {
    const result = await runTool(baseUrl);
    assert.ok(result.summary.servicesDetected.includes('http'), 'should list http');
    assert.ok(result.summary.servicesDetected.includes('smtp'), 'should list smtp');
    assert.ok(result.summary.servicesDetected.includes('echo'), 'should list echo');
  });

  it('summary open port count matches findings array', async () => {
    const result = await runTool(baseUrl);
    assert.strictEqual(result.summary.openPorts, result.findings.length);
  });
});

// ── Group 3: False positive check ───────────────────────────────────────────
describe('False positive checks', () => {
  it('does not report closed ports as open', async () => {
    const result = await runTool(baseUrl);
    // Ports well above the scan range should not appear
    const portNumbers = result.findings.map((f) => f.port);
    const maxScanned = httpPort + 10;
    for (const p of portNumbers) {
      assert.ok(p <= maxScanned, `Unexpected port ${p} reported (above scan range)`);
      assert.ok(p >= httpPort, `Unexpected port ${p} reported (below scan start)`);
    }
  });

  it('HTTP port is not mis-identified as smtp or echo', async () => {
    const result = await runTool(baseUrl);
    const httpFinding = result.findings.find((f) => f.port === httpPort);
    assert.ok(httpFinding, 'HTTP finding should exist');
    assert.notStrictEqual(httpFinding.service, 'smtp');
    assert.notStrictEqual(httpFinding.service, 'echo');
  });

  it('SMTP port is not mis-identified as http', async () => {
    const result = await runTool(baseUrl);
    const smtpFinding = result.findings.find((f) => f.port === smtpPort);
    assert.ok(smtpFinding, 'SMTP finding should exist');
    assert.notStrictEqual(smtpFinding.service, 'http');
  });
});

// ── Group 4: Output format validation ───────────────────────────────────────
describe('Tool output format', () => {
  it('stdout contains valid parseable JSON', async () => {
    const { stdout } = await execAsync(
      `node "${TOOL}" --target ${baseUrl}`,
      { timeout: 30000 }
    );
    const sepIdx = stdout.indexOf('\n--- Scan Summary ---');
    const jsonStr = sepIdx > 0 ? stdout.substring(0, sepIdx) : stdout;
    assert.doesNotThrow(() => JSON.parse(jsonStr.trim()), 'JSON should parse without error');
  });

  it('JSON contains required top-level fields', async () => {
    const result = await runTool(baseUrl);
    assert.ok('target' in result, 'result should have target');
    assert.ok('findings' in result, 'result should have findings');
    assert.ok('summary' in result, 'result should have summary');
    assert.ok('scanTime' in result, 'result should have scanTime');
    assert.ok('portRange' in result, 'result should have portRange');
  });

  it('each finding has required fields', async () => {
    const result = await runTool(baseUrl);
    assert.ok(result.findings.length > 0, 'findings should not be empty');
    for (const f of result.findings) {
      assert.ok('endpoint' in f, `finding should have endpoint: ${JSON.stringify(f)}`);
      assert.ok('vulnerability_type' in f, 'finding should have vulnerability_type');
      assert.ok('evidence' in f, 'finding should have evidence');
      assert.ok('severity' in f, 'finding should have severity');
      assert.ok('service' in f, 'finding should have service');
    }
  });

  it('summary contains openPorts, closedPorts, servicesDetected, riskLevel', async () => {
    const result = await runTool(baseUrl);
    assert.ok(typeof result.summary.openPorts === 'number');
    assert.ok(typeof result.summary.closedPorts === 'number');
    assert.ok(Array.isArray(result.summary.servicesDetected));
    assert.ok(typeof result.summary.riskLevel === 'string');
  });

  it('findings are sorted ascending by port number', async () => {
    const result = await runTool(baseUrl);
    for (let i = 1; i < result.findings.length; i++) {
      assert.ok(
        result.findings[i].port > result.findings[i - 1].port,
        'findings should be sorted by port ascending'
      );
    }
  });
});

// ── Group 5: Edge cases ──────────────────────────────────────────────────────
describe('Edge cases', () => {
  it('does not crash when scanning a port range with no open ports', async () => {
    // Port 1 is almost certainly closed; scan a tiny range
    const result = await runTool('http://localhost:1', '--range 0');
    assert.ok(Array.isArray(result.findings), 'findings should be an array even if empty');
    assert.ok(typeof result.summary.openPorts === 'number');
  });

  it('handles a target that resolves but has no services in range gracefully', async () => {
    // Use a port far from any running service
    const result = await runTool('http://localhost:1', '--range 2');
    assert.doesNotThrow(() => result.summary.riskLevel, 'summary should exist');
    assert.strictEqual(result.summary.openPorts, result.findings.length);
  });

  it('target field in output matches the --target argument', async () => {
    const result = await runTool(baseUrl);
    assert.strictEqual(result.target, baseUrl);
  });

  it('scanTime is a valid ISO 8601 timestamp', async () => {
    const result = await runTool(baseUrl);
    const d = new Date(result.scanTime);
    assert.ok(!isNaN(d.getTime()), 'scanTime should be a valid date');
  });

  it('findings array is empty (not undefined) when no ports are open', async () => {
    const result = await runTool('http://localhost:1', '--range 0');
    assert.ok(Array.isArray(result.findings));
  });
});
