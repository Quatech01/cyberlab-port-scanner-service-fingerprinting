// Demo server that opens three services on consecutive ports:
//   httpPort   - Express HTTP server (simulates a web application)
//   httpPort+1 - Raw TCP echo server (simulates a misconfigured debug service)
//   httpPort+2 - Fake SMTP server (simulates an exposed mail relay)
//
// The port scanner tool demonstrates service fingerprinting by identifying
// each service type from its banner/response characteristics.

const express = require('express');
const net = require('net');

const app = express();
app.use(express.json());

// ── Health check ────────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// ── HTTP service endpoints ───────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.set('Server', 'DemoApp/1.0 (Node.js/Express)');
  res.json({ service: 'http', message: 'Demo web application', version: '1.0' });
});

app.get('/api/data', (req, res) => {
  res.set('Server', 'DemoApp/1.0 (Node.js/Express)');
  res.json({ records: [{ id: 1, value: 'sample' }] });
});

// ── Server factory ───────────────────────────────────────────────────────────
function start(httpPort = 3000) {
  return new Promise((resolve, reject) => {
    // HTTP server
    const httpServer = app.listen(httpPort, () => {
      const echoPort = httpPort + 1;

      // TCP echo server — echoes back every byte received (debug/testing service)
      const echoServer = net.createServer((socket) => {
        socket.on('data', (data) => {
          socket.write(data);
        });
        socket.on('error', () => {});
      });

      echoServer.listen(echoPort, () => {
        const smtpPort = httpPort + 2;

        // Fake SMTP server — sends a proper 220 greeting banner on connect
        const smtpServer = net.createServer((socket) => {
          socket.write('220 mail.demo.local ESMTP DemoSMTP 1.0 Ready\r\n');
          socket.on('data', (data) => {
            const cmd = data.toString().trim().toUpperCase();
            if (cmd.startsWith('EHLO') || cmd.startsWith('HELO')) {
              socket.write('250-mail.demo.local Hello\r\n250 OK\r\n');
            } else if (cmd === 'QUIT') {
              socket.write('221 Bye\r\n');
              socket.end();
            } else {
              socket.write('500 Unknown command\r\n');
            }
          });
          socket.on('error', () => {});
        });

        smtpServer.listen(smtpPort, () => {
          resolve({
            close: (cb) => {
              httpServer.close(() => {
                echoServer.close(() => {
                  smtpServer.close(cb);
                });
              });
            },
            httpPort,
            echoPort,
            smtpPort,
          });
        });

        smtpServer.on('error', reject);
      });

      echoServer.on('error', reject);
    });

    httpServer.on('error', reject);
  });
}

module.exports = { start };

if (require.main === module) {
  const port = parseInt(process.env.PORT) || 3000;
  start(port).then(({ httpPort, echoPort, smtpPort }) => {
    console.log(`HTTP  service listening on port ${httpPort}`);
    console.log(`Echo  service listening on port ${echoPort}`);
    console.log(`SMTP  service listening on port ${smtpPort}`);
    console.log('Press Ctrl+C to stop all servers.');
  });
}
