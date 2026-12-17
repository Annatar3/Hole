import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'fs'
import http from 'http'
import path from 'path'
import { freePort, makeTempHome, removeTempHome, spawnHole, stopProcess, waitForOutput } from '../helpers.js'

function get (port, urlPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: urlPath, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let body = ''
      res.on('data', (c) => { body += c })
      res.on('end', () => resolve({ status: res.statusCode, body }))
    })
    req.on('error', reject)
    req.end()
  })
}

test('dashboard gives its page and API only to a local request that has the token', { timeout: 60000 }, async () => {
  const home = makeTempHome('hole-dashboard-auth-')
  // The dashboard opens a browser on start. A stub keeps the test headless.
  const bin = path.join(home, 'bin')
  fs.mkdirSync(bin)
  for (const opener of ['xdg-open', 'open']) fs.writeFileSync(path.join(bin, opener), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  let dash
  try {
    const port = await freePort()
    dash = spawnHole(['dashboard', '--port', String(port)], { home, extraEnv: { PATH: `${bin}${path.delimiter}${process.env.PATH}` } })
    const out = await waitForOutput(dash, /Press Ctrl\+C to stop/, { timeoutMs: 30000 })
    const token = out.match(/\?token=([0-9a-f]+)/)[1]

    const anonymous = await get(port, '/')
    assert.equal(anonymous.status, 401)
    assert.equal(anonymous.body.includes(token), false)
    assert.equal((await get(port, '/?token=wrong')).status, 401)
    assert.equal((await get(port, `/?token=${token}`)).status, 200)

    assert.equal((await get(port, '/api/devices')).status, 401)
    assert.equal((await get(port, '/api/devices', { authorization: `Bearer ${token}` })).status, 200)
    assert.equal((await get(port, `/?token=${token}`, { host: `rebind.example:${port}` })).status, 403)
    assert.equal((await get(port, '/api/devices', { authorization: `Bearer ${token}`, origin: 'https://other.example' })).status, 403)
  } finally {
    await stopProcess(dash)
    removeTempHome(home)
  }
})
